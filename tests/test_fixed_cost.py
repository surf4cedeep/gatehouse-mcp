"""What every conversation pays before any work is done. Metadata per answer,
catalog plus instructions, and one call per edit. Ceilings use the benchmark's tokenizer."""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gatehouse import economy, envelope, files_tools, mcp_server, policy, session_benchmark, store

METADATA_MAX_TOKENS = 60
FIXED_MAX_TOKENS = 1200
SMALL_MAX_BYTES = 200
CODE = "class Pedido:\n    total = 0\n\n\ndef somar(a, b):\n    return a + b\n\n\ndef fechar(p):\n    return somar(p.total, 1)\n"


class Base(unittest.TestCase):
    scopes = ["read", "write", "terminal"]

    def setUp(self) -> None:
        td = Path(tempfile.mkdtemp(prefix="gh-")).resolve()
        self.addCleanup(shutil.rmtree, td, True)
        self.ws = td / "ws"
        self.ws.mkdir()
        (self.ws / "loja.py").write_text(CODE, encoding="utf-8", newline="")
        self.st = store.Store(td / "home")
        self.st.set_root(str(self.ws))
        self.st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        self.st.update_identity("web-claude", scopes=list(self.scopes))
        self.asked: list[str] = []
        self.disp = mcp_server.MCPDispatcher(self.st, approval_handler=self.approve)
        # No test may ever reach the real Windows elevation prompt.
        self.elevated = mock.Mock(return_value=(-1, "uac_denied"))
        patcher = mock.patch("gatehouse.procs.run_elevated_hidden", self.elevated)
        patcher.start()
        self.addCleanup(patcher.stop)

    def approve(self, *args, **kwargs):
        self.asked.append(repr(args) + repr(kwargs))
        return True, ""

    def call(self, tool: str, args: dict) -> dict:
        return self.disp.handle_rpc("web-claude", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                   "params": {"name": tool, "arguments": args}})["result"]

    def text(self, tool: str, args: dict) -> str:
        res = self.call(tool, args)
        self.assertFalse(res["isError"], res["content"][0]["text"])
        return res["content"][0]["text"]

    def error(self, tool: str, args: dict) -> dict:
        res = self.call(tool, args)
        self.assertTrue(res["isError"], res["content"][0]["text"])
        err = json.loads(res["content"][0]["text"])
        self.assertTrue(err.get("message") and err.get("next_step"), err)
        return err

    def hash(self, name: str = "loja.py") -> str:
        return envelope.sha256_short((self.ws / name).read_bytes())


class MetadataCeilingTest(Base):
    def test_typical_answers_stay_under_the_metadata_ceiling(self):
        for tool, args in (("read_file", {"path": "loja.py"}),
                           ("read_file", {"path": "loja.py", "start_line": 5, "end_line": 6}),
                           ("search_code", {"query": "somar"}),
                           ("edit_file", {"path": "loja.py", "old_text": "a + b", "new_text": "a - b",
                                          "expected_hash": self.hash()})):
            res = self.call(tool, args)
            self.assertFalse(res["isError"], res["content"][0]["text"])
            head = res["content"][0]["text"].split("\n", 1)[0]
            cost = session_benchmark.tokens(head) + session_benchmark.tokens(
                json.dumps(res["structuredContent"], ensure_ascii=False))
            self.assertLessEqual(cost, METADATA_MAX_TOKENS, f"{tool}: {head} {res['structuredContent']}")

    def test_proof_is_not_what_was_cut(self):
        (self.ws / "grande.txt").write_text("linha de texto\n" * 9000, encoding="utf-8", newline="")
        res = self.call("read_file", {"path": "grande.txt"})
        head = res["content"][0]["text"].split("\n", 1)[0]
        sc = res["structuredContent"]
        self.assertIn(self.hash("grande.txt"), head)
        self.assertIn("de 135000 B", head)
        self.assertIn(f"offset={sc['next_offset']}", head)
        self.assertTrue(sc["truncated"])
        query = self.text("context_query", {"steps": [{"op": "find", "text": "linha de", "path": "grande.txt"}]})
        self.assertRegex(query, r"\d+ de \d+ ocorrências.* · truncado: sim")

    def test_the_numbers_left_the_answer_not_the_ledger(self):
        from tests.ledger import last_call
        res = self.call("read_outline", {"path": "loja.py"})
        self.assertNotIn("economy", res["structuredContent"])
        row = last_call(self.disp)
        self.assertEqual((row["tool"], row["bytes_out"] > 0), ("read_outline", True))

    def test_small_operations_answer_in_one_short_line(self):
        for tool, args in (("write_file", {"path": "nota.md", "content": "ok\n"}),
                           ("rename_file", {"src": "nota.md", "dst": "nota2.md"}),
                           ("read_file", {"path": "nota2.md"})):
            res = self.call(tool, args)
            self.assertFalse(res["isError"], res["content"][0]["text"])
            size = len(res["content"][0]["text"].encode()) + len(json.dumps(res["structuredContent"]).encode())
            self.assertLessEqual(size, SMALL_MAX_BYTES, f"{tool}: {res}")


class FixedCatalogTest(Base):
    def test_catalog_and_instructions_stay_under_the_ceiling(self):
        tools = self.disp._tools_for("web-claude")
        total = session_benchmark.tokens(json.dumps(tools, ensure_ascii=False)) + session_benchmark.tokens(
            mcp_server.FRIENDLY_INSTRUCTIONS)
        self.assertLessEqual(total, FIXED_MAX_TOKENS)
        self.assertLessEqual(economy.definition_tax_report(tools)["total_bytes"], 4110 - 300)

    def test_every_hidden_variant_is_named_by_tool_describe(self):
        listing = self.text("tool_describe", {})
        for name in sorted(mcp_server.UNLISTED):
            self.assertIn(f"{name}: ", listing)
            self.assertIn("inputSchema", self.text("tool_describe", {"name": name}))

    def test_how_to_use_a_tool_reaches_the_text(self):
        for name, words in (("context_query", ("slice{path,symbol}", "context_id=")), ("edit_file", ("uma única vez", "nenhuma")),
                            ("run_terminal", ("background=true", "cancel=true", "elevated=true"))):
            text = self.text("tool_describe", {"name": name})
            for word in words:
                self.assertIn(word, text, name)

    def test_variants_do_what_the_old_names_did(self):
        self.assertEqual(self.text("read_file", {"path": "loja.py", "start_line": 5, "end_line": 6}),
                         self.text("read_lines", {"path": "loja.py", "start_line": 5, "end_line": 6}))
        self.assertEqual(self.text("skill_load", {}), self.text("skill_list", {}))
        self.text("read_file", {"path": "loja.py"})
        h = self.hash()
        self.assertEqual(self.text("context_query", {"context_id": h, "query": "somar"}),
                         self.text("query_context", {"context_id": h, "query": "somar"}))

    def test_background_job_is_followed_from_the_listed_tool(self):
        text = self.text("run_terminal", {"command": "Start-Sleep 60", "background": True})
        job = re.search(r"run_terminal\(job_id='(job_\w+)'\)", text)[1]
        try:
            self.assertIn("running", self.text("run_terminal", {"job_id": job}))
        finally:
            self.assertIn("cancelled", self.text("run_terminal", {"job_id": job, "cancel": True}))

    def test_a_variant_is_judged_under_its_own_name(self):
        self.assertEqual(mcp_server.resolve_variant("run_terminal", {"command": "x", "elevated": True, "background": True})[0],
                         "run_terminal_elevated")
        answer = self.text("run_terminal", {"command": "whoami", "elevated": True})
        self.assertIn("nada foi executado", answer)  # the refusal reaches the AI in the text
        self.assertEqual((len(self.asked), self.elevated.call_count), (1, 1), "an elevated command always asks the owner")
        self.assertIn("administrador", self.asked[0])
        self.st.update_identity("web-claude", scopes=["read"])
        self.assertEqual(self.error("skill_load", {"name": "revisao-de-codigo", "script": "x.py"})["error"], "no_scope_terminal")
        self.assertEqual(self.error("run_terminal", {"command": "whoami", "background": True})["error"], "no_scope_terminal")
        self.st.update_identity("web-claude", scopes=["write"])
        self.assertEqual(self.error("read_file", {"path": "loja.py", "start_line": 1})["error"], "no_scope_read")

    def test_policy_still_knows_every_variant(self):
        for name in mcp_server.UNLISTED:
            self.assertIn(name, policy.ACTIONS)


class PublishedSessionsTest(unittest.TestCase):
    """The sessions behind the table in PROVA.md, seed 0. If a change moves one of these
    numbers, measure again and republish the table. Sessions whose tests fail on purpose
    (debug, longa) stay out: a traceback's text depends on the Python version."""
    PAYLOAD = {("refatoracao", "gh_zoom"): 5256, ("refatoracao", "competente"): 3638, ("logs", "gh_zoom"): 2037,
               ("pior_caso", "gh_zoom"): 11143, ("pior_caso", "competente"): 10175}

    def test_the_harness_repeats_the_published_numbers(self):
        seen = {}
        for kind, config in self.PAYLOAD:
            row = session_benchmark.run_one(kind, config, 0)[0]
            self.assertTrue(row["ok"], row["why"])
            seen[kind, config] = row["payload_tokens"]
            if config == session_benchmark.PRODUCT:
                typical = [n for tool, n in row["metadata"] if tool in ("read_file", "search_code", "edit_file", "write_file")]
                self.assertLessEqual(max(typical, default=0), METADATA_MAX_TOKENS, kind)
        self.assertEqual(seen, self.PAYLOAD)


class ManySwapsTest(Base):
    def swap(self, *pairs, hash_: str | None = None, path: str = "loja.py") -> dict:
        return {"path": path, "expected_hash": self.hash(path) if hash_ is None else hash_,
                "edits": [{"old_text": a, "new_text": b} for a, b in pairs]}

    def body(self) -> str:
        return (self.ws / "loja.py").read_text(encoding="utf-8")

    def test_all_enter_in_one_call_with_one_undo(self):
        self.st.update_identity("web-claude", undo_copies=True)
        text = self.text("edit_file", self.swap(("return somar(p.total, 1)", "return soma(p.total, 1)"),
                                                ("def somar(a, b):\n", "# soma simples\ndef soma(a, b):\n")))
        self.assertEqual(self.body(), CODE.replace("def somar(a, b):", "# soma simples\ndef soma(a, b):")
                         .replace("somar(p.total", "soma(p.total"))
        self.assertIn(f"(hash {self.hash()})", text)
        self.assertIn("troca 1: linha 11 · troca 2: linha 5", text)  # lines as they are in the saved file
        snaps = self.disp.files.snapshots.list_snapshots(limit=10)
        self.assertEqual(len(snaps), 1)
        self.disp.files.snapshots.restore(snaps[0]["id"])
        self.assertEqual(self.body(), CODE)

    def test_swaps_apply_in_order(self):
        self.text("edit_file", self.swap(("a + b", "a - b"), ("a - b", "a * b")))
        self.assertIn("return a * b", self.body())

    def test_one_refusal_stops_everything_and_names_every_swap(self):
        err = self.error("edit_file", self.swap(("a + b", "a - b"), ("nao existe", "x"), ("return", "yield")))
        self.assertEqual(self.body(), CODE)
        self.assertEqual(self.disp.files.snapshots.list_snapshots(limit=10), [])
        self.assertEqual(err["edits"], ["troca 1: confere, não aplicada", "troca 2: recusada: trecho não encontrado",
                                        "troca 3: recusada: aparece 2 vezes, a primeira na linha 6"])

    def test_hash_is_required_and_covers_the_whole_list(self):
        self.assertIn("expected_hash", self.error("edit_file", self.swap(("a + b", "a - b"), hash_=""))["next_step"])
        self.assertEqual(self.error("edit_file", self.swap(("a + b", "a - b"), hash_="0" * 16))["error"], "stale_file")
        self.assertEqual(self.body(), CODE)

    def test_a_save_by_another_program_in_the_middle_applies_nothing(self):
        real = files_tools._encode_or_refuse

        def encode(*args):  # the last step before the copy and the write
            (self.ws / "loja.py").write_text(CODE + "# do editor\n", encoding="utf-8", newline="")
            return real(*args)

        for copies in (False, True):
            self.st.update_identity("web-claude", undo_copies=copies)
            (self.ws / "loja.py").write_text(CODE, encoding="utf-8", newline="")
            swap = self.swap(("a + b", "a - b"), ("total = 0", "total = 1"))
            with mock.patch.object(files_tools, "_encode_or_refuse", encode):
                err = self.error("edit_file", swap)
            self.assertEqual(err["error"], "stale_file")
            self.assertEqual(self.body(), CODE + "# do editor\n", f"cópia ligada: {copies}")
            self.assertEqual(self.disp.files.snapshots.list_snapshots(limit=10), [], "an undo here would erase the editor's save")

    def test_the_limit_has_a_name(self):
        top = files_tools.MAX_EDITS
        (self.ws / "n.txt").write_text("".join(f"<{i}>\n" for i in range(top + 1)), encoding="utf-8", newline="")
        err = self.error("edit_file", self.swap(*((f"<{i}>", f"[{i}]") for i in range(top + 1)), path="n.txt"))
        self.assertEqual(err["error"], "too_many_edits")
        self.assertIn(str(top), err["message"])
        self.text("edit_file", self.swap(*((f"<{i}>", f"[{i}]") for i in range(top)), path="n.txt"))

    def test_incomplete_swaps_are_refused_and_the_single_pair_still_works(self):
        for edits in ([{"old_text": "a + b"}], [{"new_text": "x"}], ["a + b"], {"old_text": "a"}):
            err = self.error("edit_file", {"path": "loja.py", "expected_hash": self.hash(), "edits": edits})
            self.assertEqual(err["error"], "invalid_edit", edits)
        self.assertEqual(self.error("edit_file", {"path": "loja.py", "expected_hash": self.hash(), "old_text": "a + b"})["error"],
                         "invalid_edit", "a forgotten new_text must not delete the passage")
        self.assertEqual(self.body(), CODE)
        self.text("edit_file", {"path": "loja.py", "expected_hash": self.hash(), "old_text": "a + b", "new_text": "a - b"})
        self.text("edit_file", {"path": "loja.py", "expected_hash": self.hash(),
                                "edits": json.dumps([{"old_text": "a - b", "new_text": ""}])})


if __name__ == "__main__":
    unittest.main()