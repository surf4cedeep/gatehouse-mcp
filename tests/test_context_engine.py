"""Stateless context engine, through tools/call (the path a real client takes)."""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gatehouse import context_engine, envelope, mcp_server, policy, store

CODE = '''class Pedido:
    total = 0


def somar(a, b):
    return a + b


def fechar(p: Pedido):
    return somar(p.total, 1)


def relatorio():
    return fechar(Pedido())
'''


class Base(unittest.TestCase):
    def setUp(self) -> None:
        td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, td, True)
        self.ws = td / "ws"
        (self.ws / "sub").mkdir(parents=True)
        (self.ws / "loja.py").write_text(CODE, encoding="utf-8")
        (self.ws / "app.log").write_text(
            "".join(f"pedido {i} ok\n" for i in range(50)) + "ERROR falha no pedido 7\n", encoding="utf-8")
        (self.ws / "dados.json").write_text(json.dumps(
            {"itens": [{"cat": "a" if i % 3 else "b", "valor": i} for i in range(9)]}), encoding="utf-8")
        self.st = store.Store(td / "home")
        self.st.set_root(str(self.ws))
        for name in ("web-claude", "web-gpt"):
            self.st.create_identity(name, preset="web", kind="key", label=name)
        self.disp = mcp_server.MCPDispatcher(self.st)

    def call(self, tool: str, args: dict, who: str = "web-claude") -> dict:
        return self.disp.handle_rpc(who, {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        })["result"]

    def text(self, tool: str, args: dict, who: str = "web-claude") -> str:
        res = self.call(tool, args, who)
        self.assertFalse(res["isError"], res["content"][0]["text"])
        return res["content"][0]["text"]

    def error(self, tool: str, args: dict, who: str = "web-claude") -> dict:
        res = self.call(tool, args, who)
        self.assertTrue(res["isError"], res["content"][0]["text"])
        err = json.loads(res["content"][0]["text"])
        self.assertTrue(err.get("message") and err.get("next_step"), err)
        return err

    def handle(self, text: str) -> str:
        """One identifier. The hash every read already shows opens its snapshot."""
        return re.search(r"\(hash ([0-9a-f]{16})\)", text).group(1)


class HandlesTest(Base):
    def test_every_read_hands_out_a_handle_that_is_its_revision(self):
        for tool, args in (("read_file", {"path": "loja.py"}), ("read_outline", {"path": "loja.py"}),
                           ("read_lines", {"path": "loja.py", "start_line": 1, "end_line": 2})):
            cid = self.handle(self.text(tool, args))
            self.assertIn("somar", self.text("query_context", {"context_id": cid, "query": "somar"}), tool)
        found = re.search(r"\[context_id=([0-9a-f]{12})\]", self.text("search_code", {"query": "somar"}))
        self.assertIn("somar", self.text("read_chunk", {"context_id": found[1], "chunk_id": "c1"}))

    def test_snapshot_is_immutable_and_says_when_the_source_moved(self):
        cid = self.handle(self.text("read_file", {"path": "loja.py"}))
        first = self.text("read_chunk", {"context_id": cid, "chunk_id": "c1"})
        self.assertIn("return a + b", first)
        self.assertNotIn("Desatualizado", first)
        (self.ws / "loja.py").write_text(CODE.replace("a + b", "a - b"), encoding="utf-8")
        after = self.text("read_chunk", {"context_id": cid, "chunk_id": "c1"})
        self.assertIn("return a + b", after)
        self.assertNotIn("a - b", after)
        self.assertIn("Desatualizado", after)
        self.assertIn("return a + b", self.text("query_context", {"context_id": cid, "query": "a + b"}))

    def test_handle_never_keeps_revoked_access(self):
        cid = self.handle(self.text("read_file", {"path": "loja.py"}))
        args = {"context_id": cid, "chunk_id": "c1"}
        self.assertEqual(self.error("read_chunk", args, who="web-gpt")["code"], "GH-CTX-03")
        self.st.update_identity("web-claude", subfolder="sub")
        self.assertEqual(self.error("read_chunk", args)["code"], "GH-CTX-05")
        self.st.update_identity("web-claude", subfolder="", scopes=["write"])
        self.assertEqual(self.error("read_chunk", args)["error"], "no_scope_read")

    def test_unknown_chunk_and_context_name_the_next_step(self):
        cid = self.handle(self.text("read_file", {"path": "loja.py"}))
        self.assertIn("c1", self.error("read_chunk", {"context_id": cid, "chunk_id": "c9"})["next_step"])
        for unknown in ("000000000000", "0000000000000000"):
            self.error("query_context", {"context_id": unknown, "query": "x"})

    def test_a_slice_of_a_private_key_is_redacted(self):
        body = "-----BEGIN PRIVATE KEY-----\nQUJDREVGRw==\nSEGREDOSEGREDO\n-----END PRIVATE KEY-----\nfim\n"
        (self.ws / "chave.txt").write_text(body, encoding="utf-8")
        text = self.text("read_lines", {"path": "chave.txt", "start_line": 2, "end_line": 3})
        self.assertNotIn("SEGREDO", text)
        cid = self.handle(text)
        self.assertNotIn("SEGREDO", self.text("read_chunk", {"context_id": cid, "chunk_id": "c1"}))


class PlanTest(Base):
    def test_one_call_locates_slices_filters_and_aggregates_with_provenance(self):
        text = self.text("context_query", {"steps": [
            {"op": "symbol", "name": "somar"},
            {"op": "slice", "path": "loja.py", "symbol": "fechar"},
            {"op": "group", "path": "app.log"},
            {"op": "json", "path": "dados.json", "select": "itens", "count_by": "cat"},
        ]})
        for needle in ("## 1 symbol · 1 de 1 ocorrências", "5-6: def somar(a, b)", "## 2 slice · loja.py (hash ", "-- alvo: fechar", "-- chamado: somar", "-- chamador: relatorio",
                       "-- tipo: Pedido", "(×48)", "ERROR falha no pedido 7", '{"cat":"a","n":6}',
                       "linhas em", "itens · truncado: não"):
            self.assertIn(needle, text)
        cid = self.handle(text)
        self.assertIn("somar", self.text("query_context", {"context_id": cid, "query": "somar"}))

    def test_anything_outside_the_closed_list_is_refused_before_running(self):
        for steps in ([{"op": "eval", "code": "1+1"}], [{"op": "lines", "path": "loja.py", "start": 1, "exec": "x"}],
                      [{"op": "lines", "path": "loja.py"}], [], [{"op": "find", "text": "a"}] * 7, "find"):
            err = self.error("context_query", {"steps": steps})
            self.assertEqual(err["code"], "GH-CTX-01", steps)

    def test_limits_answer_with_a_name(self):
        with mock.patch.object(context_engine, "MAX_FILES", 1):
            err = self.error("context_query", {"steps": [{"op": "find", "text": "pedido"}]})
        self.assertEqual(err["code"], "GH-CTX-02")
        self.assertIn("arquivos", err["message"])

    def test_plan_cannot_leave_the_approved_folder(self):
        err = self.error("context_query", {"steps": [{"op": "lines", "path": "..\\home\\config.json", "start": 1}]})
        self.assertIn(err["error"], ("path_escape", "protected_path"))

    def test_read_scope_is_required(self):
        self.st.update_identity("web-claude", scopes=["write"])
        self.assertEqual(self.error("context_query", {"steps": [{"op": "find", "text": "a"}]})["error"],
                         "no_scope_read")


class PushdownTest(Base):
    def setUp(self) -> None:
        super().setUp()
        self.st.update_identity("web-claude", scopes=list(policy.SCOPES))
        self.disp.approval_handler = lambda *a, **k: (True, "")

    def run_script(self, body: str) -> str:
        (self.ws / "saida.py").write_text(body, encoding="utf-8")
        return self.text("run_terminal", {"command": "python saida.py"})

    def test_failure_stays_literal_and_full_output_stays_pageable(self):
        text = self.run_script(
            "for i in range(600):\n    print(f'compilando modulo {i} ok')\n"
            "print('FAIL test_total: esperado 10, veio 7')\n"
            "for i in range(600):\n    print(f'compilando modulo {i} ok')\n")
        self.assertIn("FAIL test_total: esperado 10, veio 7", text)
        self.assertIn("(×", text)
        log_id = re.search(r"read_file\(path='(chk_\w+)'", text).group(1)
        pages, offset = "", 0
        while offset is not None:
            res = self.call("read_file", {"path": log_id, "offset": offset})
            pages += res["content"][0]["text"].split("\n", 1)[1]
            meta = res["structuredContent"]
            offset = meta["offset"] + meta["bytes_read"] if meta["truncated"] else None
        self.assertEqual(pages.count("compilando modulo 599 ok"), 2)

    def test_errors_that_do_not_fit_are_counted_out_loud(self):
        text = self.run_script("for i in range(900):\n    print(f'ERROR falha distinta {chr(97 + i % 26)}{i}' + 'x' * 60)\n")
        self.assertRegex(text, r"ATENÇÃO: \d+ linhas de erro não couberam")

    def test_test_runs_state_passed_and_failed(self):
        text = self.run_script("print('test session starts')\nprint('FAILED t.py::a - assert 1 == 2')\n"
                               "print('==== 1 failed, 4 passed in 0.1s ====')\nraise SystemExit(1)\n")
        self.assertIn("Testes: 4 passaram, 1 falharam.", text)
        self.assertIn("FAILED t.py::a - assert 1 == 2", text)


class DenseTest(Base):
    ROWS = [{"id": i, "nome": f"item|{i}\n\"x\"", "tags": [i], "ativo": i % 2 == 0, "nota": None} for i in range(20)]

    def test_round_trip_is_lossless(self):
        for value in (self.ROWS, {"total": 20, "itens": self.ROWS, "outros": self.ROWS[:3]},
                      self.ROWS[:2] + [{"so_este": 1}], [1, 2, 3], {"a": 1}, [{"campo_longo": ""}] * 5):
            dense = envelope.render_value(value)
            self.assertEqual(envelope.parse_dense(dense), value)
        dense = envelope.render_value(self.ROWS)
        self.assertTrue(dense.startswith("#tabela "))
        self.assertLess(len(dense), len(envelope.compact_json(self.ROWS)) * 0.85)

    def test_listing_and_search_show_what_reading_would_cost(self):
        (self.ws / "app.min.js").write_text("var a=1;" * 500, encoding="utf-8")
        (self.ws / "yarn.lock").write_text("x\n", encoding="utf-8")
        (self.ws / "gen.py").write_text("# @generated\nZZQ = 1\n", encoding="utf-8")
        text = self.text("list_directory", {})
        for needle in ("4000 B · ", "1 linhas · minificado", "1 linhas · lock", "2 linhas · gerado"):
            self.assertIn(needle, text)
        self.assertIn("2 linhas · gerado", self.text("search_code", {"query": "ZZQ"}))


class RereadTest(Base):
    def setUp(self) -> None:
        super().setUp()
        self.body = self.text("read_file", {"path": "loja.py"})
        self.hash = re.search(r"hash ([0-9a-f]{16})", self.body).group(1)

    def enable(self) -> None:
        self.st.config["conditional_reread"] = True

    def reread(self, **extra) -> str:
        return self.text("read_file", {"path": "loja.py", "if_none_match": self.hash, **extra})

    def test_flag_is_off_by_default_and_then_the_whole_content_comes_back(self):
        self.assertNotIn("conditional_reread", self.st.config)
        self.assertIn("return a + b", self.reread())

    def test_matching_hash_answers_with_a_semantic_anchor_never_a_bare_hash(self):
        self.enable()
        text = self.reread()
        self.assertNotIn("return a + b", text)
        for needle in ("Sem mudança", "loja.py · 14 linhas", "somar L5-6", "releia sem if_none_match", self.hash):
            self.assertIn(needle, text)
        self.assertIn("return a + b", self.text("read_file", {"path": "loja.py"}))
        self.assertIn("return a + b", self.text("read_file", {"path": "loja.py", "if_none_match": "0" * 16}))

    def test_a_patch_of_a_patch_is_refused(self):
        self.enable()
        big = CODE + "".join(f"\n\ndef f{i}():\n    return {i}\n" for i in range(60))
        (self.ws / "loja.py").write_text(big, encoding="utf-8")
        self.hash = re.search(r"hash ([0-9a-f]{16})", self.text("read_file", {"path": "loja.py"})).group(1)
        (self.ws / "loja.py").write_text(big.replace("a + b", "a - b"), encoding="utf-8")
        first = self.reread()
        self.assertIn("Delta de", first)
        second_hash = re.search(r"hash ([0-9a-f]{16})", first).group(1)
        (self.ws / "loja.py").write_text(big.replace("a + b", "a * b"), encoding="utf-8")
        second = self.text("read_file", {"path": "loja.py", "if_none_match": second_hash})
        self.assertNotIn("Delta de", second)
        self.assertIn("return a * b", second)
        self.assertIn("class Pedido", second)

    def test_after_the_budget_the_full_content_is_sent_again(self):
        self.enable()
        with mock.patch.object(context_engine, "REREAD_MAX_TURNS", 2):
            self.assertIn("Sem mudança", self.reread())
            self.assertIn("Sem mudança", self.reread())
            self.assertIn("return a + b", self.reread())
        with mock.patch.object(context_engine, "REREAD_MAX_BYTES", 10):
            self.assertIn("return a + b", self.reread())

    def test_another_ai_or_a_hash_never_delivered_gets_everything(self):
        self.enable()
        text = self.text("read_file", {"path": "loja.py", "if_none_match": self.hash}, who="web-gpt")
        self.assertIn("return a + b", text)

    def test_read_lines_follows_the_same_rule(self):
        args = {"path": "loja.py", "start_line": 5, "end_line": 6}
        self.text("read_lines", args)
        self.assertIn("return a + b", self.text("read_lines", {**args, "if_none_match": self.hash}))
        self.enable()
        self.assertIn("Sem mudança", self.text("read_lines", {**args, "if_none_match": self.hash}))
        other = {"path": "loja.py", "start_line": 9, "end_line": 10, "if_none_match": self.hash}
        self.assertIn("return somar", self.text("read_lines", other))


class CacheTest(Base):
    STEP = {"steps": [{"op": "slice", "path": "loja.py", "symbol": "fechar"}]}

    def hits(self, args=None, who="web-claude") -> int:
        seen, real = [], self.disp.context.cached_op

        def spy(*a):
            out = real(*a)
            seen.append(out[1])
            return out

        with mock.patch.object(self.disp.context, "cached_op", spy):
            res = self.call("context_query", args or self.STEP, who)
        self.assertFalse(res["isError"], res["content"][0]["text"])
        return sum(seen)

    def test_cache_only_avoids_recomputing_and_always_returns_the_content(self):
        first = self.text("context_query", self.STEP)
        self.assertEqual(self.hits(), 1)
        self.assertEqual(self.text("context_query", self.STEP), first)

    def test_source_params_and_scope_invalidate(self):
        self.assertEqual(self.hits(), 0)
        self.assertEqual(self.hits(who="web-gpt"), 0, "two authorization scopes never share an entry")
        self.assertEqual(self.hits({"steps": [{"op": "slice", "path": "loja.py", "symbol": "somar"}]}), 0)
        (self.ws / "loja.py").write_text(CODE + "\n# mudou\n", encoding="utf-8")
        self.assertEqual(self.hits(), 0)
        self.st.update_identity("web-claude", scopes=["read"])
        self.assertEqual(self.hits(), 0)
        with mock.patch.object(context_engine, "ENGINE_VERSION", "outra"):
            self.assertEqual(self.hits(), 0)


if __name__ == "__main__":
    unittest.main()
