"""Native tool content reaches web AIs through content.text.

The Claude web client hands the model only content.text, never structuredContent, so a
read_file answered with metadata alone was useless. Every case goes through tools/call
(MCPDispatcher._tool_result), the path a real client takes.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from gatehouse import envelope, mcp_server, policy, store
from tests.ledger import last_call

FIRST = "A primeira frase fala do farol roxo."


class NativeTextTest(unittest.TestCase):
    def setUp(self) -> None:
        td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, td, True)
        self.ws = td / "ws"
        (self.ws / "pasta").mkdir(parents=True)
        (self.ws / "pasta" / "relatorio.txt").write_text("x", encoding="utf-8")
        (self.ws / "teste_leitura.txt").write_text(f"{FIRST}\nSegunda linha.\n", encoding="utf-8")
        self.big = "".join(f"linha {i:05d} do arquivo grande ação\n" for i in range(3000))
        (self.ws / "grande.txt").write_bytes(self.big.encode("utf-8"))
        (self.ws / "mod.py").write_text("def alvo_do_teste():\n    return 'marcador_busca'\n", encoding="utf-8")
        st = store.Store(td / "home")
        st.set_root(str(self.ws))
        st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        st.update_identity("web-claude", scopes=list(policy.SCOPES))
        self.disp = mcp_server.MCPDispatcher(st)
        self.disp.approval_handler = lambda *a, **k: (True, "")

    def _call(self, tool: str, args: dict) -> dict:
        resp = self.disp.handle_rpc("web-claude", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        })
        res = resp["result"]
        self.assertFalse(res["isError"], res["content"][0]["text"])
        return res

    @staticmethod
    def _text(res: dict) -> str:
        return res["content"][0]["text"]

    def test_a_read_file_and_read_lines_carry_the_content(self):
        for tool, args in (("read_file", {"path": "teste_leitura.txt"}),
                           ("read_lines", {"path": "teste_leitura.txt", "start_line": 1, "end_line": 1})):
            res = self._call(tool, args)
            self.assertIn(FIRST, self._text(res))
            self.assertIn(res["structuredContent"]["content_hash"], self._text(res))

    def test_b_large_file_is_cut_with_real_bytes_and_can_be_read_whole(self):
        total = len(self.big.encode("utf-8"))
        parts, offset = [], 0
        while offset is not None:
            res = self._call("read_file", {"path": "grande.txt", "offset": offset})
            sc, text = res["structuredContent"], self._text(res)
            head, body = text.split("\n", 1)
            self.assertLessEqual(len(body.encode("utf-8")), envelope.NATIVE_TEXT_MAX_BYTES)
            self.assertIn(f"{len(body.encode('utf-8'))} B", head)
            if sc.get("next_offset") is not None:
                self.assertIn(str(total), head)
                self.assertIn(f"offset={sc['next_offset']}", head)
            # A forced cut and its continuations are not economy.
            self.assertEqual(last_call(self.disp)["bytes_saved"], 0)
            parts.append(body)
            offset = sc.get("next_offset")
        self.assertGreater(len(parts), 1)
        self.assertEqual("".join(parts), self.big)

    def test_b_read_lines_over_the_ceiling_says_where_to_continue(self):
        res = self._call("read_lines", {"path": "grande.txt", "start_line": 1, "end_line": 400})
        self.assertNotIn("next_start_line", res["structuredContent"])
        (self.ws / "largo.txt").write_text(("y" * 500 + "\n") * 200, encoding="utf-8")
        res = self._call("read_lines", {"path": "largo.txt", "start_line": 1, "end_line": 200})
        nxt = res["structuredContent"]["next_start_line"]
        self.assertIn(f"start_line={nxt}", self._text(res))
        self.assertEqual(last_call(self.disp)["bytes_saved"], 0)

    def test_b_body_with_no_line_break_stays_reachable_through_chunks(self):
        line = "z" * (envelope.NATIVE_TEXT_MAX_BYTES + 5000) + "FIMDALINHA"
        (self.ws / "uma_linha.txt").write_text(line, encoding="utf-8")
        res = self._call("read_lines", {"path": "uma_linha.txt", "start_line": 1})
        sc = res["structuredContent"]
        self.assertIn("Resposta cortada", self._text(res))
        self.assertIn(sc["chunk_id"], self._text(res))
        self.assertEqual(last_call(self.disp)["bytes_saved"], 0)
        page = self._call("read_terminal_log", {"log_id": sc["chunk_id"], "offset": envelope.NATIVE_TEXT_MAX_BYTES})
        self.assertIn("FIMDALINHA", self._text(page))

    def test_c_listing_search_and_outline_carry_their_rows(self):
        self.assertIn("relatorio.txt · 1 B", self._text(self._call("list_directory", {"path": "pasta"})))
        self.assertIn("mod.py", self._text(self._call("search_code", {"query": "marcador_busca"})))
        self.assertIn("alvo_do_teste", self._text(self._call("read_outline", {"path": "mod.py"})))
        self.assertIn("alvo_do_teste", self._text(self._call("read_file", {"path": "mod.py", "mode": "outline"})))

    def test_c_terminal_and_job_carry_output(self):
        res = self._call("run_terminal", {"command": "Write-Output saida_do_terminal"})
        self.assertIn("saida_do_terminal", self._text(res))
        job = self._call("run_job", {"command": "Write-Output saida_da_tarefa"})
        job_id = job["structuredContent"]["job_id"]
        self.assertIn(job_id, self._text(job))
        for _ in range(100):
            res = self._call("job_status", {"job_id": job_id, "if_none_match": str(_)})
            if res["structuredContent"]["status"] != "running":
                break
            time.sleep(0.2)
        self.assertIn("saida_da_tarefa", self._text(res))

    def test_c_reread_delta_carries_the_diff(self):
        self.disp.store.config["conditional_reread"] = True
        h = self._call("read_file", {"path": "teste_leitura.txt"})["structuredContent"]["content_hash"]
        body = "".join(f"linha estavel {i}\n" for i in range(50))
        (self.ws / "delta.txt").write_text(body, encoding="utf-8")
        h = self._call("read_file", {"path": "delta.txt"})["structuredContent"]["content_hash"]
        (self.ws / "delta.txt").write_text(body.replace("estavel 25", "MUDOU"), encoding="utf-8")
        res = self._call("read_file", {"path": "delta.txt", "if_none_match": h})
        self.assertTrue(res["structuredContent"]["delta"])
        self.assertIn("+linha MUDOU", self._text(res))

    def test_e_body_is_not_duplicated(self):
        cases = (("read_file", {"path": "teste_leitura.txt"}, "farol roxo"),
                 ("list_directory", {"path": "pasta"}, "relatorio.txt"),
                 ("search_code", {"query": "marcador_busca"}, "def alvo_do_teste"),
                 ("run_terminal", {"command": "Write-Output ('saida' + '_unica')"}, "saida_unica"))
        for tool, args, needle in cases:
            res = self._call(tool, args)
            self.assertIn(needle, self._text(res), tool)
            self.assertNotIn(needle, json.dumps(res["structuredContent"], ensure_ascii=False), tool)
            for key in envelope.NATIVE_BODY_KEYS[tool]:
                self.assertNotIn(key, res["structuredContent"], tool)

    def test_errors_are_unchanged(self):
        resp = self.disp.handle_rpc("web-claude", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "nao_existe.txt"}},
        })["result"]
        self.assertTrue(resp["isError"])
        self.assertEqual(json.loads(resp["content"][0]["text"])["error"], "not_found")


if __name__ == "__main__":
    unittest.main()
