"""A client that hands the model only content[0].text can do the whole work.

Each test names a value that exists in the workspace (a file, a line, a passage) and asks
for it in the text, never in structuredContent. The last class is that client: it drops
structuredContent on arrival and lists, searches, reads and edits with what is left.
"""
from __future__ import annotations

import re
import tempfile
import time
import unittest
from pathlib import Path

from gatehouse import economy, mcp_server, store

RULES = ("import os\n\nLIMITE = 10\n\n\nclass Regra:\n    def valida(self, x):\n        return x > LIMITE\n\n\n"
         "def aplica(v):\n    return Regra().valida(v)\n")


class _Case(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="gh_")
        self.addCleanup(td.cleanup)
        home = Path(td.name)
        self.ws = home / "workspace"
        self.dir = self.ws / "sessoes" / "longa-103"
        (self.dir / "__pycache__").mkdir(parents=True)
        (self.dir / "regras.py").write_bytes(RULES.encode())
        (self.dir / "test_app.py").write_bytes(b"from regras import aplica\n\nassert aplica(11)\n")
        self.st = store.Store(home)
        self.st.set_root(str(self.ws))
        for who in ("web-claude", "outra"):
            self.st.create_identity(who, preset="dev")
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.disp.approval_handler = lambda *a, **k: (True, "ok")

    def raw(self, tool, who="web-claude", **args):
        res = self.disp.handle_rpc(who, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                         "params": {"name": tool, "arguments": args}})["result"]
        self.assertFalse(res["isError"], res["content"][0]["text"])
        return res

    def text(self, tool, who="web-claude", **args):
        return self.raw(tool, who, **args)["content"][0]["text"]

    def hash_of(self, name, who="web-claude"):
        return re.search(r"hash ([0-9a-f]{16})", self.text("read_file", who, path=f"sessoes/longa-103/{name}"))[1]


class TestPayloadIsInTheText(_Case):
    def test_list_directory_names_type_and_size(self):
        t = self.text("list_directory", path="sessoes/longa-103")
        self.assertRegex(t, r"(?m)^\[DIR\] __pycache__")
        self.assertRegex(t, rf"(?m)^regras\.py · {len(RULES)} B")
        self.assertRegex(t, r"(?m)^test_app\.py · \d+ B")

    def test_list_directory_page_says_where_the_rest_is(self):
        t = self.text("list_directory", path="sessoes/longa-103", limit=2)
        self.assertNotIn("test_app.py", t)
        self.assertIn("offset=2", t)
        self.assertIn("test_app.py", self.text("list_directory", path="sessoes/longa-103", limit=2, offset=2))

    def test_list_directory_unchanged_and_delta_say_so(self):
        self.st.config["conditional_reread"] = True
        etag = re.search(r"etag ([0-9a-f]{16})", self.text("list_directory", path="sessoes/longa-103"))[1]
        self.assertIn("Sem mudança em sessoes/longa-103", self.text("list_directory", path="sessoes/longa-103", if_none_match=etag))
        (self.dir / "novo.txt").write_text("x", encoding="utf-8")
        t = self.text("list_directory", path="sessoes/longa-103", if_none_match=etag)
        self.assertRegex(t, r"Novos:\nnovo\.txt · 1 B")

    def test_search_code_gives_path_line_and_passage(self):
        t = self.text("search_code", query="aplica")
        self.assertRegex(t, r"(?m)^sessoes/longa-103/regras\.py\n(?:\d+: .*\n)*11: def aplica\(v\):\n12:     return Regra\(\)\.valida\(v\)$")
        self.assertRegex(t, r"(?m)^sessoes/longa-103/test_app\.py\n1: from regras import aplica\n3: assert aplica\(11\)$")
        self.assertIn("sessoes/longa-103/regras.py:11-12 def aplica(v)", t)
        self.assertIn("imported_by: sessoes/longa-103/regras.py ← sessoes/longa-103/test_app.py", t)
        for noise in ("«", "»", '{"path"', "\\n"):
            self.assertNotIn(noise, t)

    def test_search_code_line_numbers_are_the_files(self):
        body = "".join(f"valor_{i} = {i}\r\n" for i in range(300)) + "agulha = 1\r\n" + "fim = 0\r\n" * 50
        (self.ws / "longo.py").write_bytes(body.encode())
        self.assertIn("\n301: agulha = 1\n", self.text("search_code", query="agulha"))
        self.assertEqual(economy.number_snippet("…b c\nd…", "a b c\nd e"), "1: …b c\n2: d…")
        self.assertEqual(economy.number_snippet("sumiu", "outro texto"), "sumiu", "no number is better than a wrong one")

    def test_search_code_still_masks_secrets(self):
        key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANsegredoxyz\n-----END PRIVATE KEY-----\n"
        (self.ws / "cofre.txt").write_bytes(f"marcador\n{key}api_key = 'sk-ant-api03-{'a' * 40}'\n".encode())
        t = self.text("search_code", query="marcador")
        self.assertIn("cofre.txt", t)
        self.assertNotIn("segredoxyz", t)
        self.assertNotIn("a" * 40, t)

    def test_search_code_semantic_fallback_is_said(self):
        self.assertIn("Busca semântica indisponível", self.text("search_code", query="aplica", mode="semantic"))

    def test_read_file_read_lines_and_outline(self):
        path = "sessoes/longa-103/regras.py"
        self.assertTrue(self.text("read_file", path=path).endswith(RULES))
        t = self.text("read_lines", path=path, start_line=6, end_line=8)
        self.assertIn("linhas 6-8", t)
        self.assertIn("class Regra:\n    def valida(self, x):\n        return x > LIMITE", t)
        self.assertNotIn("def aplica", t)
        t = self.text("read_outline", path=path)
        self.assertIn("6-8 class Regra", t)
        self.assertIn("11-12 def aplica(v)", t)

    def test_read_chunk_query_context_and_context_query(self):
        path, h = "sessoes/longa-103/regras.py", self.hash_of("regras.py")
        self.assertIn("LIMITE = 10", self.text("read_chunk", context_id=h, chunk_id="c1"))
        self.assertIn("8:         return x > LIMITE", self.text("query_context", context_id=h, query="x > LIMITE"))
        t = self.text("context_query", steps=[{"op": "find", "text": "aplica("}, {"op": "lines", "path": path, "start": 3, "end": 3}])
        self.assertIn("11: def aplica(v):", t)
        self.assertIn("LIMITE = 10", t)

    def test_get_config_names_tools_limits_and_skills(self):
        t = self.text("get_config")
        for piece in ("run_terminal", "search_code", "60/min", "1200/h", "comando 120 s", "perfil total", "revisao-de-codigo"):
            self.assertIn(piece, t)
        self.assertNotIn("fora dela", t)
        self.st.update_identity("web-claude", allow_outside_root=True)
        self.assertIn("também liberou caminhos fora dela", self.text("get_config"))

    def test_tool_describe_skill_list_and_skill_load(self):
        t = self.text("tool_describe", name="edit_file")
        self.assertIn("expected_hash", t)
        self.assertIn("old_text", t)
        self.assertIn("read_file:", self.text("tool_describe"))
        self.assertIn("revisao-de-codigo", self.text("skill_list"))
        self.assertIn("## Fluxo obrigatório", self.text("skill_load", name="revisao-de-codigo"))

    def test_write_tools_confirm_file_and_hash(self):
        self.assertRegex(self.text("write_file", path="a.txt", content="oi\n"), r"a\.txt gravado, 3 B \(hash [0-9a-f]{16}\)")
        self.assertRegex(self.text("edit_file", path="sessoes/longa-103/regras.py", old_text="LIMITE = 10", new_text="LIMITE = 12",
                                   expected_hash=self.hash_of("regras.py")), r"regras\.py editado \(hash [0-9a-f]{16}\) Sem cópia para desfazer\.\nlinha 3")
        self.assertIn("Renomeado a.txt para b.txt. Sem cópia para desfazer.", self.text("rename_file", src="a.txt", dst="b.txt"))
        self.st.update_identity("web-claude", undo_copies=True)
        self.assertRegex(self.text("delete_file", path="b.txt"), r"b\.txt removido \(snapshot snap_\w+\)")

    def test_conflict_with_another_ai_is_said(self):
        path = "sessoes/longa-103/regras.py"
        self.text("edit_file", "outra", path=path, old_text="LIMITE = 10", new_text="LIMITE = 11", expected_hash=self.hash_of("regras.py", "outra"))
        t = self.text("edit_file", path=path, old_text="LIMITE = 11", new_text="LIMITE = 12", expected_hash=self.hash_of("regras.py"))
        self.assertIn("Aviso: outra alterou este arquivo há menos de 1 minuto", t)

    def test_encoding_is_said_only_when_it_matters(self):
        (self.ws / "antigo.txt").write_bytes("ação".encode("cp1252"))
        (self.ws / "dados.bin").write_bytes(bytes(range(32)) * 8)
        self.assertIn("Codificação Windows-1252, mantida nas edições.", self.text("read_file", path="antigo.txt"))
        self.assertIn("Arquivo binário: só leitura.", self.text("read_file", path="dados.bin"))
        self.assertNotIn("odificação", self.text("read_file", path="sessoes/longa-103/regras.py"))

    def test_terminal_and_job_output(self):
        self.assertIn("ola_do_terminal", self.text("run_terminal", command="Write-Output ola_do_terminal"))
        job = re.search(r"job_id (job_\w+)", self.text("run_job", command="Write-Output ola_da_tarefa"))[1]
        deadline = time.monotonic() + 20
        while "running" in (t := self.text("job_status", job_id=job)) and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertIn("ola_da_tarefa", t)

    def test_structured_content_kept_its_fields(self):
        s = self.raw("search_code", query="aplica")["structuredContent"]
        self.assertEqual(s["imported_by"], {"sessoes/longa-103/regras.py": ["sessoes/longa-103/test_app.py"]})
        s = self.raw("get_config")["structuredContent"]
        self.assertTrue({"tools", "skills", "limits", "scopes", "root", "session_profile"} <= set(s))


class TestTextOnlyClient(_Case):
    """structuredContent is dropped on arrival; every argument comes out of a previous text."""

    def test_list_search_read_edit_with_the_text_alone(self):
        folder = "sessoes/longa-103"
        names = re.findall(r"(?m)^(\S+\.py) · ", self.text("list_directory", path=folder))
        self.assertEqual(names, ["regras.py", "test_app.py"])

        found = self.text("search_code", query="LIMITE")
        path, number, line = re.search(r"(?m)^(\S+)\n(?:\d+: .*\n)*?(\d+): (LIMITE = \d+)$", found).groups()
        self.assertEqual(path, f"{folder}/{names[0]}")

        page = self.text("read_lines", path=path, start_line=int(number), end_line=int(number))
        head, body = page.split("\n", 1)
        self.assertEqual(body.strip(), line, "the passage in the search is the real line")
        known = re.search(r"hash ([0-9a-f]{16})", head)[1]

        done = self.text("edit_file", path=path, old_text=line, new_text="LIMITE = 20", expected_hash=known)
        new = re.search(r"editado \(hash ([0-9a-f]{16})\).*\nlinha (\d+)", done)
        self.assertEqual(new[2], number)

        again = self.text("edit_file", path=path, old_text="LIMITE = 20", new_text="LIMITE = 21", expected_hash=new[1])
        self.assertIn("editado", again, "the hash in the answer is enough for the next edit")
        self.assertIn("LIMITE = 21\n", (self.ws / path).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
