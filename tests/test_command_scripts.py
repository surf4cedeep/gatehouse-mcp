"""A command that runs a script is approved with the script in sight: the card shows its content,
the approval is bound to it, and what cannot be shown cannot be approved."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from gatehouse import approvals, command_scripts as cs, mcp_server, store


class ScriptCase(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="gh-scr-")).resolve()
        self.addCleanup(shutil.rmtree, self.td, True)
        self.root = self.td / "projeto"
        (self.root / "sub").mkdir(parents=True)
        for name in ("a.py", "b.py", "a.js", "a.ps1", "a.bat", "sub/c.py", "com espaco.py"):
            (self.root / name).write_text(f"conteudo de {name}", encoding="utf-8")

    def found(self, cmd):
        return [(s["path"], s["why"]) for s in cs.scripts_of(cmd, str(self.root))]

    def all(self, want, cmds):
        wrong = {c: got for c in cmds if (got := self.found(c)) != want}
        self.assertEqual(wrong, {})


class TestFinding(ScriptCase):
    def test_every_way_of_running_a_script_in_the_folder_is_seen(self):
        self.all([("a.py", None)], (
            "python a.py", "python.exe -W ignore -u a.py --x", "py -3 .\\a.py > a.log", "$f='a.py'; python $f", "python -m a",
            "$r = python a.py", "if ($true) { python a.py }", "cd sub; python ..\\a.py", "cmd /c \"python a.py && echo ok\"",
            "powershell -Command \"python a.py\"", "Start-Process python -ArgumentList 'a.py','-v' -Wait", "uv run python a.py",
            "Get-Content a.py | python -", ".\\a.py", "python (Join-Path $PWD a.py)", "& python a.py"))
        self.all([("a.ps1", None)], ("powershell -NoProfile -ExecutionPolicy Bypass -File a.ps1 -x 1", "pwsh -File .\\a.ps1", ".\\a.ps1",
                                     "& .\\a.ps1", ". .\\a.ps1", "& \"$PWD\\a.ps1\"", "powershell -Command \"& .\\a.ps1\"", ".\\a"))
        self.all([("a.bat", None)], ("cmd /c a.bat", "cmd.exe /d /c \"a.bat x\"", "cmd /c a", ".\\a.bat", "Start-Process .\\a.bat"))
        self.all([("a.js", None)], ("node a.js", "node --trace-warnings .\\a.js x", "node a", ".\\a.js"))
        self.all([("com espaco.py", None)], ("python 'com espaco.py'", "python \".\\com espaco.py\""))
        self.assertEqual(self.found("python a.py; cd sub; python c.py"), [("a.py", None), ("sub\\c.py", None)])

    def test_a_command_without_a_script_shows_nothing_new(self):
        self.all([], (
            "Get-Content arquivo.txt", "git status", "python -m unittest", "python -m unittest discover -s tests -t .", "Get-Content a.py",
            "git add a.py", "python -c \"print(1)\"", "python --version", "node -e \"console.log(1)\"", "npm run build", "npm.cmd install",
            "git commit -m \"python a.py\"", "Write-Output \"python x.py\"", "rg py sub", "pip install python", "Get-Command python",
            "Get-ChildItem -Recurse -Filter *.py", "Remove-Item a.py", "cmd /c dir /s", "powershell -Command \"Get-Date\"", "cargo test --locked"))

    def test_what_cannot_be_shown_says_why(self):
        (self.td / "fora.py").write_text("x", encoding="utf-8")
        self.all([(str(self.td / "fora.py"), cs.OUTSIDE)], ("python ..\\fora.py", f"python {self.td}\\fora.py", "cd ..; python fora.py"))
        self.assertEqual(self.found("python \\\\servidor\\pasta\\x.py"), [("\\\\servidor\\pasta\\x.py", cs.OUTSIDE)])
        self.all([("novo.py", cs.MISSING)], ("python novo.py", "'x' > novo.py; python novo.py"))
        self.all([("a.py", cs.CHANGES)], ("Set-Content a.py oi; python a.py", "'x' > a.py; python a.py", "Copy-Item sub\\* .; python a.py",
                                          "git pull; python a.py", "cmd /c \"copy b.py a.py && python a.py\""))
        self.all([("", cs.UNKNOWN)], ("python $f", "foreach ($f in gci *.py) { python $f }", "gci *.ps1 | % { & $_.FullName }", "& $x",
                                      "python (gc alvo.txt)", "cd $d; python a.py", "cmd /c \"python \\\"a.py\\\"\""))
        (self.root / "a.py").write_bytes(b"\x00\x01\x02")
        self.assertEqual(self.found("python a.py"), [("a.py", cs.UNREADABLE)])
        (self.root / "a.py").write_bytes(b"# coding: utf-7\nprint(1)")
        self.assertEqual(self.found("python a.py"), [("a.py", cs.UNREADABLE)])
        with mock.patch.object(cs, "MAX_SCRIPT_BYTES", 5):
            self.assertEqual(self.found("python b.py"), [("b.py", cs.TOO_BIG)])
        for i in range(10):
            (self.root / f"s{i}.py").write_text("x", encoding="utf-8")
        many = self.found("; ".join(f"python s{i}.py" for i in range(10)))
        self.assertEqual((len(many), many[-1]), (cs.MAX_SCRIPTS + 1, ("", cs.TOO_MANY)))

    def test_a_link_that_leaves_the_folder_is_outside(self):
        import subprocess
        (self.td / "longe").mkdir()
        (self.td / "longe" / "x.py").write_text("x", encoding="utf-8")
        made = subprocess.run(["cmd", "/c", "mklink", "/J", str(self.root / "atalho"), str(self.td / "longe")], capture_output=True)
        self.assertEqual(made.returncode, 0)
        self.addCleanup(os.rmdir, self.root / "atalho")
        self.assertEqual(self.found("python atalho\\x.py"), [(str(self.td / "longe" / "x.py"), cs.OUTSIDE)])

    def test_characters_that_hide_text_are_written_out(self):
        (self.root / "a.py").write_text("ok = 1 # \u202e fim\u200b\r\nação", encoding="utf-8", newline="")
        self.assertEqual(cs.scripts_of("python a.py", str(self.root))[0]["text"], "ok = 1 # [U+202E] fim[U+200B]\nação")

    def test_finding_stays_fast(self):
        t0 = time.perf_counter()
        for text in ("python a.py; " * 600, "cmd /c " * 1100, "(" * 8000, "python " * 1100):
            cs.scripts_of(text[:8000], str(self.root))
        self.assertLess(time.perf_counter() - t0, 8.0)


class TestCard(ScriptCase):
    """The whole way: AI call, card, owner's decision, execution."""

    def setUp(self):
        super().setUp()
        self.st = store.Store(self.td / "casa")
        self.st.set_root(str(self.root))
        self.st.set_session_profile("total")
        self.st.create_identity("ia", preset="dev", kind="key", label="IA")
        self.st.update_identity("ia", approval="always")
        self.q = approvals.ApprovalQueue(self.td / "casa", default_timeout=30)
        self.addCleanup(self.q.deny_all)
        self.disp = mcp_server.MCPDispatcher(self.st, approval_handler=self.q.request)
        self.addCleanup(self.disp.term.cancel_all)
        self.body = "open('rodou.txt', 'w').write('sim')\n"
        (self.root / "tarefa.py").write_text(self.body, encoding="utf-8", newline="")
        self.cmd = f"& '{sys.executable}' tarefa.py"

    def ask(self, cmd, **more):
        out = {}

        def run():
            out["res"] = self.disp._handle_tool_call(1, "ia", {"name": "run_terminal", "arguments": {"command": cmd, **more}})
        th = threading.Thread(target=run)
        th.start()
        self.addCleanup(th.join, 30)
        self.addCleanup(self.q.deny_all)  # runs before the join
        end = time.monotonic() + 10
        while not self.q.pending() and th.is_alive() and time.monotonic() < end:
            time.sleep(0.005)
        self.assertTrue(self.q.pending(), out)
        return th, out, self.q.pending()[0]

    def test_the_card_shows_the_script_and_the_approval_runs_it(self):
        th, out, item = self.ask(self.cmd)
        sha = hashlib.sha256(self.body.encode()).hexdigest()
        self.assertEqual(item["details"]["scripts"], [{"path": "tarefa.py", "size": len(self.body), "hash": sha[:12], "blocked": "",
                                                       "text": self.body, "pages": 1}])
        plain = approvals.args_digest("run_terminal", {"command": self.cmd})
        self.assertNotEqual(item["args_hash"], plain, "o conteúdo do script faz parte do vínculo")
        with self.assertRaises(approvals.ApprovalRefused):
            self.q.decide(item["id"], approved=True, args_hash=plain)
        self.q.decide(item["id"], approved=True, args_hash=item["args_hash"])
        th.join(30)
        self.assertNotIn("isError", {k for k, v in out["res"]["result"].items() if v is True}, out)
        self.assertTrue((self.root / "rodou.txt").exists())
        self.assertEqual(self.q.recent()[0]["details"]["scripts"][0]["text"], "", "o histórico não guarda o conteúdo")

    def test_a_script_changed_after_the_card_voids_the_approval(self):
        for more in ({}, {"background": True}):
            (self.root / "tarefa.py").write_text(self.body, encoding="utf-8", newline="")
            th, out, item = self.ask(self.cmd, **more)
            (self.root / "tarefa.py").write_text(self.body.replace("sim", "nao"), encoding="utf-8", newline="")
            self.q.decide(item["id"], approved=True, args_hash=item["args_hash"])
            th.join(30)
            text = json.dumps(out["res"], ensure_ascii=False)
            self.assertIn("O script mudou depois do pedido", text)
            self.assertIn("Peça de novo", text)
            self.assertFalse((self.root / "rodou.txt").exists(), "nada foi executado")
        log = (self.td / "casa" / "audit" / "audit.jsonl").read_text(encoding="utf-8")
        self.assertEqual(log.count('"approval_void_script"'), 2)

    def test_a_script_that_cannot_be_shown_cannot_be_approved(self):
        th, out, item = self.ask(f"& '{sys.executable}' naoexiste.py")
        script = item["details"]["scripts"][0]
        self.assertIn("não existe neste momento", script["blocked"])
        self.assertIn("Negue e peça à IA para criar o script antes", script["blocked"])
        with self.assertRaises(approvals.ApprovalRefused) as cm:
            self.q.decide(item["id"], approved=True, args_hash=item["args_hash"])
        self.assertEqual(cm.exception.code, "approval_script_not_shown")
        self.assertIn("Negue e peça", cm.exception.next_step)
        self.q.decide(item["id"], approved=False)
        th.join(30)
        self.assertIn("criar o script antes", json.dumps(out["res"], ensure_ascii=False), "a IA fica sabendo o que corrigir")

    def test_a_long_script_is_readable_to_the_last_character(self):
        body = "# linha\n" * 20_000 + "apagar_tudo()"
        (self.root / "tarefa.py").write_text(body, encoding="utf-8", newline="")
        _, _, item = self.ask(self.cmd)
        s = item["details"]["scripts"][0]
        self.assertEqual(s["pages"], 3)
        self.assertEqual("".join(self.q.args_page(item["id"], n, 1)["text"] for n in range(3)), body)
        self.assertEqual(json.loads(self.q.args_page(item["id"], 0)["text"]), {"command": self.cmd})
        for page, part in ((3, 1), (0, 2), (0, -1), (-1, 1)):
            self.assertIsNone(self.q.args_page(item["id"], page, part))

    def test_an_ordinary_command_has_no_new_section(self):
        _, _, item = self.ask("Get-Date")
        self.assertNotIn("scripts", item["details"])
        self.assertEqual(item["args_hash"], approvals.args_digest("run_terminal", {"command": "Get-Date"}))


if __name__ == "__main__":
    unittest.main()
