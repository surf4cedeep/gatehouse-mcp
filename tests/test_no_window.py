"""Anti-window: no spawn may ever show a console window."""
import ast
import re
import subprocess
import unittest
from unittest import mock

from gatehouse import procs
from tests._util import ROOT, py_sources

SPAWN_ATTRS = {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
OS_SPAWN = re.compile(r"^(system|popen|startfile|spawn\w*|exec\w*|posix_spawn\w*)$")
WIN_SPAWN = re.compile(r"^(ShellExecute\w*|CreateProcess\w*|WinExec)$")


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def spawn_calls(tree):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        head, _, last = name.rpartition(".")
        if head.endswith("subprocess") and last in SPAWN_ATTRS:
            yield node, name
        elif head == "os" and OS_SPAWN.match(last):
            yield node, name
        elif WIN_SPAWN.match(last):
            yield node, name
        elif last.startswith("create_subprocess_"):
            yield node, name


class AntiWindowScan(unittest.TestCase):
    def test_only_procs_module_spawns(self):
        offenders = []
        for path in py_sources():
            if path.name == "procs.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node, name in spawn_calls(tree):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} {name}")
        self.assertEqual(offenders, [], "spawn outside gatehouse/procs.py: " + ", ".join(offenders))

    def test_every_spawn_in_procs_is_hidden(self):
        path = ROOT / "gatehouse" / "procs.py"
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        found = 0
        for node, name in spawn_calls(tree):
            found += 1
            if name.endswith("ShellExecuteExW"):
                self.assertIn("sei.nShow = SW_HIDE", src)
                self.assertIn('sei.lpVerb = "runas"', src)
                continue
            hidden = any(
                kw.arg is None and (
                    (isinstance(kw.value, ast.Call) and _dotted(kw.value.func).endswith("hidden_kwargs"))
                    or (isinstance(kw.value, ast.Name) and kw.value.id == "kw")
                )
                for kw in node.keywords
            )
            self.assertTrue(hidden, f"procs.py:{node.lineno} {name} without **hidden_kwargs()")
        self.assertGreaterEqual(found, 3)

    def test_go_sidecar_spawns_hide_window(self):
        for path in (ROOT / "net").rglob("*.go") if (ROOT / "net").exists() else []:
            src = path.read_text(encoding="utf-8")
            if "exec.Command" in src:
                self.assertIn("HideWindow", src, f"{path} spawns without HideWindow")


class AntiWindowRuntime(unittest.TestCase):
    def test_hidden_kwargs_flags(self):
        kw = procs.hidden_kwargs()
        self.assertTrue(kw["creationflags"] & procs.CREATE_NO_WINDOW)
        si = kw["startupinfo"]
        self.assertTrue(si.dwFlags & procs.STARTF_USESHOWWINDOW)
        self.assertEqual(si.wShowWindow, procs.SW_HIDE)

    def _captured(self, fn, *a, **k):
        fake = mock.MagicMock()
        fake.pid = 0
        with mock.patch.object(subprocess, "Popen", return_value=fake) as P, \
             mock.patch.object(procs.JobObject, "contains_pid", return_value=True):
            fn(*a, **k)
        return P.call_args.kwargs

    def test_spawn_hidden_passes_flags(self):
        kw = self._captured(procs.spawn_hidden, ["x"])
        self.assertTrue(kw["creationflags"] & procs.CREATE_NO_WINDOW)
        self.assertEqual(kw["startupinfo"].wShowWindow, procs.SW_HIDE)

    def test_updater_is_hidden_and_breaks_away(self):
        kw = self._captured(procs.spawn_detached_updater, ["x"])
        self.assertTrue(kw["creationflags"] & procs.CREATE_NO_WINDOW)
        self.assertTrue(kw["creationflags"] & procs.CREATE_BREAKAWAY_FROM_JOB)
        self.assertEqual(kw["startupinfo"].wShowWindow, procs.SW_HIDE)

    def test_run_hidden_real_child(self):
        import sys
        code, out, err, timed_out = procs.run_hidden([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual((code, out.strip(), timed_out), (0, b"ok", False))

    def test_run_hidden_timeout_kills(self):
        import sys
        code, _, _, timed_out = procs.run_hidden(
            [sys.executable, "-c", "import time; time.sleep(30)"], timeout=1)
        self.assertTrue(timed_out)
        self.assertEqual(code, -1)


if __name__ == "__main__":
    unittest.main()
