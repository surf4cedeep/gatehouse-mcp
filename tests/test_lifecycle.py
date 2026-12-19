"""Nothing starts by itself; closing / killing the app leaves zero processes."""
import ast
import ctypes
import subprocess
import sys
import textwrap
import time
import unittest
import uuid
from ctypes import wintypes

from gatehouse import audit, cleanup, paths, procs
from tests._util import ROOT, TempHome, py_sources

SYNCHRONIZE = 0x00100000
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.OpenProcess.restype = wintypes.HANDLE
_k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_k32.CloseHandle.argtypes = [wintypes.HANDLE]


def wait_dead(pid, timeout_ms=10000) -> bool:
    h = _k32.OpenProcess(SYNCHRONIZE, False, pid)
    if not h:
        return True  # already gone
    try:
        return _k32.WaitForSingleObject(h, timeout_ms) == 0
    finally:
        _k32.CloseHandle(h)


FORBIDDEN_STRINGS = [
    "schtasks", "Register-ScheduledTask", "New-ScheduledTask", "New-Service",
    "CreateServiceW", "CreateServiceA", "sc.exe create", "shell:startup",
    r"Start Menu\Programs\Startup", "RunOnce",
]


class NothingStartsAlone(unittest.TestCase):
    def test_no_autostart_mechanisms_in_source(self):
        hits = []
        for path in py_sources():
            src = path.read_text(encoding="utf-8")
            for s in FORBIDDEN_STRINGS:
                if s.lower() in src.lower():
                    hits.append(f"{path.name}: {s}")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr in {"SetValue", "SetValueEx", "CreateKey", "CreateKeyEx"}:
                    hits.append(f"{path.name}:{node.lineno} registry write {node.func.attr}")
        self.assertEqual(hits, [])

    def test_no_autostart_setting_exists(self):
        for path in py_sources():
            src = path.read_text(encoding="utf-8").lower()
            for word in ("autostart_enabled", "start_with_windows", "iniciar_com_windows"):
                self.assertNotIn(word, src, path.name)

    def test_no_edge_app_launcher_in_source(self):
        for path in py_sources():
            src = path.read_text(encoding="utf-8").lower()
            self.assertNotIn("--app=", src, f"Edge --app prohibited (decision #2): {path.name}")
            self.assertNotIn("msedge.exe", src, f"Edge launcher prohibited (decision #2): {path.name}")


class LegacyCleanup(TempHome):
    def setUp(self):
        super().setUp()
        import winreg
        self.winreg = winreg
        self.subkey = rf"Software\GatehouseTest\Run-{uuid.uuid4().hex[:8]}"
        k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.subkey)
        winreg.SetValueEx(k, "GatehouseMCP", 0, winreg.REG_SZ, r"C:\secret\path\gatehouse.exe --flag")
        winreg.SetValueEx(k, "OtherApp", 0, winreg.REG_SZ, "keep")
        k.Close()

    def tearDown(self):
        try:
            self.winreg.DeleteKey(self.winreg.HKEY_CURRENT_USER, self.subkey)
            self.winreg.DeleteKey(self.winreg.HKEY_CURRENT_USER, r"Software\GatehouseTest")
        except OSError:
            pass
        super().tearDown()

    def test_removes_once_audits_without_value(self):
        removed = cleanup.run_once(self.subkey)
        self.assertEqual(removed, ["GatehouseMCP"])
        with self.winreg.OpenKey(self.winreg.HKEY_CURRENT_USER, self.subkey) as k:
            self.assertEqual(self.winreg.QueryValueEx(k, "OtherApp")[0], "keep")
            with self.assertRaises(OSError):
                self.winreg.QueryValueEx(k, "GatehouseMCP")
        raw = paths.audit_file().read_text(encoding="utf-8")
        self.assertIn("legacy_autostart_removed", raw)
        self.assertNotIn("secret", raw)
        self.assertNotIn("gatehouse.exe", raw)
        # second run is a no-op even if the value reappears
        with self.winreg.OpenKey(self.winreg.HKEY_CURRENT_USER, self.subkey, 0,
                                 self.winreg.KEY_SET_VALUE) as k:
            self.winreg.SetValueEx(k, "GatehouseMCP", 0, self.winreg.REG_SZ, "x")
        self.assertEqual(cleanup.run_once(self.subkey), [])


PARENT = textwrap.dedent("""
    import sys, time
    sys.path.insert(0, {root!r})
    from gatehouse import procs
    j = procs.job(); assert j.adopt_self()
    c = procs.spawn_hidden([sys.executable, "-c", "import time; time.sleep(120)"])
    print(c.pid, flush=True)
    if {mode!r} == "exit":
        sys.exit(0)
    time.sleep(120)
""")


class JobObjectLifecycle(TempHome):
    def _run_parent(self, mode):
        import threading
        p = procs.spawn_hidden([sys.executable, "-c", PARENT.format(root=str(ROOT), mode=mode)])
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.stdout.close(), p.stderr.close()))
        box = []
        t = threading.Thread(target=lambda: box.append(p.stdout.readline()), daemon=True)
        t.start()
        t.join(20)
        if not box:
            p.kill()
            self.fail(f"parent printed nothing; stderr={p.stderr.read()[:800]!r}")
        line = box[0].decode().strip()
        if not line.isdigit():
            p.kill()
            self.fail(f"parent output: {line!r} {p.stderr.read()[:500]!r}")
        return p, int(line)

    def test_killing_parent_kills_child(self):
        p, child = self._run_parent("hang")
        self.assertFalse(wait_dead(child, 300), "child should be alive while parent lives")
        p.kill()  # TerminateProcess: the hardest death, no cleanup code runs
        self.assertTrue(wait_dead(child), "child survived the parent")

    def test_closing_app_leaves_zero_processes(self):
        p, child = self._run_parent("exit")
        p.wait(30)
        self.assertTrue(wait_dead(child), "child survived normal exit")

    def test_child_is_in_job(self):
        j = procs.JobObject()
        c = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                             **procs.hidden_kwargs())
        try:
            self.assertTrue(j.assign_pid(c.pid))
            self.assertTrue(j.contains_pid(c.pid))
            j.close()
            self.assertTrue(wait_dead(c.pid), "closing the job must kill members")
        finally:
            if c.poll() is None:
                c.kill()


class AuditRedaction(TempHome):
    def test_secret_fields_never_written(self):
        audit.record("x", who="ia", key="SECRET1", token="SECRET2", content="SECRET3",
                     path="a.txt", nested={"password": "SECRET4", "ok": 1})
        raw = paths.audit_file().read_text(encoding="utf-8")
        self.assertNotIn("SECRET", raw)
        self.assertIn("a.txt", raw)
        self.assertEqual(audit.read_all()[0]["details"]["nested"], {"ok": 1})


if __name__ == "__main__":
    unittest.main()
