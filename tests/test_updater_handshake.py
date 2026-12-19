"""Tests (Item 7): paired shell/core version handshake & atomic updater."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from gatehouse import __version__, watchdog

ROOT = Path(__file__).resolve().parent.parent


class PairedUpdaterAndHandshakeTests(unittest.TestCase):
    def test_shell_and_core_versions_match_exactly(self):
        cargo = (ROOT / "src-tauri" / "Cargo.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.MULTILINE)
        self.assertIsNotNone(m)
        cargo_ver = m.group(1)
        tauri_cfg = json.loads((ROOT / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
        self.assertEqual(__version__, cargo_ver)
        self.assertEqual(__version__, tauri_cfg["version"])

    def test_shell_enforces_version_handshake_on_core_announcement(self):
        main_rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        app_py = (ROOT / "gatehouse" / "app.py").read_text(encoding="utf-8")
        self.assertIn("check_version_handshake", main_rs)
        self.assertIn('"version": __version__', app_py)

    def test_simulated_paired_update_and_rollback(self):
        tmp = Path(tempfile.mkdtemp(prefix="gh_upd_"))
        try:
            cur = tmp / "Gatehouse.exe"
            new_ok = tmp / "Gatehouse-new.exe"
            cur.write_bytes(b"old-paired-binary-0.2.0")
            new_ok.write_bytes(b"new-paired-binary-0.2.1")
            sha_new = hashlib.sha256(new_ok.read_bytes()).hexdigest()

            # 1) Failed health check -> rolls back intact
            r_fail = watchdog.apply_update_with_rollback(cur, new_ok, sha_new, health_check_fn=lambda: False)
            self.assertFalse(r_fail["ok"])
            self.assertTrue(r_fail["rolled_back"])
            self.assertEqual(cur.read_bytes(), b"old-paired-binary-0.2.0")

            # 2) Passing health check -> swaps cleanly
            r_ok = watchdog.apply_update_with_rollback(cur, new_ok, sha_new, health_check_fn=lambda: True)
            self.assertTrue(r_ok["ok"])
            self.assertFalse(r_ok["rolled_back"])
            self.assertEqual(cur.read_bytes(), b"new-paired-binary-0.2.1")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
