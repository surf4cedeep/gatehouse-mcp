"""Tests (Item 2): single-instance shell + native Tauri folder picker."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class ShellControlsTests(unittest.TestCase):
    def test_no_ctypes_folder_picker_in_python_core(self):
        for py in (ROOT / "gatehouse").rglob("*.py"):
            src = py.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn("SHBrowseForFolderW", src, f"Forbidden ctypes picker in {py}")
            self.assertNotIn("/api/pick-folder", src, f"Legacy core picker route in {py}")

    def test_tauri_shell_enforces_single_instance_and_dialog(self):
        cargo = (ROOT / "src-tauri" / "Cargo.toml").read_text(encoding="utf-8")
        main_rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        caps = (ROOT / "src-tauri" / "capabilities" / "default.json").read_text(encoding="utf-8")
        app_js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")

        self.assertIn("tauri-plugin-single-instance", cargo)
        self.assertIn("tauri-plugin-dialog", cargo)
        self.assertIn("tauri_plugin_single_instance::init", main_rs)
        self.assertIn("fn pick_folder", main_rs)
        self.assertIn("set_parent", main_rs)
        self.assertIn("dialog:allow-open", caps)
        self.assertIn('invoke("pick_folder"', app_js)


if __name__ == "__main__":
    unittest.main()
