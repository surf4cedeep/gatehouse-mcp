"""Full English.

Named tests:
- test_item9_translation_key_scan_every_key_has_en_and_pt: automatic scan of every
  Portuguese text that reaches the screen (app.js, HTML pages, Python texts shown in the
  panel, guided errors, toasts, tray, native dialogs, startup errors); a key without
  English fails, and so does an empty English or Portuguese side.
- test_item9_english_captures_of_every_section: captures of every section, the first-use
  steps and the login pages in English at the proof sizes, with no Portuguese left on
  screen (runs build/i18n_capture.py with headless Edge; set GH_I18N_CAPTURE=1 — CI runs
  it in its own step).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from gatehouse import i18n_scan, mcp_server, ui_budget

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "gatehouse" / "ui"


class TestEnglish(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = i18n_scan.load_dict()

    def test_item9_translation_key_scan_every_key_has_en_and_pt(self):
        miss = i18n_scan.missing(self.d)
        self.assertEqual(miss, {}, f"Texto em português sem inglês em i18n-en.json: {miss}")
        shell = i18n_scan.shell_missing()
        self.assertEqual(shell, {}, f"Texto da casca sem par em src-tauri/src/i18n.rs: {shell}")
        for pt, en in list(self.d["exact"].items()) + [tuple(x) for x in self.d["tpl"]]:
            self.assertTrue(pt.strip(), "chave PT-BR vazia")
            self.assertTrue(en.strip(), f"inglês vazio para {pt!r}")
            self.assertEqual(sorted(re.findall(r"\{\d+\}", pt)), sorted(re.findall(r"\{\d+\}", en)),
                             f"lacunas diferentes entre PT-BR e EN: {pt!r}")
        for pt, en in i18n_scan.shell_pairs():
            self.assertTrue(pt.strip() and en.strip(), f"par vazio na casca: {pt!r}")
            self.assertEqual(pt.count("{}"), en.count("{}"), f"lacunas diferentes na casca: {pt!r}")
        # the scan really sees the screen: a few known texts from each source are keys
        keys = set().union(*i18n_scan.screen_keys().values())
        for k in ("Aprovar", "Desfazer", "Pasta aprovada", "Nenhuma alteração foi feita.", "Conectar minha rede"):
            self.assertIn(k, keys)

    def test_item9_missing_key_fails_the_scan(self):
        broken = {"exact": {k: v for k, v in self.d["exact"].items() if k != "Pasta aprovada"},
                  "tpl": self.d["tpl"], "same": self.d["same"]}
        miss = i18n_scan.missing(broken)
        self.assertIn("Pasta aprovada", sum(miss.values(), []))

    def test_item9_tool_names_and_error_codes_do_not_change(self):
        tools = {spec["name"] for _scope, spec in mcp_server.BUILTIN_TOOLS}
        for pt, en in list(self.d["exact"].items()) + [tuple(x) for x in self.d["tpl"]]:
            for code in re.findall(r"GH-[A-Z]+-\d+", pt):
                self.assertIn(code, en, f"código {code} mudou na tradução de {pt!r}")
            for name in tools:
                if re.search(rf"\b{re.escape(name)}\b", pt):
                    self.assertIn(name, en, f"ferramenta {name} mudou na tradução de {pt!r}")

    def test_item9_every_page_loads_the_translator(self):
        for page in ("index.html", "login.html", "ts-login.html"):
            html = (UI / page).read_text(encoding="utf-8")
            self.assertIn('<script src="/ui/i18n.js"></script>', html, page)
        js = (UI / "i18n.js").read_text(encoding="utf-8")
        self.assertIn('fetch("/ui/i18n-en.json"', js)
        self.assertIn("MutationObserver", js)
        # the translator counts in the shell budget it ships with
        self.assertIn("i18n.js", ui_budget.ui_gzip_breakdown()["files"])

    def test_item9_language_follows_system_on_first_open_and_manual_choice_persists(self):
        api = (ROOT / "gatehouse" / "web_api.py").read_text(encoding="utf-8")
        self.assertRegex(api, r'"lang":\s*""')  # nothing saved = follow the system
        app = (UI / "app.js").read_text(encoding="utf-8")
        self.assertIn('lang=state.prefs?.lang||window.GH_I18N?.sys()', app)
        self.assertIn('postAct("/api/prefs",{lang:e.dataset.setLang})', app)
        js = (UI / "i18n.js").read_text(encoding="utf-8")
        self.assertIn('navigator.language', js)
        rs = (ROOT / "src-tauri" / "src" / "i18n.rs").read_text(encoding="utf-8")
        self.assertIn("GetUserDefaultUILanguage", rs)
        self.assertIn('"set_ui_lang"', (ROOT / "src-tauri" / "build.rs").read_text(encoding="utf-8"))
        caps = json.loads((ROOT / "src-tauri" / "capabilities" / "default.json").read_text(encoding="utf-8"))
        self.assertIn("allow-set-ui-lang", caps["permissions"])

    def test_item9_english_captures_of_every_section(self):
        if os.environ.get("GH_I18N_CAPTURE") != "1":
            self.skipTest("set GH_I18N_CAPTURE=1 to run the English captures (CI runs them in their own step)")
        if not any(Path(p).exists() for p in (
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe")) and not shutil.which("msedge"):
            self.skipTest("Microsoft Edge not found")
        res = subprocess.run([sys.executable, str(ROOT / "build" / "i18n_capture.py")], cwd=str(ROOT),
                             capture_output=True, text=True, encoding="utf-8", timeout=900)
        self.assertEqual(res.returncode, 0, res.stdout[-4000:] + res.stderr[-2000:])
        rep = json.loads((ROOT / "teste-zero" / "i18n-en" / "report.json").read_text(encoding="utf-8"))
        sections = {c["section"] for c in rep["captures"]}
        for s in ("onboarding-1", "onboarding-2", "onboarding-3", "home", "ais", "ai/web-claude", "settings",
                  "control", "economy", "network", "clients", "memory", "skills", "guide", "login", "ts-login"):
            self.assertIn(s, sections)
        self.assertEqual({c["size"] for c in rep["captures"]}, {"960x640", "1200x820", "971x980", "1600x900"})
        self.assertFalse(any(c["pt_residue"] for c in rep["captures"]))
        self.assertEqual(rep["first_open"]["html_lang"], "en")
        self.assertEqual(rep["manual_switch"]["saved"], "en")


if __name__ == "__main__":
    unittest.main()
