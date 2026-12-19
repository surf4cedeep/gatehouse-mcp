"""Visual tokens, glass and pills, scene titles, rounded window, zero old residue."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "gatehouse" / "ui"


class TestVisualRedesign(unittest.TestCase):
    def setUp(self):
        self.css = (UI / "app.css").read_text(encoding="utf-8")
        self.js = (UI / "app.js").read_text(encoding="utf-8")
        self.html = (UI / "index.html").read_text(encoding="utf-8")
        self.login = (UI / "login.html").read_text(encoding="utf-8")
        self.splash = (UI / "splash" / "index.html").read_text(encoding="utf-8")

    def test_parte_a_visual_tokens_glass_pills_and_zero_old_residue(self):
        # 1. Indigo->cyan gradient wash over deep bluish dark + translucent glass + generous radii + pills
        for tok in (
            "--bg-base:#070812",
            "--bg-deep:#0b0e1e",
            "rgba(94,107,255,.22)",
            "rgba(80,216,233,.16)",
            "--glass-1:rgba(255,255,255,.045)",
            "--glass-2:rgba(255,255,255,.068)",
            "--glass-bd:rgba(255,255,255,.11)",
            "--r-md:16px",
            "--r-lg:20px",
            "--r-win:16px",
            "--r-pill:999px",
            "Barlow Condensed",
            "Inter",
        ):
            self.assertIn(tok, self.css, f"Missing token: {tok}")

        # 2. Pill buttons & glass cards & zero native <select>
        m_btn = re.search(r"\.btn\{([^}]+)\}", self.css)
        self.assertIsNotNone(m_btn)
        self.assertIn("border-radius:var(--r-pill)", m_btn.group(1))
        self.assertIn("min-height:44px", m_btn.group(1))
        self.assertNotIn("<select", self.js)
        self.assertNotIn("<select", self.html)

        # Zero old-style hard boxes or chat bubbles
        for legacy in ("#070708", "#101011", "#161618", "#1e1e21", ".chat-bubble", ".chat-row"):
            self.assertNotIn(legacy, self.css, f"Legacy style residue found in app.css: {legacy}")
        self.assertNotIn("chat-bubble", self.js)

        # Login & Splash match new gradient wash + pill/rounded language
        self.assertIn("#070812", self.login)
        self.assertIn("border-radius:999px", self.login)
        self.assertIn("#070812", self.splash)
        self.assertIn("border-radius:16px", self.splash)

    def test_parte_b_all_sections_display_titles_and_home_glass_cards(self):
        # Home: v11 3-layer scene (bg word + luminous orb + foreground glass panels)
        self.assertIn("v11-stage", self.js)
        self.assertIn("v11-panels", self.js)
        self.assertIn("v11-title", self.js)

        # Topnav: Adicionar IA + gradient family avatars (no fixed sidebar)
        self.assertIn('id="btn-add-ai"', self.html)
        self.assertIn("fam-anthropic", self.css)
        self.assertIn("fam-google", self.css)
        self.assertIn("fam-openai", self.css)
        self.assertIn("avatar ${av.cls}", self.js)

        # Major scenes have display v11Head titles + Economia proof numbers inside Settings
        for word in ("IAS", "CONFIGURAÇÕES"):
            self.assertIn(word, self.js)
        self.assertIn("is-hero", self.js)


    def test_parte_c_dropdowns_and_rounded_window(self):
        self.assertIn('if (ev.key === "Escape")', self.js)

        # 8. Dropdowns viewport-aware & targets >= 44px
        self.assertIn("positionDropdownMenu", self.js)
        self.assertIn("min-height:44px", self.css)

        # 9. Frameless transparent window with 16px rounded corners + seamless titlebar
        cfg = json.loads((ROOT / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
        win = cfg["app"]["windows"][0]
        self.assertFalse(win["decorations"])
        self.assertTrue(win["transparent"])
        self.assertIn(".win-titlebar{", self.css)
        self.assertIn("background:transparent", self.css)
        self.assertIn("border-radius:var(--r-win)", self.css)
        self.assertIn("body.is-maximized .window-frame{border-radius:0;border:0}", self.css)
        rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("Color(0, 0, 0, 0)", rs)


if __name__ == "__main__":
    unittest.main()
