"""Home calibration, seamless titlebar, AI rows and responsive rules."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "gatehouse" / "ui"


class TestCalibration(unittest.TestCase):
    def setUp(self):
        self.html = (UI / "index.html").read_text(encoding="utf-8")
        self.css = (UI / "app.css").read_text(encoding="utf-8")
        self.js = (UI / "app.js").read_text(encoding="utf-8")

    def test_items_1_2_3_home_keyhole_no_sub_simple_economy_and_3_nav(self):
        rh = self.js[self.js.index("function renderHome()"):self.js.index("function renderAIs()")]

        # 1. No loose status line between title and orb; real keyhole SVG (circle + tapered slot) inside orb
        self.assertNotIn("v11-sub", rh)
        self.assertIn('<svg class="v11-keyhole" viewBox="0 0 64 92"><circle cx="32" cy="30" r="18"/><path ', self.js)
        self.assertIn(".v11-orb{position:relative;z-index:1;width:192px;height:192px;margin:16px auto 6px;", self.css)
        self.assertNotIn("margin:-20px auto", self.css)

        # 2. Simple Gatehouse-only Economy panel in plain language (no competitor bars, no 26,8x)
        self.assertIn('v11Panel("nav:economy",et>0?"ECONOMIA · ESTIMATIVA":"ECONOMIA"', rh)
        self.assertIn("session_tokens_saved_est", rh)
        self.assertNotIn("26,8×", self.js)
        self.assertNotIn("Filesystem MCP", self.js)
        self.assertNotIn("Desktop Cmd.", self.js)
        self.assertNotIn(".v11-eco-bars", self.css)

        # 3. Three-entry navigation
        top_navs = re.findall(r'class="tn-link[^"]*"\s+data-nav="([^"]+)"', self.html)
        self.assertEqual(top_navs, ["home", "ais", "settings"])
        self.assertNotIn('data-nav="more"', self.html)
        self.assertIn('id="dd-portal"', self.html)
        self.assertIn("safeBottom", self.js)
        self.assertIn("workingNow", self.js)
        self.assertIn('"PENDENTES"', rh)

    def test_seamless_titlebar_ai_rows_responsive_and_no_hints(self):
        rais = self.js[self.js.index("function renderAIs()"):self.js.index("function renderAISettings()")]

        self.assertIn("--stage-max:960px", self.css)
        self.assertIn("max-width:var(--stage-max)", self.css)

        # 7. Seamless titlebar with zero hairline seam (.top-chrome-blur spans titlebar + topnav)
        self.assertIn('class="top-chrome-blur"', self.html)
        self.assertIn(".top-chrome-blur{position:absolute;top:0;left:0;right:0;height:118px;", self.css)
        self.assertIn(".win-titlebar{position:relative;z-index:200;flex:0 0 34px;height:34px;border:0;", self.css)
        self.assertNotIn(".topnav::before", self.css)

        # 8. IAs scene: "Abrir" button removed; full row opens AI; Pause remains
        self.assertNotIn(">Abrir</button>", rais)
        self.assertIn('data-open-ai="${esc(i.name)}"', rais)
        self.assertIn('data-ai-pause="${esc(i.name)}"', rais)

        # 9. Responsive scaling across 960x640 (max-height:700px), 971x980 (max-width:1040px), 1200x820, 1600x900 (min-width:1440px), maximized
        for mq in ("@media(min-width:1440px)", "@media(max-width:1040px)", "@media(max-height:700px)", "body.is-maximized .window-frame{border-radius:0;border:0}"):
            self.assertIn(mq, self.css, f"Missing responsive rule: {mq}")

        # 10. Zero shortcut text on screen
        for hint in ("Enter envia", "Shift+Enter", "Ctrl+Enter", "pressione Enter"):
            self.assertNotIn(hint, self.js, f"Shortcut hint still visible in UI: {hint}")

    def test_parte0_no_truncated_eco_fallback_and_balanced_title(self):
        """Parte 0 / Item 1+4: texto de economia nao trunca em 971px, titulo balanceado e degrade suave."""
        self.assertNotIn("ativa em segundo plano · detalhes em Configurações", self.js)
        self.assertIn("ativa em segundo plano", self.js)
        self.assertIn("text-wrap:balance", self.css)
        self.assertIn("transparent 74%", self.css)


if __name__ == "__main__":
    unittest.main()
