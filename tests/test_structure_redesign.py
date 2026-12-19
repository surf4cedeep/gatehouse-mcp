"""True v11 3-layer composition, topnav without rail/sidebar, invisible economy, full inventory."""
import gzip
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "gatehouse" / "ui"


class TestStructureRedesign(unittest.TestCase):
    def setUp(self):
        self.html = (UI / "index.html").read_text(encoding="utf-8")
        self.css = (UI / "app.css").read_text(encoding="utf-8")
        self.js = (UI / "app.js").read_text(encoding="utf-8")

    def test_parte_a_no_rail_no_sidebar_and_3_item_topnav(self):
        # 2. Zero left icon rail and zero fixed AI sidebar (no duplication)
        self.assertNotIn('class="rail"', self.html)
        self.assertNotIn('class="sidebar"', self.html)
        self.assertNotIn('id="sb-list"', self.html)
        self.assertNotIn("renderSidebar", self.js)

        # Top navigation: Início, IAs, Configurações
        top_navs = re.findall(r'class="tn-link[^"]*"\s+data-nav="([^"]+)"', self.html)
        self.assertEqual(top_navs, ["home", "ais", "settings"])
        self.assertNotIn('data-nav="economy"', self.html)

        # Legacy sub-routes (including economy) map into Settings tabs
        self.assertIn("function navigateTo(target)", self.js)
        for sub in ("geral", "control", "economy", "network", "clients", "memory", "guide"):
            self.assertIn(f'"{sub}"', self.js)
        self.assertIn("data-settings-tab=", self.js)

    def test_parte_b_v11_three_layer_composition_and_invisible_economy(self):
        # 1 & 3. Home and scenes have true 3-layer v11 composition:
        # Layer 1: giant translucent outline word; Layer 2: luminous central orb+keyhole;
        # Layer 3: foreground glass panels at staggered heights (.is-lifted)
        for tok in (
            ".v11-stage{",
            ".v11-bg-word{",
            "-webkit-text-stroke:1.5px",
            ".v11-orb{",
            ".v11-keyhole{",
            ".v11-panels{",
            ".v11-panel{",
            ".v11-panel.is-lifted{transform:translateY(-22px)",
            "@keyframes sceneIn",
            ".scene.is-enter{animation:sceneIn",
        ):
            self.assertIn(tok, self.css, f"Missing v11 composition CSS: {tok}")

        self.assertIn('<div class="v11-bg-word" aria-hidden="true">GATEHOUSE</div>', self.js)
        self.assertIn('class="v11-keyhole"', self.js)
        self.assertIn('<div class="v11-panels">', self.js)
        self.assertIn('is-lifted', self.js)

        # 4. Invisible economy: discreet plain-language panel on Home, budget on AI page, full detail in Settings > Economy
        self.assertIn("Limite por hora (estimativa)", self.js)
        self.assertIn('else if (settingsTab === "economy") body = await renderEconomyBody();', self.js)
        self.assertIn("eco-bars", self.css)

        self.assertNotIn("chat-bubble", self.js)
        self.assertNotIn("chat-bubble", self.css)

    def test_parte_c_complete_function_inventory_gzip_budget_and_guarantees(self):
        # Gzip shell budget strictly <= 40,960 B for the panel
        from gatehouse import ui_budget
        shell_gz = ui_budget.ui_gzip_breakdown()["total_gzip"]
        self.assertLessEqual(shell_gz, 40960, f"UI gzip {shell_gz} > 40960")

        # Every existing function still has a live destination
        required_controls = [
            "btn-add-ai",          # Add AI (topnav)
            'data-ctl="restart"',  # Restart
            'data-ctl="stop"',     # Turn off
            "data-apr-yes=",       # Approve
            "data-apr-no=",        # Deny
            "data-restore-snap=",  # 1-click Undo (Control + AI page)
            "dd-ai-mem",           # AI Memory policy
            "dd-ai-apr",           # AI Human approval (Sempre/Sensível/Nenhuma)
            "dd-ai-lim",           # AI Rate limit (4 tiers)
            "chk-ai-outside",      # Allow outside root
            "btn-rename-ai",       # Rename AI
            "btn-remove-ai",       # Remove AI
            "btn-sim",             # Permission simulator
            "dd-session-profile",  # Global session profile (Settings > Control)
            "btn-change-root",     # Change root folder (Settings > Geral/Control)
            "data-net-mode=",      # Network transport (Settings > Rede)
            "data-ts-login=",      # Embedded Tailscale login (Settings > Rede)
            "btn-mc-create",       # Manual OAuth client (Settings > Clientes)
            "btn-oa-purge",        # Purge revoked OAuth clients
            "data-agg-toggle=",    # MCP aggregates / OpenViking (Settings > Memória)
            "btn-selftest",        # Verify installation (Settings > Guia)
            "btn-rev-all-sess",    # Active sessions (Settings > Geral)
            "data-budget-save=",   # Token budget (AI page + Settings > Economia)
            "cmd-palette",         # Global command bar
            "ai-search",           # Filter AIs in IAs scene
        ]
        for ctrl in required_controls:
            found = (ctrl in self.js) or (ctrl in self.html)
            self.assertTrue(found, f"Function missing from the inventory: {ctrl}")

        # Guarantees: viewport dropdowns, >=44px, rounded window
        self.assertIn('if (ev.key === "Escape")', self.js)
        self.assertIn("positionDropdownMenu", self.js)
        self.assertNotIn("<select", self.js)
        self.assertIn("min-height:44px", self.css)
        cfg = json.loads((ROOT / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
        self.assertFalse(cfg["app"]["windows"][0]["decorations"])
        self.assertTrue(cfg["app"]["windows"][0]["transparent"])


if __name__ == "__main__":
    unittest.main()
