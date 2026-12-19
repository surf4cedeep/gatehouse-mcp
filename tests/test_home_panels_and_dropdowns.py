"""Home panels, blurred fading topnav, 3-entry navigation and viewport-safe dropdowns."""
from __future__ import annotations

import json
import re
import tempfile
import unittest
import urllib.request
from pathlib import Path

from gatehouse import mcp_server, sessions, store, ui_budget, web_api

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "gatehouse" / "ui"


def _api(base: str, cookie: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Cookie": cookie, "Origin": base}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=8) as r:
        return r.status, json.loads(r.read())


class TestPanelsDropdowns(unittest.TestCase):
    def setUp(self):
        self.html = (UI / "index.html").read_text(encoding="utf-8")
        self.css = (UI / "app.css").read_text(encoding="utf-8")
        self.js = (UI / "app.js").read_text(encoding="utf-8")

    def test_items_1_to_4_home_hero_live_presence_pendentes_and_openviking_eco_panel(self):
        rh_start = self.js.index("function renderHome()")
        rh_end = self.js.index("function renderAIs()", rh_start)
        rh = self.js[rh_start:rh_end]

        # 1. Hero has NO loose status line or economy between title and orb
        self.assertNotIn("v11-sub", rh)
        self.assertNotIn("savings_pct", rh)

        # 2. Live presence panel: working now (1 or multiple) or last worked; plain language, no raw tool names
        self.assertIn("workingNow", rh)
        self.assertIn("TRABALHANDO AGORA", rh)
        self.assertIn("Última a trabalhar", rh)
        self.assertIn("humanizeActivity", rh)
        self.assertEqual(mcp_server._human_summary("read_file", {}), "leu um arquivo")
        self.assertEqual(mcp_server._human_summary("read_file", {"path": "C:/a/b/notas.txt"}), "leu notas.txt")
        self.assertEqual(mcp_server._human_summary("ov__search", {}), "consultou a memória")
        self.assertNotIn("usou ", mcp_server._human_summary("ov__write", {}))

        # 3. Pendentes always visible in center lifted panel
        self.assertIn('"PENDENTES"', rh)
        self.assertIn('"Nada esperando você"', rh)
        self.assertIn("desfazer disponível", rh)

        # 4. Discreet Gatehouse-only Economy panel (plain-language token estimate)
        self.assertIn("ECONOMIA", rh)
        self.assertIn("session_tokens_saved_est", rh)
        self.assertNotIn("26,8×", rh)
        self.assertNotIn("Filesystem MCP", rh)
        self.assertNotIn("Desktop Cmd.", rh)
        self.assertNotIn("% economizado", rh)

    def test_items_5_7_8_blur_fade_topnav_portal_dropdowns_and_three_nav_entries(self):
        # 5. Seamless top wash at scroll=0, feathered blur fade on scroll
        self.assertIn(".topnav{position:absolute;top:0;left:0;right:0;", self.css)
        self.assertIn(".top-chrome-blur{", self.css)
        self.assertIn(".top-chrome-blur.is-scrolled{opacity:1}", self.css)
        self.assertIn("backdrop-filter:blur(22px)", self.css)
        self.assertIn("mask-image:linear-gradient(180deg,#000 0%,", self.css)

        # 7. Portal dropdowns outside scroll/backdrop-filter containers + safeBottom above .cmd-wrap
        self.assertIn('id="dd-portal"', self.html)
        self.assertIn(".dd-portal{position:fixed;inset:0;pointer-events:none;z-index:260}", self.css)
        self.assertIn('const portal = $("#dd-portal");', self.js)
        self.assertIn('const cmdRect = $(".cmd-wrap")?.getBoundingClientRect();', self.js)
        self.assertIn("safeBottom", self.js)
        self.assertIn("spaceAbove >= spaceBelow", self.js)
        self.assertIn("menu._ownerDd", self.js)

        # 8. Three entries: INÍCIO · IAS · CONFIGURAÇÕES
        top_navs = re.findall(r'class="tn-link[^"]*"\s+data-nav="([^"]+)"', self.html)
        self.assertEqual(top_navs, ["home", "ais", "settings"])
        for sub in ("Configurações", "Controle", "Economia", "Rede", "Clientes", "Memória", "Guia"):
            self.assertIn(f'"{sub}"', self.js)

    def test_command_bar_focus_and_gzip_budget(self):
        self.assertIn(".cmd-bar:focus-within{", self.css)
        self.assertLessEqual(ui_budget.ui_gzip_breakdown()["total_gzip"], 40960)

    def test_backend_live_working_flag_and_human_hydration(self):
        with tempfile.TemporaryDirectory(prefix="gh_") as td:
            home = Path(td)
            st = store.Store(home)
            st.ensure_default_workspace()
            _, key = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
            sess_mgr = sessions.SessionManager(home)
            disp = mcp_server.MCPDispatcher(st)
            router = web_api.WebAppRouter(st, sess_mgr, disp)
            srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            _, raw_sess = sess_mgr._create_session(label="test", origin="local")
            cookie = f"gh_session={raw_sess}"
            try:
                # Write a file via MCP so activity is recorded in plain Portuguese and marked working
                req = urllib.request.Request(
                    f"{base}/mcp",
                    data=json.dumps({
                        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "write_file", "arguments": {"path": "oi.txt", "content": "ola", "mode": "create"}},
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=8) as r:
                    self.assertEqual(r.status, 200)

                sc, state_d = _api(base, cookie, "GET", "/api/state")
                self.assertEqual(sc, 200)
                cl = next(x for x in state_d["identities"] if x["name"] == "web-claude")
                self.assertTrue(cl["working"])
                self.assertEqual(cl["last_activity"]["summary"], "criou oi.txt")
                self.assertNotIn("write_file", cl["last_activity"]["summary"])

                # Hydrated ActivityLog from audit.jsonl also uses plain Portuguese (never "usou write_file")
                hyd = web_api.ActivityLog(audit_file=home / "audit" / "audit.jsonl")
                self.assertTrue(hyd.recent(5))
                self.assertNotIn("usou ", hyd.recent(5)[0]["summary"])
                self.assertNotIn("write_file", hyd.recent(5)[0]["summary"])
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
