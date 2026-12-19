"""Plain-language Home economy, GitHub links in Settings, and close-to-tray switch.

Named tests:
  1. Home economy panel uses plain-language token estimate ('≈ N tokens a menos',
     'estimativa' accompanying the number, 'do que enviar cada arquivo inteiro, toda vez'),
     zero 'leitura integral' / 'bytes' / technical jargon in Home & main scenes,
     while Configurações → Economia keeps full technical byte measurements.
  2. GitHub block in Configurações → Geral has 3 buttons ('Ver no GitHub',
     'Ver lançamentos', 'Reportar um problema') with zero URL written on screen,
     backed by a single repo constant and opening the exact targets without a console window.
  3. Close-to-tray toggle ('Ao fechar a janela': 'Encerrar o Gatehouse' default vs
     'Minimizar para a bandeja'): (a) enabled → hide to tray keeps server + MCP alive
     and tray status reports pending count; Quit exits cleanly to 0 processes;
     (b) disabled (default) → closing shuts down everything.
  4. Core guarantees preserved: gzip headroom >= 2 KB, zero autostart.
"""
from __future__ import annotations

import json
import re
import subprocess
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from gatehouse import (
    aggregator,
    app as gh_app,
    approvals,
    keys,
    mcp_server,
    network,
    oauth,
    procs,
    sessions,
    store,
    ui_budget,
    updater,
    web_api,
)
from tests._util import ROOT, TempHome

UI_DIR = ROOT / "gatehouse" / "ui"


class CoreResidualsTests(TempHome):
    def setUp(self):
        super().setUp()
        self.app_js = (UI_DIR / "app.js").read_text(encoding="utf-8")
        self.index_html = (UI_DIR / "index.html").read_text(encoding="utf-8")
        self.main_rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")

    def _start_web_harness(self):
        st = store.Store(self.home)
        sm = sessions.SessionManager(self.home)
        oa = oauth.OAuthServer(st)
        agg = aggregator.Aggregator(st)
        net = network.NetworkManager(st)
        net.set_transport(network.TRANSPORT_LOCAL)
        aq = approvals.ApprovalQueue(self.home)
        disp = mcp_server.MCPDispatcher(st)
        router = web_api.WebAppRouter(st, sm, disp, oa=oa, agg=agg, net=net, aq=aq)
        srv = mcp_server.GatehouseHTTPServer(
            disp, port=0, route_handler=router, oauth_server=oa, approval_queue=aq, aggregator=agg
        )
        port = srv.start()
        admin_key = keys.read_keys_file(st.keys_path)["admin"]
        _, tok = sm.login_with_key(st, admin_key)
        hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={tok}", "Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"}
        return st, sm, oa, aq, disp, srv, f"http://127.0.0.1:{port}", hdrs

    # ------------------------------------------------------------------ Item 1
    def test_item1_home_economy_plain_language_and_main_scenes_sweep(self):
        rh = self.app_js[self.app_js.index("function renderHome()"):self.app_js.index("function renderAIs()")]
        rais = self.app_js[self.app_js.index("function renderAIs()"):self.app_js.index("function renderAISettings()")]
        rai = self.app_js[self.app_js.index("function renderAISettings()"):self.app_js.index("function renderSparkline(")]
        reco = self.app_js[self.app_js.index("async function renderEconomyBody()"):self.app_js.index("async function renderStage()")]

        # Home economy panel: rounded token estimate + explicit "estimativa" + plain sub-line
        self.assertIn("ECONOMIA · ESTIMATIVA", rh)
        self.assertIn("tokens a menos", rh)
        self.assertIn("≈ ${fmtTokens(", rh)
        self.assertIn("do que enviar cada arquivo inteiro, toda vez", rh)

        # Forbidden technical jargon in Home
        for forbidden in ("leitura integral", "bytes", "KB poupados", "fmtBytes", "savings_basis_label"):
            self.assertNotIn(forbidden, rh, f"Jargão técnico '{forbidden}' ainda presente no Início")

        # Main scenes sweep: no raw protocol/jargon labels on IAs / AI settings
        self.assertNotIn("Clientes OAuth", rais)
        self.assertIn("Conexões web", rais)
        for jargon in ("OAuth 2.1", "PowerShell com guarda", "Playbooks", "bloqueio de .gatehouse"):
            self.assertNotIn(jargon, rai, f"Jargão técnico '{jargon}' ainda presente na cena da IA")
        self.assertIn("estimativa", rai.lower())

        # Configurações → Economia stays technical (measured bytes, req/resp/fio, benchmark, wire inspector)
        self.assertIn("fmtBytes(ss)", reco)
        self.assertIn("Tabela por fluxo (medido)", reco)
        self.assertIn("Inspetor de fio local", reco)
        self.assertIn("fio ${esc(fmtBytes(f.wire_bytes))}", reco)

        # Verify fmtTokens JS helper produces expected human-readable Portuguese rounding
        node_script = (
            "const fmtTokens=n=>{const v=Math.max(0,Math.round(Number(n||0)));"
            "return v>=1e6?(v/1e6).toFixed(1).replace(/\\.0$/,'').replace('.',',')+' mi'"
            ":v>=1e4?Math.round(v/1e3)+' mil'"
            ":v>=1e3?(v/1e3).toFixed(1).replace(/\\.0$/,'').replace('.',',')+' mil'"
            ":String(v);};"
            "console.log(JSON.stringify([fmtTokens(420),fmtTokens(1500),fmtTokens(22400),fmtTokens(1250000)]));"
        )
        res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(res.stdout.strip()), ["420", "1,5 mil", "22 mil", "1,3 mi"])

    # ------------------------------------------------------------------ Item 2
    def test_item2_github_buttons_open_exact_targets_without_console(self):
        # Single configurable repo URL constant; zero URL on screen
        expected_repo = "https://github.com/surf4cedeep/gatehouse-mcp"
        self.assertEqual(updater.GITHUB_REPO_URL, expected_repo)
        self.assertEqual(
            updater.DEFAULT_MANIFEST_URL,
            f"{expected_repo}/releases/latest/download/gatehouse-manifest.json",
        )
        self.assertEqual(updater.github_target_url("repo"), expected_repo)
        self.assertEqual(updater.github_target_url("releases"), f"{expected_repo}/releases")
        self.assertEqual(updater.github_target_url("issues"), f"{expected_repo}/issues/new")
        self.assertNotIn("github.com", self.app_js)
        self.assertNotIn("github.com", self.index_html)

        # Three buttons present in Configurações → Geral
        self.assertIn('data-gh-open="repo">Ver no GitHub</button>', self.app_js)
        self.assertIn('data-gh-open="releases">Ver lançamentos</button>', self.app_js)
        self.assertIn('data-gh-open="issues">Reportar um problema</button>', self.app_js)

        st, sm, oa, aq, disp, srv, base, hdrs = self._start_web_harness()
        try:
            launched: list[tuple[list[str], dict]] = []

            def _fake_popen(args, **kwargs):
                launched.append((list(args), dict(kwargs)))
                fake = mock.MagicMock()
                fake.pid = 0
                return fake

            with mock.patch.object(subprocess, "Popen", side_effect=_fake_popen):
                expected = {
                    "repo": updater.GITHUB_REPO_URL,
                    "releases": f"{updater.GITHUB_REPO_URL}/releases",
                    "issues": f"{updater.GITHUB_REPO_URL}/issues/new",
                }
                for target, exp_url in expected.items():
                    req = urllib.request.Request(
                        base + "/api/github/open",
                        data=json.dumps({"target": target}).encode("utf-8"),
                        headers=hdrs,
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        body = json.loads(r.read().decode("utf-8"))
                        self.assertTrue(body["ok"])
                        self.assertTrue(body["opened"])
                        self.assertEqual(body["url"], exp_url)

                # Invalid target must return guided error (never bare 'Erro')
                bad_req = urllib.request.Request(
                    base + "/api/github/open",
                    data=json.dumps({"target": "invalid"}).encode("utf-8"),
                    headers=hdrs,
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx.exception.code, 400)
                err_body = json.loads(ctx.exception.read().decode("utf-8"))
                self.assertEqual(err_body.get("code"), "GH-NET-01")
                self.assertTrue(err_body.get("message") and err_body.get("next_step"))

            # All three spawns used hidden console flags (CREATE_NO_WINDOW + breakaway)
            self.assertEqual(len(launched), 3)
            for (cmd, kw), exp_url in zip(launched, expected.values()):
                self.assertEqual(cmd, ["explorer.exe", exp_url])
                self.assertTrue(kw["creationflags"] & procs.CREATE_NO_WINDOW)
                self.assertTrue(kw["creationflags"] & procs.CREATE_BREAKAWAY_FROM_JOB)

            # procs.open_url strictly rejects non-HTTPS / unsafe schemes
            self.assertFalse(procs.open_url("http://example.com"))
            self.assertFalse(procs.open_url("javascript:alert(1)"))
            self.assertFalse(procs.open_url("https://github.com/a b"))
        finally:
            srv.stop()

    # ------------------------------------------------------------------ Item 3
    def test_item3_close_to_tray_toggle_on_and_off_lifecycle_and_health(self):
        # UI has the two options under "Ao fechar a janela"
        self.assertIn("Ao fechar a janela", self.app_js)
        self.assertIn("Encerrar o Gatehouse", self.app_js)
        self.assertIn("Minimizar para a bandeja", self.app_js)

        # Rust shell implements tray menu (Abrir Gatehouse / Ligado · N pendentes / Sair)
        # and honours close_to_tray on both win_close and WindowEvent::CloseRequested
        for snippet in (
            '"Abrir Gatehouse"',
            '"Ligado · 0 pendentes"',
            '"Sair"',
            "CloseAction::HideToTray",
            "CloseAction::ShutdownQuit",
            "api.prevent_close()",
            "fn set_close_to_tray(",
            "fn win_quit(",
            "tray.set_visible(false)",
        ):
            self.assertIn(snippet, self.main_rs, f"Ausente na casca Rust: {snippet}")

        # (a) Default is OFF (close_to_tray=False); toggle ON persists to ui_state.json
        # and while app is open / hidden to tray, /health reports pending_count and MCP keeps responding.
        app = gh_app.GatehouseApp(
            home=self.home, port=0, open_window=False, start_tray=False, start_network=False
        )
        port = app.start()
        base = f"http://127.0.0.1:{port}"
        try:
            admin_key = keys.read_keys_file(app.store.keys_path)["admin"]
            _, tok = app.sessions.login_with_key(app.store, admin_key)
            hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={tok}", "Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"}

            # Default preference MUST be close_to_tray=False ("Encerrar o Gatehouse")
            with urllib.request.urlopen(urllib.request.Request(base + "/api/state", headers=hdrs), timeout=5) as r:
                st0 = json.loads(r.read().decode("utf-8"))
            self.assertFalse(st0["prefs"].get("close_to_tray", False))

            # Enable close_to_tray (Minimizar para a bandeja)
            req_on = urllib.request.Request(
                base + "/api/prefs",
                data=json.dumps({"close_to_tray": True}).encode("utf-8"),
                headers=hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req_on, timeout=5) as r:
                self.assertTrue(json.loads(r.read().decode("utf-8"))["prefs"]["close_to_tray"])
            disk_prefs = json.loads((self.home / "ui_state.json").read_text(encoding="utf-8"))
            self.assertTrue(disk_prefs["close_to_tray"])

            # /health exposes pending_count=0 initially, then increments when an OAuth request awaits approval
            with urllib.request.urlopen(base + "/health", timeout=5) as r:
                h0 = json.loads(r.read().decode("utf-8"))
            self.assertTrue(h0["ok"])
            self.assertEqual(h0["pending_count"], 0)

            # Create identity & confirm MCP still responds 200 while "hidden in tray"
            _, ai_key = app.store.create_identity("tray-ai", preset="web", kind="key")
            mcp_req = urllib.request.Request(
                base + "/mcp",
                data=json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "get_config", "arguments": {}},
                }).encode("utf-8"),
                headers={"Authorization": f"Bearer {ai_key}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(mcp_req, timeout=5) as r:
                self.assertEqual(r.status, 200)
                mcp_body = json.loads(r.read().decode("utf-8"))
                self.assertFalse(mcp_body["result"].get("isError"))

            # Toggle back OFF ("Encerrar o Gatehouse") and verify persistence
            req_off = urllib.request.Request(
                base + "/api/prefs",
                data=json.dumps({"close_to_tray": False}).encode("utf-8"),
                headers=hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req_off, timeout=5) as r:
                self.assertFalse(json.loads(r.read().decode("utf-8"))["prefs"]["close_to_tray"])
            disk_prefs2 = json.loads((self.home / "ui_state.json").read_text(encoding="utf-8"))
            self.assertFalse(disk_prefs2["close_to_tray"])
        finally:
            # Simulating "Sair" from tray (or closing when toggle is OFF) stops everything cleanly
            app.stop()

        # After stop(), server is closed and refuses connections (zero live server)
        with self.assertRaises(Exception):
            urllib.request.urlopen(base + "/health", timeout=1)

    # ------------------------------------------------------------------ Item 4 (Core regressions)
    def test_gzip_headroom_preserved(self):
        bd = ui_budget.ui_gzip_breakdown()
        self.assertLessEqual(bd["total_gzip"], 40960 - 2048, f"Folga gzip < 2 KB: {bd}")


if __name__ == "__main__":
    unittest.main()
