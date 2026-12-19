"""Regression and load tests."""
from __future__ import annotations

import json
import threading
import time
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

from gatehouse import (
    __version__,
    aggregator,
    app,
    approvals,
    backup_import,
    mcp_server,
    network,
    oauth,
    policy,
    sessions,
    store,
    web_api,
)
from tests._util import TempHome

ROOT = Path(__file__).resolve().parent.parent


class Tests(TempHome):
    def _boot(self):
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
            disp, port=0, route_handler=router, oauth_server=oa,
            approval_queue=aq, aggregator=agg, public_base_url_fn=net.public_base_url,
        )
        port = srv.start()
        return st, sm, oa, aq, disp, router, srv, f"http://127.0.0.1:{port}"

    def test_viewport_dropdowns_and_real_command_bar(self):
        css = (ROOT / "gatehouse" / "ui" / "app.css").read_text(encoding="utf-8")
        js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        html = (ROOT / "gatehouse" / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn("position:fixed", css)
        self.assertIn("positionDropdownMenu", js)
        self.assertIn('id="cmd-palette"', html)
        self.assertIn("buildCommandResults", js)
        self.assertIn("executeCommandItem", js)
        # Command bar must NOT filter sidebar
        self.assertIn("const q = sbQuery;", js)

    def test_gemini_rfc7591_dynamic_redirect_resource_and_diag_log(self):
        st, sm, oa, aq, disp, router, srv, base = self._boot()
        try:
            dcr_body = {
                "client_name": "Gemini",
                # redirect_uri is compared EXACTLY; the dynamic variant must be registered.
                "redirect_uris": ["https://gemini.google.com/oauth/user_bound_custom-mcp",
                                  "https://gemini.google.com/oauth/user_bound_custom-mcp/cb-99"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
                "scope": "mcp",
            }
            with urllib.request.urlopen(urllib.request.Request(
                base + "/oauth/register", data=json.dumps(dcr_body).encode(),
                headers={"Content-Type": "application/json"},
            ), timeout=5) as r:
                self.assertEqual(r.status, 201)
                cli = json.loads(r.read().decode())
            # Strict RFC 7591 echo
            self.assertEqual(cli["grant_types"], ["authorization_code"])
            self.assertEqual(cli["response_types"], ["code"])
            self.assertEqual(cli["token_endpoint_auth_method"], "client_secret_post")
            self.assertEqual(cli["client_secret_expires_at"], 0)
            self.assertEqual(cli["scope"], "mcp")

            # Authorize with dynamic user_bound_custom-mcp redirect + RFC 8707 resource
            dyn_redir = "https://gemini.google.com/oauth/user_bound_custom-mcp/cb-99"
            qs = urllib.parse.urlencode({
                "client_id": cli["client_id"],
                "redirect_uri": dyn_redir,
                "response_type": "code",
                "resource": base + "/mcp",
                "state": "g1",
                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                "code_challenge_method": "S256",
            })
            with urllib.request.urlopen(base + "/oauth/authorize?" + qs, timeout=5) as r:
                self.assertEqual(r.status, 200)
            pend = oa.pending_auth_requests()
            dec = oa.decide_auth_request(pend[0]["id"], approved=True)

            # Token exchange with resource param
            tok_form = urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": dec["code"],
                "redirect_uri": dyn_redir,
                "resource": base + "/mcp",
                "client_id": cli["client_id"],
                "client_secret": cli["client_secret"],
                "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            }).encode()
            with urllib.request.urlopen(urllib.request.Request(
                base + "/oauth/token", data=tok_form,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            ), timeout=5) as r:
                tok = json.loads(r.read().decode())
            self.assertIn("access_token", tok)

            # Diagnostic log recorded all stages and leaked ZERO secrets
            diag_txt = (self.home / "logs" / "oauth-diag.log").read_text(encoding="utf-8")
            self.assertIn("dcr_ok", diag_txt)
            self.assertIn("authorize_started", diag_txt)
            self.assertIn("token_ok", diag_txt)
            self.assertNotIn(cli["client_secret"], diag_txt)
            self.assertNotIn(tok["access_token"], diag_txt)
        finally:
            srv.stop()

    def test_contido_burst_fast_deny_load_and_restart_recovery(self):
        st, sm, oa, aq, disp, router, srv, base = self._boot()
        try:
            _, k1 = st.create_identity("ia-contida", preset="web", kind="key")
            st.update_identity("ia-contida", limits=policy.RATE_LIMIT_TIERS["contido"])
            _, k2 = st.create_identity("ia-load-2", preset="web", kind="key")
            _, k3 = st.create_identity("ia-load-3", preset="web", kind="key")

            # Burst of 15 calls on Contido -> 10 pass, 5 fast-denied (<1s each)
            ok_cnt = deny_cnt = 0
            for _ in range(15):
                t0 = time.monotonic()
                req = urllib.request.Request(
                    base + "/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": "get_config", "arguments": {}}}).encode(),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {k1}"},
                )
                with urllib.request.urlopen(req, timeout=3) as r:
                    res = json.loads(r.read().decode())["result"]
                self.assertLess(time.monotonic() - t0, 1.0)
                if res["isError"]:
                    deny_cnt += 1
                    body = json.loads(res["content"][0]["text"])
                    self.assertGreaterEqual(body["retry_after"], 1)
                else:
                    ok_cnt += 1
            self.assertEqual((ok_cnt, deny_cnt), (10, 5))

            # Concurrent load from 3 identities while discovery stays <200ms with 0 timeouts
            disc_ms = []
            errs = []

            def worker(key_tok: str):
                for _ in range(12):
                    try:
                        req = urllib.request.Request(
                            base + "/mcp",
                            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                             "params": {"name": "get_config", "arguments": {}}}).encode(),
                            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key_tok}"},
                        )
                        urllib.request.urlopen(req, timeout=3).read()
                    except Exception as exc:
                        errs.append(str(exc))

            def disc_worker():
                for _ in range(10):
                    t0 = time.monotonic()
                    try:
                        with urllib.request.urlopen(base + "/.well-known/oauth-authorization-server/mcp", timeout=3) as r:
                            if r.status != 200:
                                errs.append(f"status {r.status}")
                        disc_ms.append((time.monotonic() - t0) * 1000)
                    except Exception as exc:
                        errs.append(str(exc))
                    time.sleep(0.05)

            threads = [
                threading.Thread(target=worker, args=(k1,)),
                threading.Thread(target=worker, args=(k2,)),
                threading.Thread(target=worker, args=(k3,)),
                threading.Thread(target=disc_worker),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)
            self.assertEqual(errs, [])
            self.assertTrue(disc_ms and max(disc_ms) < 200.0, f"Discovery degraded: {disc_ms}")
        finally:
            srv.stop()

        # Verify GatehouseApp restart does NOT deadlock and recovers discovery 200
        gh = app.GatehouseApp(home=self.home, port=0, open_window=False, start_tray=False, start_network=False)
        port = gh.start()
        try:
            gh._on_lifecycle_cmd("restart")
            time.sleep(0.8)
            self.assertTrue(gh._check_health())
        finally:
            gh.stop()

    def test_approval_none_runs_destructive_with_snapshot_and_sensitive_restores_pause(self):
        st = store.Store(self.home)
        st.create_identity("ia-none", preset="web", kind="key")
        # Default for new AI is NEVER 'none'
        self.assertEqual(st.identity("ia-none")["approval"], "sensitive")
        self.assertEqual(st.decide("ia-none", "delete_file").verdict, policy.PAUSE)

        # Switch to 'none' -> delete_file executes without pause (still takes snapshot)
        st.update_identity("ia-none", approval="none")
        self.assertEqual(st.decide("ia-none", "delete_file").verdict, policy.ALLOW)
        disp = mcp_server.MCPDispatcher(st)
        disp.files.write_file(st.root, "", "x.txt", "abc", mode="create", who="ia-none")
        res = disp.handle_rpc("ia-none", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                          "params": {"name": "delete_file", "arguments": {"path": "x.txt"}}})["result"]
        self.assertFalse(res["isError"])
        self.assertGreaterEqual(len(disp.files.snapshots.list_snapshots()), 2)

        # Switch back to 'sensitive' -> pause restored
        st.update_identity("ia-none", approval="sensitive")
        self.assertEqual(st.decide("ia-none", "delete_file").verdict, policy.PAUSE)

    def test_phase_b_explicit_upgrade_detects_old_version_and_backs_up(self):
        st = store.Store(self.home)
        st.create_identity("antiga-ia", preset="web", kind="key")
        # Simulate .gatehouse inherited from version 0.1.0
        cfg = json.loads((self.home / "config.json").read_text(encoding="utf-8"))
        cfg["app_version"] = "0.1.0"
        (self.home / "config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")

        det = backup_import.detect_legacy_home(self.home, [])
        self.assertIsNotNone(det)
        self.assertTrue(det["in_place_upgrade"])
        self.assertEqual(det["identities_count"], 1)

        rep = backup_import.migrate_legacy_home(self.home, [], st, None)
        self.assertIsNotNone(rep)
        self.assertTrue(Path(rep["backup_path"]).is_dir())
        self.assertEqual(st.config["app_version"], __version__)

    def test_config_version_is_the_app_version_and_an_update_is_not_a_migration(self):
        st = store.Store(self.home)
        self.assertEqual(st.config["app_version"], __version__)
        st.create_identity("ia", preset="web", kind="key")
        path = self.home / "config.json"
        for written_by in ("0.2.0", "0.9.9", __version__, "99.0.0"):
            cfg = json.loads(path.read_text(encoding="utf-8"))
            cfg["app_version"] = written_by
            path.write_text(json.dumps(cfg), encoding="utf-8")
            self.assertIsNone(backup_import.detect_legacy_home(self.home, []), written_by)
            self.assertEqual(store.Store(self.home).config["app_version"], __version__)
        src = Path(store.__file__).read_text(encoding="utf-8") + Path(backup_import.__file__).read_text(encoding="utf-8")
        self.assertNotIn('"0.2.0"', src)

    def test_honest_latency_excludes_human_approval_wait(self):
        log = web_api.ActivityLog()
        log.push("claude", "delete_file", "apagar a.txt", "approved", duration_ms=4, wait_ms=12000)
        m = log.metrics_24h()
        self.assertEqual(m["avg_latency_ms"], 4.0)
        self.assertEqual(m["avg_wait_ms"], 12000.0)


if __name__ == "__main__":
    unittest.main()
