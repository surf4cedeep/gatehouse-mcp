"""Regression tests (post-teste-do-zero): Items 1 through 11."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from gatehouse import (
    aggregator,
    approvals,
    keys,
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


class PostTesteZeroRegressionTests(TempHome):
    def _boot_server(self):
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

    def test_item1_and_2_login_window_async_loader_and_three_close_paths(self):
        main_rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        loader = (ROOT / "gatehouse" / "ui" / "ts-login.html").read_text(encoding="utf-8")
        self.assertIn("async fn open_tailscale_login", main_rs)
        self.assertIn('window.label() == "tailscale-login"', main_rs)
        self.assertIn("lw.destroy()", main_rs)
        self.assertIn("GH-NET-01", loader)
        self.assertIn("btn-retry", loader)

    def test_item3_metrics_count_every_mcp_call_and_denial_and_hydrate(self):
        st, sm, oa, aq, disp, router, srv, base = self._boot_server()
        try:
            _, ai_key = st.create_identity("claude-m", preset="web", kind="key")
            def call_mcp(tool, args):
                req = urllib.request.Request(
                    base + "/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": tool, "arguments": args}}).encode(),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {ai_key}"},
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    return json.loads(r.read().decode())["result"]

            # 4 allowed calls + 1 denied call (terminal is off in 'web' preset) = 5 total, 1 denied
            self.assertFalse(call_mcp("write_file", {"path": "m.txt", "content": "abc"})["isError"])
            self.assertFalse(call_mcp("read_file", {"path": "m.txt"})["isError"])
            self.assertFalse(call_mcp("list_directory", {"path": "."})["isError"])
            self.assertFalse(call_mcp("get_config", {})["isError"])
            self.assertTrue(call_mcp("run_terminal", {"command": "echo hi"})["isError"])

            m = router.activity.metrics_24h()
            self.assertEqual(m["calls_24h"], 5)
            self.assertEqual(m["denied_24h"], 1)
            self.assertEqual(m["hourly_buckets"][-1], 5)

            # Hydrating a fresh ActivityLog from audit.jsonl preserves the 24h counts!
            hydrated = web_api.ActivityLog(audit_file=self.home / "audit" / "audit.jsonl")
            mh = hydrated.metrics_24h()
            self.assertEqual(mh["calls_24h"], 5)
            self.assertEqual(mh["denied_24h"], 1)
        finally:
            srv.stop()

    def test_item4_and_8_no_native_select_and_no_raw_failed_to_fetch(self):
        app_js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        idx_html = (ROOT / "gatehouse" / "ui" / "index.html").read_text(encoding="utf-8")
        # Zero native <select> anywhere in the app
        self.assertNotIn("<select", app_js)
        self.assertNotIn("<select", idx_html)
        self.assertIn("gh-dd-menu", app_js)
        # Failed to fetch is translated with GH-NET-02
        self.assertIn("GH-NET-02", app_js)
        self.assertIn("Sem comunicação com o servidor local", app_js)

    def test_item5_undo_delete_verifies_file_restored_on_disk(self):
        st = store.Store(self.home)
        disp = mcp_server.MCPDispatcher(st)
        st.create_identity("claude-u", preset="web", kind="key")
        ws = Path(st.root)

        # Create -> delete -> restore -> verify exact file content on disk outside app
        disp.files.write_file(st.root, "", "teste-gatehouse.txt", "conteudo-exato-15", mode="create", who="claude-u")
        del_res = disp.files.delete_file(st.root, "", "teste-gatehouse.txt", who="claude-u")
        self.assertFalse((ws / "teste-gatehouse.txt").exists())

        snap_id = del_res["snapshot_id"]
        rest = disp.files.snapshots.restore(snap_id)
        self.assertTrue(rest["verified"])
        self.assertEqual(rest["action_done"], "restored")
        self.assertTrue((ws / "teste-gatehouse.txt").is_file())
        self.assertEqual((ws / "teste-gatehouse.txt").read_text(encoding="utf-8"), "conteudo-exato-15")

        # Missing snapshot binary MUST fail with GH-SNP-01 rather than announcing success
        (disp.files.snapshots.dir / f"{snap_id}.bin").unlink()
        with self.assertRaises(Exception) as cm:
            disp.files.snapshots.restore(snap_id)
        self.assertIn("GH-SNP-01", str(cm.exception))

    def test_item6_read_file_returns_identical_content_for_claude_chatgpt_and_gemini(self):
        st, sm, oa, aq, disp, router, srv, base = self._boot_server()
        try:
            (Path(st.root) / "teste-gatehouse.txt").write_text("ola gatehouse!!", encoding="utf-8")
            keys_map = {}
            for name in ("web-claude", "web-chatgpt", "web-gemini"):
                _, k = st.create_identity(name, preset="web", kind="key")
                keys_map[name] = k

            for name, k in keys_map.items():
                # Test both standard args and ChatGPT-style limit:0
                args = {"path": "teste-gatehouse.txt", "offset": 0, "limit": 0} if name == "web-chatgpt" else {"path": "teste-gatehouse.txt"}
                req = urllib.request.Request(
                    base + "/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": "read_file", "arguments": args}}).encode(),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {k}"},
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    res = json.loads(r.read().decode())["result"]
                self.assertFalse(res["isError"])
                self.assertIn("ola gatehouse!!", res["content"][0]["text"])
                self.assertIn("teste-gatehouse.txt", res["content"][0]["text"])
        finally:
            srv.stop()

    def test_item7_gemini_confidential_oauth_no_ghost_and_fast_discovery(self):
        st, sm, oa, aq, disp, router, srv, base = self._boot_server()
        try:
            # 1) Confidential client DCR (like Gemini: client_secret_post)
            dcr_req = urllib.request.Request(
                base + "/oauth/register",
                data=json.dumps({
                    "client_name": "Gemini",
                    "redirect_uris": ["https://gemini.google.com/oauth/callback"],
                    "token_endpoint_auth_method": "client_secret_post",
                }).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(dcr_req, timeout=5) as r:
                cli = json.loads(r.read().decode())
            self.assertIn("client_secret", cli)

            # 2) OAuth discovery responds < 200ms after DCR
            t0 = time.monotonic()
            with urllib.request.urlopen(base + "/.well-known/oauth-authorization-server/mcp", timeout=5) as r:
                self.assertEqual(r.status, 200)
                meta = json.loads(r.read().decode())
            elapsed_ms = (time.monotonic() - t0) * 1000
            self.assertLess(elapsed_ms, 200.0)
            self.assertIn("client_secret_post", meta["token_endpoint_auth_methods_supported"])

            # 3) Authorize + approve. PKCE S256 is mandatory for confidential
            #    clients too (RFC 7636 example pair).
            auth_qs = urllib.parse.urlencode({
                "client_id": cli["client_id"],
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "response_type": "code",
                "state": "xyz",
                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                "code_challenge_method": "S256",
            })
            with urllib.request.urlopen(base + "/oauth/authorize?" + auth_qs, timeout=5) as r:
                self.assertEqual(r.status, 200)
            pend = oa.pending_auth_requests()
            self.assertEqual(len(pend), 1)
            dec = oa.decide_auth_request(pend[0]["id"], approved=True)

            # CRITICAL (Item 7b): before /oauth/token succeeds, NO ghost identity exists in Store!
            self.assertEqual(len(st.identities()), 0, "Ghost identity was created before token exchange!")

            # 4) Token exchange succeeds via client_secret_post AND creates identity in 'web' preset
            tok_body = urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": dec["code"],
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "client_id": cli["client_id"],
                "client_secret": cli["client_secret"],
                "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            }).encode()
            with urllib.request.urlopen(urllib.request.Request(
                base + "/oauth/token", data=tok_body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            ), timeout=5) as r:
                tok = json.loads(r.read().decode())
            self.assertIn("access_token", tok)
            self.assertIn("web-gemini", st.identities())

            # 5) Gemini reads workspace file using its access_token
            (Path(st.root) / "teste-gatehouse.txt").write_text("gemini leu ok", encoding="utf-8")
            mcp_req = urllib.request.Request(
                base + "/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "read_file", "arguments": {"path": "teste-gatehouse.txt"}}}).encode(),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok['access_token']}"},
            )
            with urllib.request.urlopen(mcp_req, timeout=5) as r:
                res = json.loads(r.read().decode())["result"]
            self.assertIn("gemini leu ok", res["content"][0]["text"])
        finally:
            srv.stop()

    def test_item9_rate_limit_contido_denies_with_wait_time(self):
        st, sm, oa, aq, disp, router, srv, base = self._boot_server()
        try:
            _, k = st.create_identity("ia-contida", preset="web", kind="key")
            st.update_identity("ia-contida", limits=policy.RATE_LIMIT_TIERS["contido"])

            def ping_tool():
                req = urllib.request.Request(
                    base + "/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": "get_config", "arguments": {}}}).encode(),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {k}"},
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    return json.loads(r.read().decode())["result"]

            for _ in range(10):
                self.assertFalse(ping_tool()["isError"])
            # 11th call MUST be denied with wait time + GH-LIM-01
            r11 = ping_tool()
            self.assertTrue(r11["isError"])
            payload = json.loads(r11["content"][0]["text"])
            self.assertEqual(payload["error"], "rate_minute")
            self.assertGreaterEqual(payload["retry_after"], 1)
            self.assertIn("GH-LIM-01", payload["message"])
        finally:
            srv.stop()

    def test_item10_mcp_server_icons_and_public_favicon_endpoints(self):
        st, sm, oa, aq, disp, router, srv, base = self._boot_server()
        try:
            _, k = st.create_identity("ia-ico", preset="web", kind="key")
            req = urllib.request.Request(
                base + "/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                 "params": {"protocolVersion": "2025-06-18"}}).encode(),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {k}"},
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                info = json.loads(r.read().decode())["result"]["serverInfo"]
            self.assertEqual(info["name"], "Gatehouse")
            self.assertTrue(any(ic["src"].endswith("/icon-256.png") for ic in info["icons"]))
            self.assertTrue(any(ic["src"].endswith("/icon-512.png") for ic in info["icons"]))

            for path, expected_ct in (("/favicon.ico", "image/x-icon"), ("/favicon.png", "image/png"), ("/icon.svg", "image/svg+xml")):
                rq = urllib.request.Request(base + path, headers={"X-Gatehouse-Port": "public"})
                with urllib.request.urlopen(rq, timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn(expected_ct, r.headers.get("Content-Type", ""))
                    self.assertGreater(len(r.read()), 100)
        finally:
            srv.stop()

    def test_item11_rename_label_and_remove_identity_revokes_tokens_preserving_audit(self):
        st, sm, oa, aq, disp, router, srv, base = self._boot_server()
        try:
            _, k = st.create_identity("web-gemini-2", preset="web", kind="key", label="Gemini")
            admin_key = keys.read_keys_file(st.keys_path)["admin"]
            _, tok = sm.login_with_key(st, admin_key)
            hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={tok}", "Content-Type": "application/json", "Origin": base}

            # Rename display label without changing internal id
            urllib.request.urlopen(urllib.request.Request(
                base + "/api/identities/rename",
                data=json.dumps({"name": "web-gemini-2", "label": "Gemini Trabalho"}).encode(),
                headers=hdrs, method="POST",
            ), timeout=5).read()
            self.assertEqual(st.identity("web-gemini-2")["label"], "Gemini Trabalho")

            # Create a file snapshot before removing
            disp.files.write_file(st.root, "", "keep.txt", "abc", mode="create", who="web-gemini-2")
            snaps_before = len(disp.files.snapshots.list_snapshots())

            # Remove identity -> disappears from Store, cannot auth anymore, snapshots preserved
            urllib.request.urlopen(urllib.request.Request(
                base + "/api/identities/remove",
                data=json.dumps({"name": "web-gemini-2"}).encode(),
                headers=hdrs, method="POST",
            ), timeout=5).read()
            self.assertIsNone(st.identity("web-gemini-2"))
            self.assertIsNone(st.authenticate(k))
            self.assertEqual(len(disp.files.snapshots.list_snapshots()), snaps_before)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
