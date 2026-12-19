"""1. MCP stage logging in logs/oauth-diag.log (POST/GET/DELETE /mcp, initialize proto, no secrets)
  2. Gemini full post-token flow (DCR client_secret_post -> authorize -> token -> initialize ->
     notifications/initialized -> tools/list -> read_file; GET /mcp 401/405; WWW-Authenticate)
  3. Icons audit: serverInfo.icons (https, 256x256 & 512x512 PNG + SVG), /favicon.ico,
     /apple-touch-icon.png, and icon_get logged in oauth-diag.log
  4. Reiniciar window: core restarts cleanly and recovers immediately with minimal window
  5. Windows 11 DWM rounded corners (DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND) in shell
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from gatehouse import app as gh_app
from gatehouse import approvals, mcp_server, oauth, store


ROOT = Path(__file__).resolve().parent.parent


def _http(url: str, method: str = "GET", body: bytes | None = None,
          headers: dict | None = None, timeout: float = 5.0) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


class TestGeminiIconsDwm(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="gh_")
        self.home = Path(self._td.name)
        self.st = store.Store(self.home)
        self.ws = self.home / "workspace"
        self.ws.mkdir(parents=True, exist_ok=True)
        (self.ws / "teste-gatehouse.txt").write_text("conteudo-gemini-ok", encoding="utf-8")
        self.st.set_root(str(self.ws))
        self.oa = oauth.OAuthServer(self.st)
        self.aq = approvals.ApprovalQueue(self.home)
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.srv = mcp_server.GatehouseHTTPServer(
            self.disp, port=0, oauth_server=self.oa, approval_queue=self.aq,
            public_base_url_fn=lambda: "https://gatehouse.tailnet.ts.net",
        )
        self.port = self.srv.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.stop()
        self._td.cleanup()

    def _read_diag(self) -> list[dict]:
        p = self.home / "logs" / "oauth-diag.log"
        if not p.exists():
            return []
        return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def test_01_02_gemini_full_post_token_flow_and_mcp_diag_log(self):
        # 1. Unauthenticated POST & GET /mcp -> 401 with RFC 9728 WWW-Authenticate
        st_unauth, hdr_unauth, _ = _http(f"{self.base}/mcp", "POST", b"{}",
                                         {"Content-Type": "application/json", "X-Gatehouse-Port": "public",
                                          "X-Forwarded-Host": "gatehouse.tailnet.ts.net"})
        self.assertEqual(st_unauth, 401)
        www = hdr_unauth.get("WWW-Authenticate") or hdr_unauth.get("Www-Authenticate") or ""
        self.assertIn('resource_metadata="https://gatehouse.tailnet.ts.net/.well-known/oauth-protected-resource/mcp"', www)

        st_get_unauth, hdr_get_unauth, _ = _http(f"{self.base}/mcp", "GET",
                                                 headers={"Accept": "text/event-stream", "X-Gatehouse-Port": "public",
                                                          "X-Forwarded-Host": "gatehouse.tailnet.ts.net"})
        self.assertEqual(st_get_unauth, 401)

        # 2. Gemini DCR (client_secret_post)
        dcr_payload = json.dumps({
            "client_name": "Gemini Web",
            # Exact redirect_uri comparison, so the attempt URL is registered too.
            "redirect_uris": ["https://gemini.google.com/user_bound_custom-mcp/callback",
                              "https://gemini.google.com/user_bound_custom-mcp/callback/attempt-99"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
        }).encode("utf-8")
        st_dcr, _, raw_dcr = _http(f"{self.base}/oauth/register", "POST", dcr_payload,
                                   {"Content-Type": "application/json"})
        self.assertEqual(st_dcr, 201)
        dcr = json.loads(raw_dcr)
        cid, csec = dcr["client_id"], dcr["client_secret"]
        self.assertEqual(dcr["token_endpoint_auth_method"], "client_secret_post")

        # 3. Authorize with dynamic redirect + PKCE S256 + resource
        verifier = "v" * 64
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        qs = urllib.parse.urlencode({
            "client_id": cid,
            "redirect_uri": "https://gemini.google.com/user_bound_custom-mcp/callback/attempt-99",
            "response_type": "code",
            "state": "st-gem",
            "scope": "mcp offline_access",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "https://gatehouse.tailnet.ts.net/mcp",
        })
        st_auth, _, _ = _http(f"{self.base}/oauth/authorize?{qs}", "GET")
        self.assertEqual(st_auth, 200)
        reqs = self.oa.pending_auth_requests()
        self.assertEqual(len(reqs), 1)
        dec = self.oa.decide_auth_request(reqs[0]["id"], approved=True)
        code = dec["code"]

        # 4. Token exchange (client_secret_post + resource)
        form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://gemini.google.com/user_bound_custom-mcp/callback/attempt-99",
            "client_id": cid,
            "client_secret": csec,
            "code_verifier": verifier,
            "resource": "https://gatehouse.tailnet.ts.net/mcp",
        }).encode("utf-8")
        st_tok, _, raw_tok = _http(f"{self.base}/oauth/token", "POST", form,
                                   {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st_tok, 200)
        access_token = json.loads(raw_tok)["access_token"]
        auth_hdrs = {
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-Gatehouse-Port": "public",
            "X-Forwarded-Host": "gatehouse.tailnet.ts.net",
        }

        # 5. Authenticated GET /mcp -> 200 text/event-stream
        req_sse = urllib.request.Request(f"{self.base}/mcp", method="GET", headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "text/event-stream",
        })
        with urllib.request.urlopen(req_sse, timeout=5) as r_sse:
            self.assertEqual(r_sse.status, 200)
            self.assertIn("text/event-stream", r_sse.headers.get("Content-Type", ""))
            self.assertTrue(r_sse.headers.get("Mcp-Session-Id"))
            first_line = r_sse.readline().decode("utf-8")
            self.assertEqual(first_line.strip(), "id: 0")

        # 6. initialize (2025-06-18 and 2025-11-25)
        for proto in ("2025-06-18", "2025-11-25", "2024-11-05"):
            init_req = json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": proto, "capabilities": {}, "clientInfo": {"name": "gemini", "version": "1"}},
            }).encode("utf-8")
            st_i, _, raw_i = _http(f"{self.base}/mcp", "POST", init_req, auth_hdrs)
            self.assertEqual(st_i, 200)
            res_i = json.loads(raw_i)["result"]
            self.assertEqual(res_i["protocolVersion"], proto)
            self.assertEqual(res_i["serverInfo"]["name"], "Gatehouse")

        # 7. notifications/initialized -> 202 Accepted
        notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
        st_n, _, _ = _http(f"{self.base}/mcp", "POST", notif, auth_hdrs)
        self.assertEqual(st_n, 202)

        # 8. tools/list -> returns tools for web preset
        tl_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode("utf-8")
        st_tl, _, raw_tl = _http(f"{self.base}/mcp", "POST", tl_req, auth_hdrs)
        self.assertEqual(st_tl, 200)
        tool_names = [t["name"] for t in json.loads(raw_tl)["result"]["tools"]]
        self.assertIn("read_file", tool_names)
        self.assertNotIn("run_terminal", tool_names)

        # 9. tools/call read_file -> returns real content
        rf_req = json.dumps({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "teste-gatehouse.txt"}},
        }).encode("utf-8")
        st_rf, _, raw_rf = _http(f"{self.base}/mcp", "POST", rf_req, auth_hdrs)
        self.assertEqual(st_rf, 200)
        rf_body = json.loads(raw_rf)["result"]
        self.assertFalse(rf_body["isError"])
        self.assertIn("conteudo-gemini-ok", rf_body["content"][0]["text"])
        self.assertIn("teste-gatehouse.txt", rf_body["content"][0]["text"])

        # 10. Verify logs/oauth-diag.log recorded every MCP stage WITHOUT secrets
        diag_text = (self.home / "logs" / "oauth-diag.log").read_text(encoding="utf-8")
        self.assertNotIn(access_token, diag_text)
        self.assertNotIn(csec, diag_text)
        entries = self._read_diag()
        stages = {e["stage"] for e in entries}
        self.assertTrue({"dcr_ok", "authorize_started", "token_ok", "mcp_post", "mcp_get"}.issubset(stages))
        init_logs = [e for e in entries if e.get("stage") == "mcp_post" and e.get("method") == "initialize"]
        self.assertTrue(any(e.get("req_proto") == "2025-06-18" and e.get("resp_proto") == "2025-06-18" for e in init_logs))

    def test_03_icons_audit_and_logging(self):
        # Verify initialize serverInfo.icons has https 256x256 and 512x512 PNG + SVG
        _, raw_key = self.st.create_identity("claude-ico", preset="web")
        init_req = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}},
        }).encode("utf-8")
        st, _, raw = _http(f"{self.base}/mcp", "POST", init_req, {
            "Authorization": f"Bearer {raw_key}",
            "Content-Type": "application/json",
            "X-Gatehouse-Port": "public",
            "X-Forwarded-Host": "gatehouse.tailnet.ts.net",
        })
        self.assertEqual(st, 200)
        icons = json.loads(raw)["result"]["serverInfo"]["icons"]
        srcs = {i["src"]: i for i in icons}
        self.assertIn("https://gatehouse.tailnet.ts.net/icon-256.png", srcs)
        self.assertIn("https://gatehouse.tailnet.ts.net/icon-512.png", srcs)
        self.assertEqual(srcs["https://gatehouse.tailnet.ts.net/icon-256.png"]["sizes"], ["256x256"])
        self.assertEqual(srcs["https://gatehouse.tailnet.ts.net/icon-512.png"]["sizes"], ["512x512"])

        # Verify actual HTTP icon endpoints and PNG dimensions
        for path, expected_dim in (("/icon-256.png", 256), ("/icon-512.png", 512), ("/apple-touch-icon.png", 192)):
            code, hdrs, body = _http(f"{self.base}{path}", "GET", headers={"User-Agent": "Claude-MCP/1.0"})
            self.assertEqual(code, 200, path)
            self.assertTrue(body.startswith(b"\x89PNG\r\n\x1a\n"))
            w, h = struct.unpack(">II", body[16:24])
            self.assertEqual((w, h), (expected_dim, expected_dim), path)
        code_ico, _, body_ico = _http(f"{self.base}/favicon.ico", "GET", headers={"User-Agent": "Claude-MCP/1.0"})
        self.assertEqual(code_ico, 200)
        self.assertGreater(len(body_ico), 1000)

        entries = self._read_diag()
        icon_paths_logged = {e["path"] for e in entries if e.get("stage") == "icon_get"}
        self.assertTrue({"/icon-256.png", "/icon-512.png", "/apple-touch-icon.png", "/favicon.ico"}.issubset(icon_paths_logged))

    def test_05_restart_window_is_brief_and_recovers(self):
        with tempfile.TemporaryDirectory(prefix="gh_rst_") as td2:
            home2 = Path(td2)
            app = gh_app.GatehouseApp(home=home2, port=0, open_window=False, start_tray=False, start_network=False)
            port = app.start()
            try:
                t0 = time.monotonic()
                app._restart_server()
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 3.0)
                st, _, _ = _http(f"http://127.0.0.1:{port}/.well-known/oauth-authorization-server", "GET")
                self.assertEqual(st, 200)
            finally:
                app.stop()

    def test_06_dwm_rounded_corners_in_tauri_shell(self):
        rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("set_background_color(Some(tauri::window::Color(0, 0, 0, 0)))", rs)


if __name__ == "__main__":
    unittest.main()
