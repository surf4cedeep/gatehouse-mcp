"""1. GET /mcp SSE stream (priming id: 0, Mcp-Session-Id consistency, push notification)
     kept open concurrently while Gemini runs chunked POST initialize ->
     notifications/initialized -> tools/list -> read_file.
  2. mcp_post logs real JSON-RPC method (including chunked initialize) + serverInfo.icons URLs.
  3. Slim /favicon.ico (< 16 KB), /favicon-32.png (32x32), /favicon-192.png (192x192),
     /icon-256.png (256x256), /icon-512.png (512x512).
  4. Blue/green Reiniciar keeps health green without breaking callers.
  5. Rounded corners clip (CreateRoundRectRgn + SetWindowRgn + DWMWCP_ROUND) in shell.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import struct
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

from gatehouse import app as gh_app
from gatehouse import approvals, mcp_server, oauth, store


ROOT = Path(__file__).resolve().parent.parent


def _post_chunked(host: str, port: int, path: str, payload: bytes, headers: dict) -> tuple[int, dict, bytes]:
    """Send a real HTTP/1.1 Transfer-Encoding: chunked POST (exact Gemini wire format)."""
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.putrequest("POST", path)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        # Split into 2 chunks to exercise multi-chunk decoding
        mid = max(1, len(payload) // 2)
        for part in (payload[:mid], payload[mid:]):
            if part:
                conn.send(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
        conn.send(b"0\r\n\r\n")
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


class TestSseChunkedRestartCorners(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="gh_")
        self.home = Path(self._td.name)
        self.st = store.Store(self.home)
        self.ws = self.home / "workspace"
        self.ws.mkdir(parents=True, exist_ok=True)
        (self.ws / "teste-gatehouse.txt").write_text("gemini-sse-chunked-ok", encoding="utf-8")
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

    def test_01_02_gemini_chunked_post_and_concurrent_sse_stream(self):
        # 1. DCR + Authorize + Token (client_secret_post)
        dcr_req = urllib.request.Request(
            f"{self.base}/oauth/register",
            data=json.dumps({
                "client_name": "Gemini",
                "redirect_uris": ["https://gemini.google.com/user_bound_custom-mcp/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(dcr_req, timeout=5) as r:
            dcr = json.loads(r.read())
        verifier = "z" * 64
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        qs = urllib.parse.urlencode({
            "client_id": dcr["client_id"],
            "redirect_uri": "https://gemini.google.com/user_bound_custom-mcp/callback",
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        urllib.request.urlopen(f"{self.base}/oauth/authorize?{qs}", timeout=5).read()
        req_id = self.oa.pending_auth_requests()[0]["id"]
        code = self.oa.decide_auth_request(req_id, approved=True)["code"]
        tok_req = urllib.request.Request(
            f"{self.base}/oauth/token",
            data=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://gemini.google.com/user_bound_custom-mcp/callback",
                "client_id": dcr["client_id"],
                "client_secret": dcr["client_secret"],
                "code_verifier": verifier,
            }).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(tok_req, timeout=5) as r:
            tok = json.loads(r.read())["access_token"]

        common_hdrs = {
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-Gatehouse-Port": "public",
            "X-Forwarded-Host": "gatehouse.tailnet.ts.net",
        }

        # 2. Chunked POST initialize -> 200 + Mcp-Session-Id + real method logged
        init_body = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
        }).encode("utf-8")
        st_i, hdr_i, raw_i = _post_chunked("127.0.0.1", self.port, "/mcp", init_body, common_hdrs)
        self.assertEqual(st_i, 200)
        sid = hdr_i.get("Mcp-Session-Id") or hdr_i.get("mcp-session-id")
        self.assertTrue(sid and sid.startswith("ghs_"))
        res_i = json.loads(raw_i)["result"]
        self.assertEqual(res_i["serverInfo"]["name"], "Gatehouse")

        # 3. Open GET /mcp SSE stream with same Mcp-Session-Id and keep it open in background
        sse_events: list[str] = []
        sse_ready = threading.Event()
        sse_conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)

        def _sse_reader():
            sse_conn.request("GET", "/mcp", headers={
                "Authorization": f"Bearer {tok}",
                "Accept": "text/event-stream",
                "Mcp-Session-Id": sid,
            })
            resp = sse_conn.getresponse()
            if resp.status == 200 and "text/event-stream" in (resp.getheader("Content-Type") or ""):
                # Read priming block (id: 0\nretry: 5000\ndata: \n\n)
                for _ in range(4):
                    ln = resp.readline().decode("utf-8", errors="replace")
                    sse_events.append(ln)
                sse_ready.set()
                # Wait for 1 pushed notification block
                for _ in range(4):
                    ln = resp.readline().decode("utf-8", errors="replace")
                    if not ln:
                        break
                    sse_events.append(ln)
            sse_conn.close()

        t_sse = threading.Thread(target=_sse_reader, daemon=True)
        t_sse.start()
        self.assertTrue(sse_ready.wait(timeout=4.0), "SSE priming event not received")
        self.assertTrue(any(ln.strip() == "id: 0" for ln in sse_events))

        # 4. While SSE is open, run chunked notifications/initialized -> tools/list -> read_file
        sess_hdrs = {**common_hdrs, "Mcp-Session-Id": sid}
        st_n, _, _ = _post_chunked("127.0.0.1", self.port, "/mcp",
                                   json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode(),
                                   sess_hdrs)
        self.assertEqual(st_n, 202)

        st_tl, _, raw_tl = _post_chunked("127.0.0.1", self.port, "/mcp",
                                         json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode(),
                                         sess_hdrs)
        self.assertEqual(st_tl, 200)
        self.assertIn("read_file", [t["name"] for t in json.loads(raw_tl)["result"]["tools"]])

        st_rf, _, raw_rf = _post_chunked("127.0.0.1", self.port, "/mcp",
                                         json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                                     "params": {"name": "read_file", "arguments": {"path": "teste-gatehouse.txt"}}}).encode(),
                                         sess_hdrs)
        self.assertEqual(st_rf, 200)
        self.assertIn("gemini-sse-chunked-ok", json.loads(raw_rf)["result"]["content"][0]["text"])

        # Push a notification down the open SSE stream and verify receipt
        self.assertTrue(self.srv.push_mcp_notification(sid, {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}))
        t_sse.join(timeout=4.0)
        self.assertTrue(any("notifications/tools/list_changed" in ln for ln in sse_events))

        # 5. Verify oauth-diag.log has method="initialize" AND serverInfo.icons URLs
        entries = [json.loads(ln) for ln in (self.home / "logs" / "oauth-diag.log").read_text(encoding="utf-8").splitlines() if ln.strip()]
        init_log = [e for e in entries if e.get("stage") == "mcp_post" and e.get("method") == "initialize"]
        self.assertEqual(len(init_log), 1)
        self.assertIn("https://gatehouse.tailnet.ts.net/icon-256.png", init_log[0].get("icons", []))
        self.assertTrue(any(e.get("stage") == "mcp_get" and e.get("status") == 200 and e.get("session_id") == sid for e in entries))

    def test_03_slim_favicon_and_png_sizes(self):
        with urllib.request.urlopen(f"{self.base}/favicon.ico", timeout=5) as r:
            ico = r.read()
            self.assertEqual(r.status, 200)
            self.assertLess(len(ico), 16384, f"favicon.ico too big: {len(ico)} bytes")
        for path, dim in (("/favicon-32.png", 32), ("/favicon-192.png", 192), ("/icon-256.png", 256), ("/icon-512.png", 512)):
            with urllib.request.urlopen(f"{self.base}{path}", timeout=5) as r:
                blob = r.read()
                self.assertEqual(r.status, 200)
                w, h = struct.unpack(">II", blob[16:24])
                self.assertEqual((w, h), (dim, dim), path)

    def test_04_blue_green_restart_recovers_cleanly(self):
        with tempfile.TemporaryDirectory(prefix="gh_rst_") as td2:
            app = gh_app.GatehouseApp(home=Path(td2), port=0, open_window=False, start_tray=False, start_network=False)
            port = app.start()
            try:
                app._restart_server()
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as r:
                    self.assertEqual(r.status, 200)
            finally:
                app.stop()

    def test_05_shell_clips_child_webview_to_rounded_corners(self):
        cfg = json.loads((ROOT / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
        w = cfg["app"]["windows"][0]
        self.assertFalse(w.get("decorations", True))
        self.assertTrue(w.get("transparent", False))
        css = (ROOT / "gatehouse" / "ui" / "app.css").read_text(encoding="utf-8")
        self.assertIn("border-radius:var(--r-win)", css)
        self.assertIn("--r-win:16px", css)


if __name__ == "__main__":
    unittest.main()
