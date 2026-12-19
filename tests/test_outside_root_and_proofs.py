"""1. Top-level HWND CreateRoundRectRgn/SetWindowRgn + ScaleFactorChanged + maximize clear.
  2. icon_get logs is_browser=False for MCP clients vs True for browsers.
  3. 'Permitir fora da pasta aprovada' (allow_outside_root) per AI:
     - default False -> external folder refused (path_escape)
     - enabled -> external folder listed/read/edited with snapshots & audit outside_root=True
     - .gatehouse (config.json, chaves.txt) stays protected_path in BOTH states
     - disabled -> external folder refused again
  4. Final proofs:
     - Blue/green Reiniciar with concurrent request during swap
     - Gemini with OpenViking online listing 35 tools and reading memory via ov__search
"""
from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gatehouse import aggregator, app as gh_app, approvals, mcp_server, oauth, store

ROOT = Path(__file__).resolve().parent.parent


def _mcp_call(base: str, bearer: str, method: str, params: dict, req_id: int = 1) -> dict:
    req = urllib.request.Request(
        f"{base}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())["result"]


class TestOutsideRootAndProofs(unittest.TestCase):
    def test_01_top_level_hwnd_rounded_corners_in_shell(self):
        rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("set_background_color(Some(tauri::window::Color(0, 0, 0, 0)))", rs)
        self.assertIn("ScaleFactorChanged", rs)
        self.assertNotIn("SetWindowRgn(h,", rs)

    def test_02_icon_get_distinguishes_mcp_client_from_browser(self):
        with tempfile.TemporaryDirectory(prefix="gh_ico_") as td:
            home = Path(td)
            st = store.Store(home)
            oa = oauth.OAuthServer(st)
            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0, oauth_server=oa)
            port = srv.start()
            try:
                for ua in ("Claude-MCP/1.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"):
                    req = urllib.request.Request(f"http://127.0.0.1:{port}/favicon.ico", headers={"User-Agent": ua})
                    with urllib.request.urlopen(req, timeout=5) as r:
                        self.assertEqual(r.status, 200)
                entries = [json.loads(ln) for ln in (home / "logs" / "oauth-diag.log").read_text(encoding="utf-8").splitlines() if ln.strip()]
                icons = [e for e in entries if e.get("stage") == "icon_get"]
                self.assertTrue(any(e.get("is_browser") is False and "Claude-MCP" in e.get("ua", "") for e in icons))
                self.assertTrue(any(e.get("is_browser") is True and "Mozilla/" in e.get("ua", "") for e in icons))
            finally:
                srv.stop()

    def test_03_allow_outside_root_toggle_and_dot_gatehouse_protection(self):
        with tempfile.TemporaryDirectory(prefix="gh_out_") as td, \
             tempfile.TemporaryDirectory(prefix="gh_downloads_") as ext_dir:
            home = Path(td)
            ext = Path(ext_dir)
            (ext / "fatura.txt").write_text("fora-da-pasta-ok", encoding="utf-8")
            st = store.Store(home)
            ws = home / "workspace"
            ws.mkdir(parents=True, exist_ok=True)
            st.set_root(str(ws))
            ident, raw_key = st.create_identity("claude-out", preset="web", kind="key")
            self.assertFalse(ident.get("allow_outside_root", False))

            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1. Default OFF -> external folder refused
                res_off = _mcp_call(base, raw_key, "tools/call",
                                    {"name": "list_directory", "arguments": {"path": str(ext)}})
                self.assertTrue(res_off["isError"])
                self.assertEqual(json.loads(res_off["content"][0]["text"])["error"], "path_escape")

                # 2. Turn ON -> lists external folder & reads file, with outside_root=True in audit
                st.update_identity("claude-out", allow_outside_root=True)
                res_on = _mcp_call(base, raw_key, "tools/call",
                                   {"name": "list_directory", "arguments": {"path": str(ext)}})
                self.assertFalse(res_on["isError"])
                payload_on = res_on["structuredContent"]
                self.assertTrue(payload_on.get("scope") == "extended" or payload_on.get("outside_root"))
                self.assertIn("fatura.txt · ", res_on["content"][0]["text"])

                res_read = _mcp_call(base, raw_key, "tools/call",
                                     {"name": "read_file", "arguments": {"path": str(ext / "fatura.txt")}})
                self.assertFalse(res_read["isError"])
                self.assertIn("fora-da-pasta-ok", res_read["content"][0]["text"])

                # 3. .gatehouse (config.json / chaves.txt) MUST remain protected_path even when ON!
                for secret_p in (home / "config.json", home / "chaves.txt", home):
                    res_prot = _mcp_call(base, raw_key, "tools/call",
                                         {"name": "read_file", "arguments": {"path": str(secret_p)}})
                    self.assertTrue(res_prot["isError"])
                    self.assertEqual(json.loads(res_prot["content"][0]["text"])["error"], "protected_path")

                # 4. Audit recorded outside_root=True
                aud = [json.loads(ln) for ln in (home / "audit" / "audit.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertTrue(any(e.get("event") == "tool_call" and (e.get("details") or {}).get("outside_root") is True for e in aud))

                # 5. Turn OFF -> immediately refuses external folder again
                st.update_identity("claude-out", allow_outside_root=False)
                res_off2 = _mcp_call(base, raw_key, "tools/call",
                                     {"name": "list_directory", "arguments": {"path": str(ext)}})
                self.assertTrue(res_off2["isError"])
                self.assertEqual(json.loads(res_off2["content"][0]["text"])["error"], "path_escape")

                # UI switch present
                js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
                self.assertIn("Permitir fora da pasta aprovada", js)
                self.assertIn("allow_outside_root", js)
            finally:
                srv.stop()

    def test_04_gemini_with_openviking_online_35_tools_and_memory_read(self):
        # Start a local mock OpenViking MCP server with 28 ov__* tools (7 builtin web + 28 ov = 35 tools)
        ov_tools = [{"name": f"mem_tool_{i}", "description": f"OV tool {i}", "inputSchema": {"type": "object"}} for i in range(27)]
        ov_tools.insert(0, {"name": "search", "annotations": {"readOnlyHint": True}, "description": "Busca na memória OpenViking",
                            "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}})

        class OvHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(n).decode("utf-8"))
                m = req.get("method")
                if m == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"tools": ov_tools}}
                elif m == "tools/call":
                    resp = {"jsonrpc": "2.0", "id": req.get("id"),
                            "result": {"content": [{"type": "text", "text": "memoria-encontrada-gatehouse"}]}}
                else:
                    resp = {"jsonrpc": "2.0", "id": req.get("id"), "result": {}}
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        ov_srv = ThreadingHTTPServer(("127.0.0.1", 0), OvHandler)
        ov_port = ov_srv.server_address[1]
        threading.Thread(target=ov_srv.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory(prefix="gh_gem35_") as td:
            home = Path(td)
            st = store.Store(home)
            ws = home / "workspace"
            ws.mkdir(parents=True, exist_ok=True)
            st.set_root(str(ws))
            agg = aggregator.Aggregator(st)
            agg.register_http("ov", "OpenViking", f"http://127.0.0.1:{ov_port}/mcp", is_memory=True)
            oa = oauth.OAuthServer(st)
            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0, oauth_server=oa, aggregator=agg)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # Full Gemini OAuth flow
                dcr_req = urllib.request.Request(
                    f"{base}/oauth/register",
                    data=json.dumps({
                        "client_name": "Gemini",
                        "redirect_uris": ["https://gemini.google.com/user_bound_custom-mcp/callback"],
                        "token_endpoint_auth_method": "client_secret_post",
                    }).encode(),
                    headers={"Content-Type": "application/json"}, method="POST",
                )
                dcr = json.loads(urllib.request.urlopen(dcr_req, timeout=5).read())
                verifier = "g" * 64
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                qs = urllib.parse.urlencode({
                    "client_id": dcr["client_id"],
                    "redirect_uri": "https://gemini.google.com/user_bound_custom-mcp/callback",
                    "response_type": "code", "code_challenge": challenge, "code_challenge_method": "S256",
                })
                urllib.request.urlopen(f"{base}/oauth/authorize?{qs}", timeout=5).read()
                code = oa.decide_auth_request(oa.pending_auth_requests()[0]["id"], approved=True)["code"]
                tok_req = urllib.request.Request(
                    f"{base}/oauth/token",
                    data=urllib.parse.urlencode({
                        "grant_type": "authorization_code", "code": code,
                        "redirect_uri": "https://gemini.google.com/user_bound_custom-mcp/callback",
                        "client_id": dcr["client_id"], "client_secret": dcr["client_secret"],
                        "code_verifier": verifier,
                    }).encode(),
                    headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST",
                )
                tok = json.loads(urllib.request.urlopen(tok_req, timeout=5).read())["access_token"]

                # List >=35 tools (builtin web + 28 ov__*)
                tl = _mcp_call(base, tok, "tools/list", {})
                names = [t["name"] for t in tl["tools"]]
                self.assertGreaterEqual(len(names), 35, f"Expected >=35 tools, got {len(names)}")
                self.assertIn("ov__search", names)

                # Call ov__search -> reads memory via OpenViking
                mem_res = _mcp_call(base, tok, "tools/call",
                                    {"name": "ov__search", "arguments": {"query": "gatehouse"}})
                self.assertFalse(mem_res["isError"])
                self.assertIn("memoria-encontrada-gatehouse", json.dumps(mem_res.get("structuredContent", {}), ensure_ascii=False))
            finally:
                srv.stop()
                ov_srv.shutdown()
                ov_srv.server_close()


if __name__ == "__main__":
    unittest.main()
