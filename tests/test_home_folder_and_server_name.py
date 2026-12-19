"""Tests & proofs — Decisions #1 (.gatehouse fixed home + migration),
#6 (MCP server name 'Gatehouse'), and #7 (honest OpenViking probe + auto-recovery)."""
import json
import shutil
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gatehouse import aggregator, backup_import, mcp_server, oauth, paths, store, terminal_tools
from tests._util import TempHome


class _SwitchableOV:
    """Fake OpenViking server that can switch modes: 'json', 'sse', '401', '404', or stopped."""

    def __init__(self, port: int = 0):
        self.mode = "json"
        self.httpd = None
        self.port = port
        self.start()

    def start(self):
        parent = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
                if parent.mode == "401":
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if parent.mode == "404":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                m = msg.get("method")
                if m == "tools/list":
                    res = {"tools": [
                        {"name": "search", "description": "Buscar", "inputSchema": {"type": "object"}},
                        {"name": "read", "description": "Ler", "inputSchema": {"type": "object"}},
                    ]}
                else:
                    res = {"hit": "memoria-teste"}
                payload = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res})
                if parent.mode == "sse":
                    body = f"event: message\ndata: {payload}\n\n".encode("utf-8")
                    ctype = "text/event-stream"
                else:
                    body = payload.encode("utf-8")
                    ctype = "application/json"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _Srv(ThreadingHTTPServer):
            allow_reuse_address = True

        self.httpd = _Srv(("127.0.0.1", self.port), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None


class Decision1FixedHomeTests(TempHome):
    def test_default_home_is_dot_gatehouse_and_terminal_guard_protects_it(self):
        self.assertEqual(paths.default_home(), Path.home() / ".gatehouse")
        root = Path(tempfile.mkdtemp(prefix="gh-d1-root-"))
        try:
            with self.assertRaises(terminal_tools.TerminalToolError):
                terminal_tools.check_command(
                    r"Get-Content $env:USERPROFILE\.gatehouse\config.json",
                    root=str(root), protected_dirs=[self.home],
                )
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_legacy_home_migration_preserves_identities_oauth_and_tsnet(self):
        legacy = Path(tempfile.mkdtemp(prefix="gh-legacy-"))
        target = Path(tempfile.mkdtemp(prefix="gh-dotgh-"))
        try:
            # Build legacy home with 2 AIs, 1 OAuth client and tsnet-state
            old_st = store.Store(legacy)
            _, k1 = old_st.create_identity("ia-um", preset="web")
            old_st.create_identity("ia-dois", preset="leitura")
            old_oa = oauth.OAuthServer(old_st)
            old_oa.register_client({
                "client_name": "Claude Web",
                "redirect_uris": ["https://claude.ai/cb"],
                "token_endpoint_auth_method": "none",
            })
            (legacy / "tsnet-state").mkdir()
            (legacy / "tsnet-state" / "tailscaled.state").write_text("STATE", encoding="utf-8")

            # New fixed home migrates legacy home with pre-backup
            new_st = store.Store(target)
            new_oa = oauth.OAuthServer(new_st)
            rep = backup_import.migrate_legacy_home(target, [legacy], new_st, new_oa)
            self.assertIsNotNone(rep)
            self.assertEqual(rep["before"], {"identities": 0, "oauth_clients": 0})
            self.assertEqual(rep["after"], {"identities": 2, "oauth_clients": 1})
            self.assertTrue(rep["tsnet_state_copied"])
            self.assertTrue(Path(rep["backup_path"]).is_dir())
            self.assertEqual(new_st.authenticate(k1), "ia-um")
            self.assertTrue((target / "tsnet-state" / "tailscaled.state").exists())

            # Second run is a no-op (idempotent)
            self.assertIsNone(backup_import.migrate_legacy_home(target, [legacy], new_st, new_oa))
        finally:
            shutil.rmtree(legacy, ignore_errors=True)
            shutil.rmtree(target, ignore_errors=True)


class Decision6ServerNameTests(TempHome):
    def test_mcp_initialize_and_oauth_announce_gatehouse(self):
        st = store.Store(self.home)
        st.create_identity("web-claude", preset="web")
        disp = mcp_server.MCPDispatcher(st)
        resp = disp.handle_rpc("web-claude", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        info = resp["result"]["serverInfo"]
        self.assertEqual(info["name"], "Gatehouse")
        self.assertEqual(info["title"], "Gatehouse")

        meta = oauth.OAuthServer.protected_resource_metadata("https://gatehouse.tail88b983.ts.net")
        self.assertEqual(meta["resource_name"], "Gatehouse")


class Decision7HonestOpenVikingProbeTests(TempHome):
    def test_three_states_and_auto_recovery_without_toggling(self):
        st = store.Store(self.home)
        st.create_identity("web-claude", preset="web")
        ov = _SwitchableOV()
        agg = aggregator.Aggregator(st)
        agg.register_http("ov", "Memória (OpenViking)", ov.url, is_memory=True)
        try:
            # 1a. Online (JSON)
            s_on = agg.memory_status()
            self.assertTrue(s_on["online"])
            self.assertTrue(s_on["server_up"])
            self.assertEqual(s_on["status"], "online")
            self.assertEqual(s_on["tools_count"], 2)

            # 1b. Online (Streamable HTTP SSE)
            ov.mode = "sse"
            s_sse = agg.memory_status()
            self.assertTrue(s_sse["online"])
            self.assertEqual(s_sse["tools_count"], 2)

            # 2. Server UP returning HTTP 401 or 404 (must NOT claim server is down!)
            ov.mode = "401"
            s_401 = agg.memory_status()
            self.assertFalse(s_401["online"])
            self.assertTrue(s_401["server_up"])
            self.assertEqual(s_401["status"], "auth_required")
            self.assertEqual(s_401["http_status"], 401)

            ov.mode = "404"
            s_404 = agg.memory_status()
            self.assertFalse(s_404["online"])
            self.assertTrue(s_404["server_up"])
            self.assertEqual(s_404["status"], "route_error")
            self.assertEqual(s_404["http_status"], 404)

            # 3. Server DOWN -> offline with recovery phrase -> comes back -> auto-recovers!
            ov.stop()
            s_off = agg.memory_status()
            self.assertFalse(s_off["online"])
            self.assertFalse(s_off["server_up"])
            self.assertEqual(s_off["status"], "offline")
            self.assertIn("reconecta sozinho", s_off["error"])

            # Restart OpenViking on the same port — zero manual toggle needed
            ov.mode = "json"
            ov.start()
            s_back = agg.memory_status()
            self.assertTrue(s_back["online"])
            self.assertEqual(s_back["tools_count"], 2)
            # And tools/list immediately exposes ov__search
            tools = {t["name"] for t in agg.list_tools_for("web-claude", st.identity("web-claude"))}
            self.assertIn("ov__search", tools)
        finally:
            ov.stop()


if __name__ == "__main__":
    unittest.main()
