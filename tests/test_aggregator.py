"""Tests for MCP aggregation, OpenViking dual-gate memory (ov__*), stdio
aggregates and SSRF protection."""
import json
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gatehouse import aggregator, mcp_server, store
from tests._util import TempHome


class _FakeOVServer:
    """Minimal local HTTP MCP server simulating OpenViking on 127.0.0.1:0."""

    def __init__(self):
        self.calls = []
        parent = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                method = msg.get("method")
                if method == "tools/list":
                    res = {"tools": [
                        {"name": "search", "description": "Buscar memórias", "inputSchema": {"type": "object"},
                         "annotations": {"readOnlyHint": True}},
                        {"name": "write", "description": "Escrever memória", "inputSchema": {"type": "object"},
                         "annotations": {"readOnlyHint": False, "destructiveHint": False}},
                        {"name": "forget", "description": "Esquecer memória", "inputSchema": {"type": "object"}},
                    ]}
                elif method == "tools/call":
                    p = msg.get("params") or {}
                    parent.calls.append((p.get("name"), p.get("arguments")))
                    res = {"ok": True, "tool": p.get("name"), "args": p.get("arguments")}
                else:
                    res = {}
                body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


STDIO_HELPER = """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}
    elif m == "tools/list":
        res = {"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}]}
    elif m == "tools/call":
        res = {"echoed": msg["params"]["arguments"]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}) + "\\n")
    sys.stdout.flush()
"""


class AggregatorAndMemoryGateTests(TempHome):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="gh-agg-root-"))
        self.st = store.Store(self.home)
        self.st.set_root(str(self.root))
        self.ov = _FakeOVServer()
        self.agg = aggregator.Aggregator(self.st)
        self.agg.register_http("ov", "Memória (OpenViking)", self.ov.url, is_memory=True)

        self.allow_approval = False
        self.disp = mcp_server.MCPDispatcher(
            self.st,
            approval_handler=lambda w, a, s, d: (self.allow_approval, "ok" if self.allow_approval else "acao negada pelo dono"),
        )
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0, aggregator=self.agg)
        self.port = self.srv.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.stop()
        self.ov.stop()
        shutil.rmtree(self.root, ignore_errors=True)
        super().tearDown()

    def _rpc(self, key: str, method: str, params: dict | None = None):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode("utf-8")
        req = urllib.request.Request(
            self.base + "/mcp", data=body, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read().decode("utf-8"))

    def _call(self, key: str, name: str, args: dict):
        res = self._rpc(key, "tools/call", {"name": name, "arguments": args})["result"]
        payload = res.get("structuredContent") if not res["isError"] and "structuredContent" in res else json.loads(res["content"][0]["text"])
        return res["isError"], payload

    def test_dual_gate_pc_and_memory_policies_and_forget_pause(self):
        _, web_key = self.st.create_identity("web-claude", preset="web")
        _, ro_key = self.st.create_identity("leitor", preset="leitura")
        self.st.update_identity("web-claude", memory={"mode": "readwrite", "namespaces": ["viking://user/dono/projetos"]})

        # Same connection exposes both PC tools and ov__*
        tools = {t["name"] for t in self._rpc(web_key, "tools/list")["result"]["tools"]}
        self.assertIn("read_file", tools)
        self.assertIn("ov__search", tools)
        self.assertIn("ov__write", tools)
        self.assertIn("ov__forget", tools)

        # Read-only AI sees ov__search, not ov__write, and calling ov__write is denied
        ro_tools = {t["name"] for t in self._rpc(ro_key, "tools/list")["result"]["tools"]}
        self.assertIn("ov__search", ro_tools)
        self.assertNotIn("ov__write", ro_tools)
        err, payload = self._call(ro_key, "ov__write", {"uri": "viking://user/dono/x", "content": "a"})
        self.assertTrue(err)
        self.assertEqual(payload["error"], "memory_read_only")

        # Namespace allowed vs denied
        err, _ = self._call(web_key, "ov__write", {"uri": "viking://user/dono/projetos/nota.md"})
        self.assertFalse(err)
        err, payload = self._call(web_key, "ov__write", {"uri": "viking://user/dono/privado/x.md"})
        self.assertTrue(err)
        self.assertEqual(payload["error"], "memory_namespace")

        # Reading without saying where would reach everything: refused, with what to do
        err, payload = self._call(web_key, "ov__search", {"query": "x"})
        self.assertTrue(err)
        self.assertEqual(payload["error"], "memory_namespace_missing")
        self.assertIn("viking://user/dono/projetos", payload["next_step"])
        err, _ = self._call(web_key, "ov__search", {"query": "x", "uri": "viking://user/dono/projetos"})
        self.assertFalse(err)
        # an AI without a restriction searches as before
        err, _ = self._call(ro_key, "ov__search", {"query": "x"})
        self.assertFalse(err)

        # ov__forget pauses for approval
        self.allow_approval = False
        err, payload = self._call(web_key, "ov__forget", {"uri": "viking://user/dono/projetos/nota.md"})
        self.assertTrue(err)
        self.assertEqual(payload["error"], "approval_denied")

        self.allow_approval = True
        err, payload = self._call(web_key, "ov__forget", {"uri": "viking://user/dono/projetos/nota.md"})
        self.assertFalse(err)
        self.assertTrue(payload["ok"])

    def test_memory_status_honest_online_and_offline(self):
        st_on = self.agg.memory_status()
        self.assertTrue(st_on["online"])
        self.assertEqual(st_on["tools_count"], 3)
        self.assertIsNotNone(st_on["latency_ms"])

        self.ov.stop()
        st_off = self.agg.memory_status()
        self.assertFalse(st_off["online"])
        self.assertIsNone(st_off["latency_ms"])

    def test_stdio_aggregate_runs_hidden_and_proxies_calls(self):
        _, web_key = self.st.create_identity("web-claude", preset="web")
        self.agg.register_stdio("demo", "Demo Stdio", [sys.executable, "-u", "-c", STDIO_HELPER])
        tools = {t["name"] for t in self._rpc(web_key, "tools/list")["result"]["tools"]}
        self.assertIn("demo__echo", tools)
        err, payload = self._call(web_key, "demo__echo", {"msg": "oi"})
        self.assertFalse(err)
        self.assertEqual(payload["echoed"], {"msg": "oi"})

    def test_ssrf_blocked_targets(self):
        bad_urls = [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "http://10.0.0.1:8080/mcp",
            "https://192.168.1.1/mcp",
            "https://172.16.0.5/mcp",
            "https://0.0.0.0/mcp",
            "http://example.com/mcp",
            "file:///C:/Windows/win.ini",
            "gopher://127.0.0.1:1933/",
        ]
        for u in bad_urls:
            with self.assertRaises(aggregator.AggregateError, msg=f"should block SSRF url: {u}"):
                aggregator.validate_aggregate_url(u)


if __name__ == "__main__":
    unittest.main()
