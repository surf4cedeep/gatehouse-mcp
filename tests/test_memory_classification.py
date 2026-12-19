"""The catalog and the call classify an aggregated tool from the same source.

A cold or empty cache must never turn a read into a destructive action, and an
unreachable server must be reported as such.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gatehouse import aggregator, store

RO = {"readOnlyHint": True}
TOOLS = [
    {"name": "list", "annotations": RO},
    {"name": "tree", "annotations": RO},
    {"name": "find", "annotations": RO},
    {"name": "write", "annotations": {"readOnlyHint": False, "destructiveHint": False}},
    {"name": "forget"},
]
READS = {"list", "tree", "find"}


class _MCP:
    def __init__(self, delay: float = 0.0) -> None:
        self.calls: list[str] = []
        self.listings = 0
        parent = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                res: dict = {}
                if msg.get("method") == "tools/list":
                    parent.listings += 1
                    time.sleep(delay)
                    res = {"tools": [dict(t, inputSchema={"type": "object"}) for t in TOOLS]}
                elif msg.get("method") == "tools/call":
                    parent.calls.append(msg["params"]["name"])
                    res = {"structuredContent": {"result": "ok"}}
                body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class TestClassification(unittest.TestCase):
    def setUp(self) -> None:
        self.td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, self.td, True)
        self.st = store.Store(self.td)
        self.st.create_identity("leitor", preset="leitura")
        self.st.create_identity("web-claude", preset="web")
        self.approvals: list[str] = []

    def _server(self, delay: float = 0.0) -> _MCP:
        srv = _MCP(delay)
        self.addCleanup(srv.stop)
        return srv

    def _agg(self, url: str, *, prefix: str = "ov", is_memory: bool = True) -> aggregator.Aggregator:
        agg = aggregator.Aggregator(self.st)
        self.addCleanup(agg.close)
        agg.register_http(prefix, prefix, url, is_memory=is_memory)
        return agg

    def _ident(self, name: str) -> dict:
        return self.st.identity(name)

    def _call(self, agg, who: str, tool: str):
        def _deny(who_, action, summary, details):
            self.approvals.append(action)
            return False, "negado pelo dono"
        return agg.call_tool(who, self._ident(who), tool, {"uri": "viking://user/x.md"}, _deny)

    def test_a_empty_cache_read_is_allowed_on_read_only_memory(self):
        srv = self._server()
        agg = self._agg(srv.url)
        ok, payload, tag = self._call(agg, "leitor", "ov__list")
        self.assertTrue(ok, payload)
        self.assertEqual(tag, "allowed")
        self.assertEqual(srv.calls, ["list"])

    def test_a_empty_cache_read_is_allowed_on_non_memory_aggregate(self):
        srv = self._server()
        agg = self._agg(srv.url, prefix="docs", is_memory=False)
        ok, payload, _ = self._call(agg, "leitor", "docs__list")
        self.assertTrue(ok, payload)

    def test_b_unreachable_server_is_reported_as_unavailable(self):
        dead = _MCP()
        url = dead.url
        dead.stop()
        agg = self._agg(url)
        for who, tool in (("leitor", "ov__list"), ("web-claude", "ov__forget")):
            ok, payload, tag = self._call(agg, who, tool)
            self.assertFalse(ok)
            self.assertEqual(tag, "error")
            self.assertEqual(payload["error"], "aggregate_unreachable")
            self.assertIn("indisponível", payload["message"])
            self.assertTrue(payload["next_step"])
        self.assertEqual(self.approvals, [])
        t0 = time.monotonic()
        self.assertEqual(agg.list_tools_for("leitor", self._ident("leitor")), [])
        self.assertLess(time.monotonic() - t0, 2.0)

    def test_c_forget_stays_refused_or_paused_with_empty_or_full_cache(self):
        for fill in (False, True):
            with self.subTest(full_cache=fill):
                srv = self._server()
                agg = self._agg(srv.url)
                if fill:
                    agg.list_tools_for("web-claude", self._ident("web-claude"))
                self.approvals.clear()
                ok, payload, _ = self._call(agg, "leitor", "ov__forget")
                self.assertFalse(ok)
                self.assertEqual(payload["error"], "memory_read_only")
                self.assertEqual(self.approvals, [])
                ok, payload, _ = self._call(agg, "web-claude", "ov__forget")
                self.assertFalse(ok)
                self.assertEqual(payload["error"], "approval_denied")
                self.assertEqual(self.approvals, ["memory_forget"])
                self.assertEqual(srv.calls, [])

    def test_d_catalog_and_call_agree_on_every_tool(self):
        srv = self._server()
        listed = {t["name"].split("__")[1]
                  for t in self._agg(srv.url).list_tools_for("leitor", self._ident("leitor"))}
        self.assertEqual(listed, READS)
        for tool in TOOLS:
            name = tool["name"]
            with self.subTest(tool=name):
                ok, payload, _ = self._call(self._agg(srv.url), "leitor", f"ov__{name}")
                self.assertEqual(ok, name in listed, payload)
                if not ok:
                    self.assertEqual(payload["error"], "memory_read_only")

    def test_e_slow_server_is_still_classified_right(self):
        srv = self._server(delay=1.0)
        agg = self._agg(srv.url)
        listed = {t["name"] for t in agg.list_tools_for("leitor", self._ident("leitor"))}
        self.assertEqual(listed, {f"ov__{n}" for n in READS})
        ok, payload, _ = self._call(self._agg(srv.url), "leitor", "ov__tree")
        self.assertTrue(ok, payload)

    def test_tool_the_server_does_not_have_is_named_as_such(self):
        srv = self._server()
        ok, payload, _ = self._call(self._agg(srv.url), "leitor", "ov__nope")
        self.assertFalse(ok)
        self.assertEqual(payload["error"], "unknown_tool")
        self.assertEqual(srv.calls, [])

    def test_no_memory_access_is_refused_without_contacting_the_server(self):
        srv = self._server()
        agg = self._agg(srv.url)
        self.st.update_identity("leitor", memory={"mode": "none", "namespaces": []})
        ok, payload, _ = self._call(agg, "leitor", "ov__list")
        self.assertFalse(ok)
        self.assertEqual(payload["error"], "no_memory")
        self.assertEqual(srv.listings, 0)


if __name__ == "__main__":
    unittest.main()
