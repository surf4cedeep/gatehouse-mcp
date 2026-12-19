"""The content of an aggregated tool reaches the AI in content.text.

The fixture answers like OpenViking does: Streamable HTTP SSE ('data: {...}') with the
whole answer in structuredContent {"result": "..."}.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gatehouse import aggregator, envelope, mcp_server, store

SMALL = "[dir] user\n[dir] resources\n[dir] agent"
BIG = "[dir] user\n" + "".join(f"  [file] nota_{i:04d}.md — memória ação nº {i}\n" for i in range(400))
SECRET = "sk-proj-1234567890abcdefghijklmnop"


class _SSEViking:
    def __init__(self) -> None:
        self.calls: list[str] = []
        parent = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                m = msg.get("method")
                res: dict = {}
                if m == "tools/list":
                    ro = {"readOnlyHint": True}
                    res = {"tools": [
                        {"name": "list", "annotations": ro, "inputSchema": {"type": "object"}},
                        {"name": "tree", "annotations": ro, "inputSchema": {"type": "object"}},
                        {"name": "find", "annotations": ro, "inputSchema": {"type": "object"}},
                        {"name": "forget", "inputSchema": {"type": "object"}},
                    ]}
                elif m == "tools/call":
                    name = msg["params"]["name"]
                    parent.calls.append(name)
                    if name == "find":
                        sc = {"memories": [{"uri": "viking://user/nota.md", "abstract": f"chave {SECRET}"}], "total": 1}
                    else:
                        sc = {"result": BIG if name == "tree" else SMALL}
                    res = {"content": [{"type": "text", "text": json.dumps(sc)}],
                           "structuredContent": sc, "isError": False}
                data = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}, ensure_ascii=False)
                body = f"event: message\ndata: {data}\n\n".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class TestAggregateText(unittest.TestCase):
    def setUp(self) -> None:
        self.td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, self.td, True)
        self.ov = _SSEViking()
        self.addCleanup(self.ov.stop)
        st = store.Store(self.td)
        _, self.key = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        _, self.ro_key = st.create_identity("leitor", preset="leitura", kind="key", label="Leitor")
        agg = aggregator.Aggregator(st)
        agg.register_http("ov", "ov", self.ov.url, is_memory=True)
        self.addCleanup(agg.close)
        self.assertTrue(agg.test_connection("ov")["online"])
        self.approvals: list[str] = []

        def _approve(who, action, summary, details):
            self.approvals.append(action)
            return False, "negado pelo dono"

        disp = mcp_server.MCPDispatcher(st, approval_handler=_approve)
        srv = mcp_server.GatehouseHTTPServer(disp, port=0, aggregator=agg)
        self.url = f"http://127.0.0.1:{srv.start()}/mcp"
        self.addCleanup(srv.stop)

    def _rpc(self, method: str, params: dict, key: str = "") -> dict:
        req = urllib.request.Request(
            self.url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key or self.key}"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))["result"]

    def _call(self, name: str, args: dict | None = None, key: str = "") -> dict:
        return self._rpc("tools/call", {"name": name, "arguments": args or {}}, key)

    def test_text_block_carries_the_answer(self):
        res = self._call("ov__list")
        self.assertFalse(res["isError"])
        text = res["content"][0]["text"]
        self.assertIn("[dir] user", text)
        self.assertIn(SMALL, text)
        self.assertEqual(res["structuredContent"]["result"], SMALL)
        for bookkeeping in ("bytes_saved", "economy", "baseline_bytes"):
            self.assertNotIn(bookkeeping, text)

    def test_without_result_string_the_text_is_compact_json_and_redacted(self):
        text = self._call("ov__find", {"query": "nota"})["content"][0]["text"]
        self.assertIn('"uri":"viking://user/nota.md"', text)
        self.assertNotIn(SECRET, text)
        self.assertNotIn("economy", text)

    def test_large_answer_is_summarized_with_real_bytes_and_readable_pages(self):
        res = self._call("ov__tree")
        sc = res["structuredContent"]
        text = res["content"][0]["text"]
        self.assertTrue(sc["summarized"])
        self.assertIn("[dir] user", text)
        self.assertNotIn("0 B -> 0 B", text)
        m = re.search(r"resumida: (\d+) B no original, (\d+) B abaixo\.\n", text)
        self.assertIsNotNone(m, text[:300])
        original, delivered = int(m.group(1)), int(m.group(2))
        self.assertEqual(original, sc["truncation"]["original_bytes"])
        self.assertGreater(original, len(BIG.encode("utf-8")))
        body = text[m.end():].split("\nContinuar ")[0]
        self.assertEqual(delivered, len(body.encode("utf-8")))
        self.assertLessEqual(delivered, envelope.DEFAULT_AGGREGATE_MAX_BYTES)

        # Following only what the text says, the AI reads the rest with no gap.
        cont = re.search(r"read_file\(path='(chk_\w+_c0)', offset=(\d+), limit=(\d+)\)", text)
        self.assertIsNotNone(cont, text[-400:])
        log_id, offset, limit = cont.group(1), int(cont.group(2)), int(cont.group(3))
        got = body.split(envelope.CUT_MARKER)[0]
        self.assertEqual(len(got), offset)
        while offset is not None:
            page = self._call("read_file", {"path": log_id, "offset": offset, "limit": limit})
            head, _, chunk = page["content"][0]["text"].partition(":\n")
            got += chunk
            nxt = re.search(r"offset=(\d+)", head)
            offset = int(nxt.group(1)) if nxt else None
        self.assertEqual(got, BIG)

        raw = self._call("read_file", {"path": sc["chunk_id"]})
        self.assertIn("[dir] user", raw["content"][0]["text"])

    def test_unchanged_answer_stays_short(self):
        h = self._call("ov__list")["structuredContent"]["content_hash"]
        res = self._call("ov__list", {"if_none_match": h})
        self.assertEqual(res["content"][0]["text"], f"Sem mudança em ov__list (hash {h}).")

    def test_forget_stays_destructive_pauses_and_is_blocked_on_read_only_memory(self):
        self.assertEqual(aggregator.infer_tool_defaults("forget", {"name": "forget"}),
                         {"enabled": True, "scope": "write", "sensitive": True})
        res = self._call("ov__forget", {"uri": "viking://user/nota.md"})
        self.assertTrue(res["isError"])
        self.assertEqual(self.approvals, ["memory_forget"])

        listed = {t["name"] for t in self._rpc("tools/list", {}, self.ro_key)["tools"]}
        self.assertIn("ov__list", listed)
        self.assertNotIn("ov__forget", listed)
        res = self._call("ov__forget", {"uri": "viking://user/nota.md"}, self.ro_key)
        self.assertTrue(res["isError"])
        self.assertIn("memory_read_only", res["content"][0]["text"])
        self.assertEqual(self.approvals, ["memory_forget"])
        self.assertNotIn("forget", self.ov.calls)


if __name__ == "__main__":
    unittest.main()
