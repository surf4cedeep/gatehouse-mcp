"""Economy consistency: bytes saved is always baseline minus bytes out."""
from __future__ import annotations

import base64
import json
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from gatehouse import mcp_server, profile, sessions, store, web_api
from tests.ledger import last_call

ROOT = Path(__file__).resolve().parent.parent


def _mcp(base: str, key: str, method: str, params: dict, req_id: int = 1) -> dict:
    req = urllib.request.Request(
        f"{base}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read())["result"]


def _api(base: str, cookie: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Cookie": cookie, "Origin": base}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=8) as r:
        return r.status, json.loads(r.read())


class TestEconomyConsistency(unittest.TestCase):

    def test_item11_economy_bytes_saved_equals_baseline_minus_bytes_out(self):
        with tempfile.TemporaryDirectory(prefix="gh_econ_") as td:
            home = Path(td)
            ws = home / "workspace"
            ws.mkdir(parents=True, exist_ok=True)
            lines = [f"def func_{i}(x):\n    return x + {i}  # padding line for size\n" for i in range(180)]
            (ws / "mod.py").write_text("".join(lines), encoding="utf-8")

            st = store.Store(home)
            st.set_root(str(ws))
            _, key = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                calls = [
                    ("read_outline", {"path": "mod.py"}, "outline_vs_full"),
                    ("read_lines", {"path": "mod.py", "start_line": 1, "end_line": 6}, "lines_slice_vs_full"),
                    ("read_file", {"path": "mod.py", "offset": 0, "limit": 200}, "partial_read_vs_full"),
                    ("search_code", {"query": "func_42", "limit": 3}, "search_snippets_vs_scan"),
                    ("edit_file", {"path": "mod.py", "old_text": "return x + 0", "new_text": "return x + 100",
                                   "expected_hash": mcp_server.envelope.sha256_short((ws / "mod.py").read_bytes())}, "compact_diff"),
                ]
                for tool_name, arguments, expected_basis in calls:
                    r = _mcp(base, key, "tools/call", {"name": tool_name, "arguments": arguments})
                    self.assertFalse(r["isError"], f"{tool_name} failed: {r}")
                    self.assertNotIn("economy", r["structuredContent"])
                    ec = last_call(srv)
                    self.assertEqual(ec["economy_basis"], expected_basis)
                    self.assertGreater(ec["baseline_bytes"], 0)
                    expected_saved = max(0, ec["baseline_bytes"] - ec["bytes_out"])
                    self.assertEqual(
                        ec["bytes_saved"], expected_saved,
                        f"{tool_name}: {ec['bytes_saved']} != {ec['baseline_bytes']} - {ec['bytes_out']}",
                    )
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
