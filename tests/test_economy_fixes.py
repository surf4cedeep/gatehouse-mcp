"""Economy fixes and true alpha=0 window corners."""
from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from gatehouse import mcp_server, profile, store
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


class TestEconomyFixes(unittest.TestCase):
    def test_a1_tools_list_changed_capability_and_sse_broadcast(self):
        with tempfile.TemporaryDirectory(prefix="gh_lc_") as td:
            home = Path(td)
            st = store.Store(home)
            _, key = st.create_identity("web-claude", preset="web", kind="key")
            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                init = _mcp(base, key, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
                self.assertTrue(init["capabilities"]["tools"].get("listChanged"))

                seen: list[str] = []
                got_connect = threading.Event()
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=6)

                def _reader():
                    conn.request("GET", "/mcp", headers={"Authorization": f"Bearer {key}", "Accept": "text/event-stream"})
                    resp = conn.getresponse()
                    # Read priming + on-connect notifications/tools/list_changed + 1 broadcast
                    for _ in range(12):
                        ln = resp.readline().decode("utf-8", errors="replace")
                        if not ln:
                            break
                        seen.append(ln)
                        if "notifications/tools/list_changed" in ln:
                            got_connect.set()
                    conn.close()

                t = threading.Thread(target=_reader, daemon=True)
                t.start()
                self.assertTrue(got_connect.wait(timeout=3.0), "Expected list_changed on SSE connect")
                sent = srv.broadcast_tools_changed()
                self.assertGreaterEqual(sent, 1)
                t.join(timeout=2.0)
                hits = [ln for ln in seen if "notifications/tools/list_changed" in ln]
                self.assertGreaterEqual(len(hits), 2)
            finally:
                srv.stop()

    def test_a2_a3_a4_partial_read_saved_tokens_in_and_honest_session_dedup(self):
        with tempfile.TemporaryDirectory(prefix="gh_ec_") as td:
            home = Path(td)
            ws = home / "workspace"
            ws.mkdir(parents=True, exist_ok=True)
            big = ("A" * 100 + "\n") * 200  # 20,200 bytes
            (ws / "big.txt").write_text(big, encoding="utf-8")
            file_sz = (ws / "big.txt").stat().st_size
            st = store.Store(home)
            st.set_root(str(ws))
            _, key = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
            disp = mcp_server.MCPDispatcher(st)
            srv = mcp_server.GatehouseHTTPServer(disp, port=0)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # Two partial reads on the SAME file (1,000 bytes each out of file_sz bytes)
                r1 = _mcp(base, key, "tools/call", {"name": "read_file", "arguments": {"path": "big.txt", "offset": 0, "limit": 1000}})
                self.assertFalse(r1["isError"])
                ec1 = last_call(srv)
                self.assertEqual(ec1["baseline_bytes"], file_sz)
                self.assertEqual(ec1["economy_basis"], "partial_read_vs_full")
                self.assertGreater(ec1["tokens_in_est"], 0)

                r2 = _mcp(base, key, "tools/call", {"name": "read_file", "arguments": {"path": "big.txt", "offset": 1000, "limit": 1000}})
                self.assertFalse(r2["isError"])
                self.assertEqual(last_call(srv)["baseline_bytes"], file_sz)

                # Hourly token budget includes tokens_in_est + tokens_out_est
                used = disp.economy.hourly_tokens_used("web-claude")
                self.assertGreaterEqual(used, ec1["tokens_in_est"] + ec1["tokens_out_est"])

                # Honest session aggregation: per-call gross ~38,400 B vs session dedup < 20,200 B!
                summ = disp.economy.summary(hours=24)
                self.assertEqual(summ["savings_basis_label"], "vs leitura integral a cada chamada")
                self.assertGreater(summ["bytes_saved"], 35000)
                self.assertGreater(summ["session_bytes_saved"], 15000)
                self.assertLess(summ["session_bytes_saved"], summ["bytes_saved"])
            finally:
                srv.stop()

    def test_c_true_alpha_zero_transparent_window_config(self):
        cfg = json.loads((ROOT / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
        w = cfg["app"]["windows"][0]
        self.assertFalse(w["decorations"])
        self.assertTrue(w["transparent"])
        self.assertFalse(w["shadow"])
        rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("set_background_color(Some(tauri::window::Color(0, 0, 0, 0)))", rs)


if __name__ == "__main__":
    unittest.main()
