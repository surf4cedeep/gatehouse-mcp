"""Stopping the server waits for the call that was already answered.

The economy row is written after the answer leaves. stop() used to return before that, so
the last row could be lost and the folder could not be removed on Windows (WinError 32 on
audit/economy.db, seen on a busy machine).
"""
from __future__ import annotations

import json
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from gatehouse import mcp_server, oauth, store


class TestStopWaitsForRecords(unittest.TestCase):
    def test_item0_stop_waits_for_the_economy_row_and_frees_the_folder(self):
        with tempfile.TemporaryDirectory(prefix="gh_") as td:
            home = Path(td)
            st = store.Store(home)
            ws = home / "workspace"
            ws.mkdir(exist_ok=True)
            (ws / "a.txt").write_text("oi", encoding="utf-8")
            st.set_root(str(ws))
            _, key = st.create_identity("web-claude")
            disp = mcp_server.MCPDispatcher(st)
            real = disp.economy._connect

            def slow_connect():  # a busy machine: longer than one serve_forever poll (0.5 s)
                con = real()
                time.sleep(0.7)
                return con

            disp.economy._connect = slow_connect
            srv = mcp_server.GatehouseHTTPServer(disp, port=0)
            port = srv.start()
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "read_file", "arguments": {"path": "a.txt"}}}).encode()
            req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=body, headers={
                "Content-Type": "application/json", "Authorization": f"Bearer {key}"})
            with urllib.request.urlopen(req, timeout=10) as r:
                self.assertEqual(r.status, 200)
            srv.stop()
            self.assertEqual(disp.economy._inflight, {}, "a row was still being written after stop()")
            con = real()
            try:
                rows = con.execute("SELECT COUNT(*) FROM economy_events WHERE wire_bytes > 0").fetchone()[0]
            finally:
                con.close()
            self.assertEqual(rows, 1)
            # Leaving the block removes the folder: an open economy.db raises PermissionError here.

    def test_item0_stop_waits_for_the_log_line_of_any_request(self):
        with tempfile.TemporaryDirectory(prefix="gh_") as td:
            st = store.Store(Path(td))
            oa = oauth.OAuthServer(st)
            written = []

            def slow_diag(stage, **_kw):  # written after the 401 left
                with (Path(td) / "diag.log").open("a", encoding="utf-8") as fh:
                    time.sleep(0.7)
                    fh.write(stage)
                written.append(stage)

            oa.diag = slow_diag
            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0, oauth_server=oa)
            port = srv.start()
            with self.assertRaises(urllib.error.HTTPError) as denied:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/mcp", timeout=10)
            denied.exception.close()
            srv.stop()
            self.assertEqual(written, ["mcp_get"])

    def test_item0_a_call_that_never_ends_does_not_hold_stop_forever(self):
        with tempfile.TemporaryDirectory(prefix="gh_") as td:
            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(store.Store(Path(td))), port=0)
            srv.start()
            with srv._busy_call():
                t0 = time.monotonic()
                srv.stop()
                self.assertLess(time.monotonic() - t0, mcp_server.STOP_WAIT + 2.0)


if __name__ == "__main__":
    unittest.main()
