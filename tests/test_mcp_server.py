"""Tests for the MCP JSON-RPC 2.0 HTTP server."""
import json
import shutil
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from gatehouse import mcp_server, store
from tests._util import TempHome


class MCPServerTests(TempHome):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="gh-mcp-root-"))
        self.st = store.Store(self.home)
        self.st.set_root(str(self.root))
        _, self.web_key = self.st.create_identity("web-claude", preset="web")
        _, self.dev_key = self.st.create_identity("local-dev", preset="dev")
        self.approval_decisions = []

        def approve_hook(who, action, summary, details):
            self.approval_decisions.append((who, action, summary))
            return self.allow_next_approval, ("ok" if self.allow_next_approval else "acao negada pelo dono")

        self.allow_next_approval = False
        self.disp = mcp_server.MCPDispatcher(self.st, approval_handler=approve_hook)
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0)
        self.port = self.srv.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.stop()
        shutil.rmtree(self.root, ignore_errors=True)
        super().tearDown()

    def _rpc(self, key: str | None, method: str, params: dict | None = None, req_id=1):
        body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(self.base + "/mcp", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw.decode("utf-8")) if raw else None)
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def _call_tool(self, key: str, name: str, arguments: dict):
        status, data = self._rpc(key, "tools/call", {"name": name, "arguments": arguments})
        self.assertEqual(status, 200)
        res = data["result"]
        payload = res.get("structuredContent") if not res["isError"] and "structuredContent" in res else json.loads(res["content"][0]["text"])
        return res["isError"], payload

    def test_health_and_unauthenticated_401(self):
        with urllib.request.urlopen(self.base + "/health", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertTrue(json.loads(resp.read().decode())["ok"])
        status, _ = self._rpc(None, "ping")
        self.assertEqual(status, 401)

    def test_initialize_and_tools_list_filtered_by_preset(self):
        status, data = self._rpc(self.web_key, "initialize", {"protocolVersion": "2024-11-05"})
        self.assertEqual(status, 200)
        self.assertEqual(data["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(data["result"]["serverInfo"]["name"], "Gatehouse")

        _, tl = self._rpc(self.web_key, "tools/list")
        names = {t["name"] for t in tl["result"]["tools"]}
        self.assertIn("get_config", names)
        self.assertIn("read_file", names)
        self.assertIn("edit_file", names)
        self.assertNotIn("run_terminal", names)
        self.assertNotIn("screenshot", names)
        self.assertNotIn("mouse_click", names)

    def test_web_flow_edit_snapshot_and_destructive_pause(self):
        err, cfg = self._call_tool(self.web_key, "get_config", {})
        self.assertFalse(err)
        self.assertEqual(cfg["identity"], "web-claude")

        self.disp.store.update_identity("web-claude", undo_copies=True)

        # Create + edit flow without pause
        err, _ = self._call_tool(self.web_key, "write_file",
                                 {"path": "oi.txt", "content": "versao1", "mode": "create"})
        self.assertFalse(err)
        err, _ = self._call_tool(self.web_key, "edit_file",
                                  {"path": "oi.txt", "old_text": "versao1", "new_text": "versao2",
                                   "expected_hash": mcp_server.envelope.sha256_short((self.root / "oi.txt").read_bytes())})
        self.assertFalse(err)
        self.assertEqual((self.root / "oi.txt").read_text(encoding="utf-8"), "versao2")
        edit_snap = self.disp.files.snapshots.list_snapshots(limit=1)[0]

        # Destructive delete pauses; denial preserves the file
        self.allow_next_approval = False
        err, payload = self._call_tool(self.web_key, "delete_file", {"path": "oi.txt"})
        self.assertTrue(err)
        self.assertEqual(payload["message"], "acao negada pelo dono")
        self.assertTrue((self.root / "oi.txt").exists())

        # Approving delete executes and snapshot can restore
        self.allow_next_approval = True
        err, _ = self._call_tool(self.web_key, "delete_file", {"path": "oi.txt"})
        self.assertFalse(err)
        self.assertFalse((self.root / "oi.txt").exists())
        self.disp.files.snapshots.restore(self.disp.files.snapshots.list_snapshots(limit=1)[0]["id"])
        self.assertEqual((self.root / "oi.txt").read_text(encoding="utf-8"), "versao2")
        # Restore pre-edit returns versao1
        self.disp.files.snapshots.restore(edit_snap["id"])
        self.assertEqual((self.root / "oi.txt").read_text(encoding="utf-8"), "versao1")

    def test_terminal_denied_for_web_and_paused_identity_blocked(self):
        err, payload = self._call_tool(self.web_key, "run_terminal", {"command": "Write-Output 1"})
        self.assertTrue(err)
        self.assertEqual(payload["error"], "no_scope_terminal")

        self.st.set_paused("web-claude", True)
        err, payload = self._call_tool(self.web_key, "read_file", {"path": "oi.txt"})
        self.assertTrue(err)
        self.assertEqual(payload["error"], "paused")

    def test_session_profile_readonly_blocks_write_immediately(self):
        self.st.set_session_profile("leitura")
        err, payload = self._call_tool(self.web_key, "write_file",
                                       {"path": "x.txt", "content": "a", "mode": "create"})
        self.assertTrue(err)
        self.assertEqual(payload["error"], "session_profile")


if __name__ == "__main__":
    unittest.main()
