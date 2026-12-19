"""Catalog headroom, live catalog, pending alerts."""
from __future__ import annotations

import http.client
import json
import re
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path

from gatehouse import approvals, catalog_watch, economy, mcp_server, policy, sessions, store, web_api

CHANGED = "notifications/tools/list_changed"


def wait_for(cond, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


class CatalogHeadroomTest(unittest.TestCase):
    """at least 300 B free, and the listing still says how to use each tool."""

    def setUp(self) -> None:
        td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, td, True)
        self.st = store.Store(td)
        self.st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        self.disp = mcp_server.MCPDispatcher(self.st)

    def listed(self) -> dict[str, dict]:
        return {t["name"]: t for t in self.disp._tools_for("web-claude")}

    def test_budget_has_300_bytes_of_headroom_with_the_flag_off_and_on(self):
        for flag, room in ((False, 300), (True, 200)):
            self.st.config["conditional_reread"] = flag
            total = economy.definition_tax_report(list(self.listed().values()))["total_bytes"]
            self.assertLessEqual(total, 4110 - room, f"flag={flag}")

    def test_essential_guidance_survives_in_the_listing(self):
        essential = {
            "get_config": ("escopos", "primeiro"),
            "tool_describe": ("esquema", "uso"),
            "skill_load": ("skill", "lista"),
            "list_directory": ("listar", "pasta"),
            "read_file": ("inteiro", "fatia", "linhas"),
            "read_outline": ("estrutura", "linhas"),
            "search_code": ("buscar", "símbolos"),
            "context_query": ("1 chamada", "find", "symbol", "lines", "slice", "filter", "group", "json", "tool_describe"),
            "write_file": ("sobrescrever", "pausar"),
            "edit_file": ("substituir", "edits", "old_text", "new_text", "expected_hash", "leitura"),
            "delete_file": ("apagar", "pausa", "aprovação"),
        }
        tools = self.listed()
        for name, words in essential.items():
            for word in words:
                self.assertIn(word, tools[name]["description"].lower(), name)
        required = {"read_file": ["path"], "edit_file": ["path", "edits", "expected_hash"],
                    "run_terminal": None, "context_query": None}  # job_id and context_id stand on their own
        self.st.update_identity("web-claude", scopes=["read", "write", "terminal"])
        tools = self.listed()
        for name, fields in required.items():
            self.assertEqual(tools[name]["inputSchema"].get("required"), fields)

    def test_every_parameter_left_out_is_in_tool_describe_and_still_works(self):
        self.st.update_identity("web-claude", scopes=["read", "write", "terminal"])
        for name, params in mcp_server.EXTRA_PARAMS.items():
            full = mcp_server.full_schema(name)["inputSchema"]["properties"]
            if name in mcp_server.UNLISTED:
                self.assertNotIn(name, self.listed())
                continue
            slim = self.listed()[name]["inputSchema"]["properties"]
            for p in params:
                self.assertIn(p, full, name)
                self.assertNotIn(p, slim, name)
        res = self.disp.handle_rpc("web-claude", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "tool_describe", "arguments": {"name": "read_file"}}})["result"]
        self.assertIn("if_none_match", res["content"][0]["text"])

    def test_the_flag_brings_its_parameter_back(self):
        self.assertNotIn("if_none_match", self.listed()["read_file"]["inputSchema"]["properties"])
        self.st.config["conditional_reread"] = True
        self.assertIn("if_none_match", self.listed()["read_file"]["inputSchema"]["properties"])


class LiveCatalogTest(unittest.TestCase):
    """every catalog change reaches the client without reconnecting."""

    def setUp(self) -> None:
        td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, td, True)
        self.st = store.Store(td)
        _, self.key = self.st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        _, self.other = self.st.create_identity("web-gpt", preset="web", kind="key", label="ChatGPT")
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0)
        self.port = self.srv.start()
        self.addCleanup(self.srv.stop)
        self.assertTrue(wait_for(lambda: len(self.disp.catalog._now) == 2))

    def post(self, key: str, method: str, params: dict, sid: str = "") -> tuple[str, str, str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream"}
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        conn.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}), hdrs)
        r = conn.getresponse()
        body = r.read().decode("utf-8")
        conn.close()
        return r.getheader("Content-Type") or "", r.getheader("Mcp-Session-Id") or "", body

    def open_stream(self, key: str) -> list[str]:
        seen: list[str] = []
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", "/mcp", headers={"Authorization": f"Bearer {key}", "Accept": "text/event-stream"})
        resp = conn.getresponse()

        def _read():
            try:
                while True:
                    line = resp.readline().decode("utf-8", errors="replace")
                    if not line:
                        return
                    if CHANGED in line:
                        seen.append(line)
            except (OSError, ValueError):
                return

        threading.Thread(target=_read, daemon=True).start()
        self.addCleanup(conn.close)
        self.assertTrue(wait_for(lambda: len(seen) == 1), "announced on connect")
        return seen

    def test_every_owner_change_reaches_an_open_stream_and_only_the_affected_ai(self):
        mine, theirs = self.open_stream(self.key), self.open_stream(self.other)
        events = [
            ("terminal on", lambda: self.st.update_identity("web-claude", scopes=["read", "write", "terminal"])),
            ("terminal off", lambda: self.st.update_identity("web-claude", scopes=["read", "write"])),
            ("preset", lambda: self.st.update_identity("web-claude", preset="leitura")),
            ("paused", lambda: self.st.set_paused("web-claude", True)),
            ("resumed", lambda: self.st.set_paused("web-claude", False)),
        ]
        for n, (label, change) in enumerate(events, 2):
            change()
            self.assertTrue(wait_for(lambda: len(mine) == n), f"{label}: {len(mine)} of {n}")
        self.st.create_identity("web-novo", preset="web", kind="key")
        self.st.update_identity("web-claude", label="Outro nome")
        self.assertTrue(wait_for(lambda: "web-novo" in self.disp.catalog._now))
        self.assertEqual(len(mine), 6, "a label is not a catalog change")
        self.assertEqual(len(theirs), 1, "the other AI's catalog did not change")
        self.st.remove_identity("web-claude")
        self.assertTrue(wait_for(lambda: len(mine) == 7), "removed")

    def test_session_profile_changes_everyone(self):
        self.st.update_identity("web-claude", scopes=["read", "terminal"])
        self.assertTrue(wait_for(lambda: "run_terminal" in self.disp.catalog._now["web-claude"]["names"]))
        mine = self.open_stream(self.key)
        self.st.set_session_profile("leitura")
        self.assertTrue(wait_for(lambda: len(mine) == 2))

    def test_client_without_a_stream_is_told_inside_its_next_answer_once(self):
        _, sid, _ = self.post(self.key, "initialize", {"protocolVersion": "2025-06-18"})
        self.post(self.key, "tools/list", {}, sid)
        self.st.update_identity("web-claude", scopes=["read", "write", "terminal"])
        self.assertTrue(wait_for(lambda: self.srv._mcp_sessions[sid]["tools_dirty"]))
        ctype, _, body = self.post(self.key, "tools/call", {"name": "get_config", "arguments": {}}, sid)
        self.assertIn("text/event-stream", ctype)
        events = [json.loads(m) for m in re.findall(r"^data: (.+)$", body, re.M)]
        self.assertEqual([events[0].get("method"), events[1].get("id")], [CHANGED, 1])
        self.assertIn("run_terminal", events[1]["result"]["content"][0]["text"], "the model hears about it too")
        ctype, _, _ = self.post(self.key, "tools/call", {"name": "get_config", "arguments": {}}, sid)
        self.assertIn("application/json", ctype)

    def test_a_listing_clears_the_pending_announcement(self):
        _, sid, _ = self.post(self.key, "initialize", {"protocolVersion": "2025-06-18"})
        self.st.update_identity("web-claude", scopes=["read", "terminal"])
        self.assertTrue(wait_for(lambda: self.srv._mcp_sessions[sid]["tools_dirty"]))
        self.post(self.key, "tools/list", {}, sid)
        ctype, _, _ = self.post(self.key, "tools/call", {"name": "get_config", "arguments": {}}, sid)
        self.assertIn("application/json", ctype)


class GuidedFixTest(unittest.TestCase):
    def setUp(self) -> None:
        self.td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, self.td, True)
        self.w = catalog_watch.CatalogWatch(self.td)
        self.old = [{"name": "get_config"}, {"name": "read_file"}]
        self.new = self.old + [{"name": "run_terminal"}]

    def test_client_that_kept_the_old_list_gets_a_guided_fix(self):
        self.w.update("web-claude", self.old)
        self.w.listed("web-claude", self.old)
        self.assertTrue(self.w.update("web-claude", self.new))
        self.assertIsNone(self.w.advice("web-claude"), "it has time to refresh by itself")
        self.w.called("web-claude", "read_file", {})
        self.w._use["web-claude"]["changed_at"] -= 60
        tip = self.w.advice("web-claude")
        self.assertEqual((tip["reason"], tip["tools"], tip["client"], tip["can_open"]),
                         ("old_list", ["run_terminal"], "claude", True))
        self.assertIn("Conectores", tip["steps"][0])
        self.w.listed("web-claude", self.new)
        self.assertIsNone(self.w.advice("web-claude"))

    def test_app_update_with_new_tools_is_noticed_after_a_restart(self):
        self.w.update("web-gpt", self.old)
        self.w.listed("web-gpt", self.old)
        again = catalog_watch.CatalogWatch(self.td)
        again.update("web-gpt", self.new)
        again.called("web-gpt", "read_file", {})
        again._use["web-gpt"]["changed_at"] -= 60
        self.assertEqual(again.advice("web-gpt")["client"], "chatgpt")

    def test_tool_looked_up_but_never_used_points_to_the_switch_on_the_other_side(self):
        self.w.update("web-gpt", self.new)
        self.w.listed("web-gpt", self.new)
        self.w.called("web-gpt", "tool_describe", {"name": "run_terminal"})
        self.assertIsNone(self.w.advice("web-gpt"))
        later = time.time() + catalog_watch.IDLE_SECONDS + 1
        self.assertEqual(self.w.advice("web-gpt", now=later)["reason"], "tool_off")
        self.w.called("web-gpt", "run_terminal", {})
        self.assertIsNone(self.w.advice("web-gpt", now=later))

    def test_owner_can_dismiss(self):
        self.w.update("web-gpt", self.new)
        self.w.called("web-gpt", "tool_describe", {"name": "run_terminal"})
        self.w.dismiss("web-gpt")
        self.assertIsNone(self.w.advice("web-gpt", now=time.time() + 999))

    def test_the_model_is_taught_to_guide_the_owner(self):
        self.assertIn("ligue run_terminal nas configurações do conector", mcp_server.FRIENDLY_INSTRUCTIONS)
        self.assertIn("Apps conectados", self.w.notice_for_model("web-gemini"))
        self.assertIn("Personalizar → Conectores", self.w.notice_for_model("web-claude"))
        self.assertIn("Plugins → Gatehouse", self.w.notice_for_model("web-gpt"))


class OwnerAlertTest(unittest.TestCase):
    """the shell is told what waits, and stops hearing it once decided."""

    def setUp(self) -> None:
        td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, td, True)
        self.st = store.Store(td)
        self.st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.aq = approvals.ApprovalQueue(td, default_timeout=10)
        self.router = web_api.WebAppRouter(self.st, sessions.SessionManager(td), self.disp, aq=self.aq)
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0, route_handler=self.router, approval_queue=self.aq)
        self.port = self.srv.start()
        self.addCleanup(self.srv.stop)

    def health(self) -> dict:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/health")
        out = json.loads(conn.getresponse().read())
        conn.close()
        return out

    def test_pending_approval_is_announced_in_plain_words_and_ends_when_decided(self):
        self.assertEqual(self.health()["pending_ids"], [])
        t = threading.Thread(target=self.aq.request, daemon=True, args=(
            "web-claude", "run_terminal", "rodar comando: segredo", {"args": {"command": "type C:\\segredo.txt"}}))
        t.start()
        self.assertTrue(wait_for(lambda: self.health()["pending_ids"]))
        h = self.health()
        self.assertIn("Claude quer usar o terminal", h["pending_text"]["pt"])
        self.assertIn("Claude wants to use the terminal", h["pending_text"]["en"])
        self.assertNotIn("segredo", json.dumps(h), "/health has no login: no command, no path")
        self.aq.decide(h["pending_ids"][0], approved=False)
        t.join(timeout=5)
        self.assertEqual(self.health()["pending_ids"], [])

    def test_three_channels_are_on_by_default_and_switch_off_one_by_one(self):
        self.assertEqual(self.health()["alerts"], {"flash": True, "tray": True, "toast": True})
        self.router._ui_prefs["alert_toast"] = False
        self.assertEqual(self.health()["alerts"], {"flash": True, "tray": True, "toast": False})

    def test_every_action_that_can_pause_has_plain_words(self):
        for action, (_scope, klass) in policy.ACTIONS.items():
            if klass in ("sensitive", "floor") and not action.startswith("time_"):
                for lang in ("pt", "en"):
                    self.assertNotIn("_", policy.ACTION_TEXT[lang].get(action, "ok"))


if __name__ == "__main__":
    unittest.main()
