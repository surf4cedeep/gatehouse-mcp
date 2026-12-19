"""Permanent audits & regression tests:
1. Tauri v2 ACL audit: every shell command in generate_handler! must be registered
   in build.rs AppManifest AND allowed in capabilities/default.json.
2. Default workspace (.gatehouse/workspace) allows write_file + list_directory,
   while config.json, chaves.txt and snapshots remain strictly denied.
3. Permanent rule: zero bare 'Erro' toasts anywhere in UI assets.
4. Button audit: every interactive button id/data-* in HTML/JS has a wired handler
   and critical button endpoints are exercised in a real HTTP harness.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
import urllib.request
from pathlib import Path

from gatehouse import aggregator, approvals, keys, mcp_server, network, oauth, sessions, store, web_api
from tests._util import TempHome

ROOT = Path(__file__).resolve().parent.parent


class TauriAclAndButtonAuditTests(TempHome):
    def test_every_shell_command_has_manifest_and_acl_permission(self):
        main_rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        build_rs = (ROOT / "src-tauri" / "build.rs").read_text(encoding="utf-8")
        caps = json.loads((ROOT / "src-tauri" / "capabilities" / "default.json").read_text(encoding="utf-8"))

        m = re.search(r"generate_handler!\s*\[([^\]]+)\]", main_rs)
        self.assertIsNotNone(m, "generate_handler! not found in main.rs")
        commands = [c.strip() for c in m.group(1).split(",") if c.strip()]
        self.assertGreaterEqual(len(commands), 2)

        perms = set(caps.get("permissions", []))
        for cmd in commands:
            self.assertIn(f'"{cmd}"', build_rs, f"Command {cmd} missing from build.rs AppManifest")
            allow_perm = "allow-" + cmd.replace("_", "-")
            self.assertIn(allow_perm, perms, f"Command {cmd} missing ACL permission {allow_perm} in default.json")

        remote_urls = (caps.get("remote") or {}).get("urls", [])
        self.assertEqual(remote_urls, ["http://127.0.0.1:1934/*"])

    def test_default_workspace_allows_write_and_list_while_protecting_config_and_keys(self):
        st = store.Store(self.home)
        self.assertEqual(Path(st.root).resolve(), (self.home / "workspace").resolve())
        st.create_identity("claude-web", preset="web", kind="oauth")
        disp = mcp_server.MCPDispatcher(st)

        def _mcp_call(tool: str, arguments: dict) -> dict:
            resp = disp.handle_rpc("claude-web", {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            })
            return resp["result"]

        # write_file in default workspace must succeed
        r_write = _mcp_call("write_file", {"path": "ola.txt", "content": "gatehouse ok"})
        self.assertFalse(r_write.get("isError"), f"write_file failed on default workspace: {r_write}")

        # list_directory on default workspace must succeed and list ola.txt
        r_list = _mcp_call("list_directory", {"path": "."})
        self.assertFalse(r_list.get("isError"), f"list_directory failed on default workspace: {r_list}")
        self.assertIn("ola.txt", json.dumps(r_list))

        # read_file on default workspace must succeed
        r_read = _mcp_call("read_file", {"path": "ola.txt"})
        self.assertFalse(r_read.get("isError"), f"read_file failed on default workspace: {r_read}")
        self.assertIn("gatehouse ok", json.dumps(r_read))

        # Reading config.json, chaves.txt or snapshots via traversal or absolute path MUST stay denied
        for forbidden in (
            "../config.json",
            "../chaves.txt",
            str((self.home / "config.json").resolve()),
            str((self.home / "chaves.txt").resolve()),
            str((self.home / "snapshots").resolve()),
        ):
            r_bad = _mcp_call("read_file", {"path": forbidden})
            self.assertTrue(r_bad.get("isError"), f"Protected path {forbidden} was NOT blocked: {r_bad}")

    def test_zero_bare_erro_toasts_in_ui(self):
        for p in (ROOT / "gatehouse" / "ui").rglob("*"):
            if p.is_file() and p.suffix in (".js", ".html"):
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn('|| "Erro"', txt, f"Bare 'Erro' fallback found in {p.name}")
                self.assertNotIn("|| 'Erro'", txt, f"Bare 'Erro' fallback found in {p.name}")
                self.assertNotIn('toast("Erro")', txt, f"Bare toast('Erro') found in {p.name}")
                self.assertNotIn("toast('Erro')", txt, f"Bare toast('Erro') found in {p.name}")

    def test_every_ui_button_has_a_handler_and_core_actions_work_in_harness(self):
        html = (ROOT / "gatehouse" / "ui" / "index.html").read_text(encoding="utf-8")
        app_js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        combined = html + "\n" + app_js

        # Collect every <button ... id="X"> across HTML + JS templates
        btn_tags = re.findall(r"<button\b[^>]*>", combined)
        self.assertGreater(len(btn_tags), 20)
        for tag in btn_tags:
            id_m = re.search(r'\bid="([^"]+)"', tag)
            data_m = re.search(r'\bdata-([a-z0-9-]+)=', tag)
            self.assertTrue(id_m or data_m, f"Button without id or data-* handler hook: {tag}")
            if id_m and not data_m:
                bid = id_m.group(1)
                self.assertIn(bid, app_js, f"Button #{bid} has no handler reference in app.js")

        # Exercise button backend flows in a real HTTP harness (including Alterar pasta -> /api/root)
        new_root = Path(tempfile.mkdtemp(prefix="gh_new_root_"))
        st = store.Store(self.home)
        sm = sessions.SessionManager(self.home)
        oa = oauth.OAuthServer(st)
        agg = aggregator.Aggregator(st)
        net = network.NetworkManager(st)
        net.set_transport(network.TRANSPORT_LOCAL)
        aq = approvals.ApprovalQueue(self.home)
        disp = mcp_server.MCPDispatcher(st)
        router = web_api.WebAppRouter(st, sm, disp, oa=oa, agg=agg, net=net, aq=aq)
        srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router, oauth_server=oa, aggregator=agg)
        port = srv.start()
        base = f"http://127.0.0.1:{port}"
        try:
            admin_key = keys.read_keys_file(st.keys_path)["admin"]
            _, tok = sm.login_with_key(st, admin_key)
            hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={tok}", "Content-Type": "application/json", "Origin": base}

            # 1) Alterar pasta aprovada (/api/root)
            req = urllib.request.Request(
                base + "/api/root",
                data=json.dumps({"root": str(new_root)}).encode("utf-8"),
                headers=hdrs, method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 200)
                body = json.loads(r.read().decode())
                self.assertEqual(Path(body["root"]).resolve(), new_root.resolve())

            # 2) Criar IA (/api/identities/create)
            req2 = urllib.request.Request(
                base + "/api/identities/create",
                data=json.dumps({"name": "audit-ai", "preset": "web"}).encode("utf-8"),
                headers=hdrs, method="POST",
            )
            with urllib.request.urlopen(req2, timeout=5) as r:
                self.assertIn(r.status, (200, 201))
                self.assertTrue(json.loads(r.read().decode())["key"].startswith("gh_"))

            # 3) Selftest + retry-login + prefs
            for path, method, payload in (
                ("/api/selftest", "GET", None),
                ("/api/network/retry-login", "POST", b"{}"),
                ("/api/prefs", "POST", json.dumps({"lang": "pt"}).encode("utf-8")),
                ("/api/onboarding/complete", "POST", b"{}"),
            ):
                rq = urllib.request.Request(base + path, data=payload, headers=hdrs, method=method)
                with urllib.request.urlopen(rq, timeout=5) as r:
                    self.assertEqual(r.status, 200)
        finally:
            srv.stop()
            shutil.rmtree(new_root, ignore_errors=True)

    def test_explicit_migration_never_runs_silently(self):
        from gatehouse import backup_import
        app_py = (ROOT / "gatehouse" / "app.py").read_text(encoding="utf-8")
        self.assertNotIn("backup_import.migrate_legacy_home", app_py)
        self.assertIn("backup_import.detect_legacy_home", app_py)

        # Detection must NOT modify target_home or create backups until owner consents
        legacy = Path(tempfile.mkdtemp(prefix="gh_leg_"))
        try:
            old_st = store.Store(legacy)
            old_st.create_identity("legacy-ai", preset="web", kind="key")
            new_st = store.Store(self.home)
            det = backup_import.detect_legacy_home(self.home, [legacy])
            self.assertIsNotNone(det)
            self.assertEqual(det["identities_count"], 1)
            self.assertNotIn("legacy-ai", new_st.identities())

            # Explicit migration backs up, migrates, and records audit
            rep = backup_import.migrate_legacy_home(self.home, [legacy], new_st, None)
            self.assertIsNotNone(rep)
            self.assertIn("legacy-ai", new_st.identities())
            self.assertTrue(Path(rep["backup_path"]).is_dir())
        finally:
            shutil.rmtree(legacy, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
