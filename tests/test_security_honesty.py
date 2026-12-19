"""Segurança e honestidade: fechar os bloqueadores (perfil CORE).

Named tests per item. Item 1 runs end-to-end with the EMBEDDED release key (no
key injection): the fixture in tests/fixtures/update_e2e was signed offline
with the matching private key, is expired on purpose (harmless if replayed) and
the tests move the updater clock — never the key — to exercise the full flow.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

from gatehouse import __version__, crypto_stdlib, updater
from tests.ledger import last_call

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "update_e2e"


class _Srv:
    def __init__(self):
        self.routes: dict[str, tuple[int, bytes, dict]] = {}
        parent = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status, body, extra = parent.routes.get(self.path, (404, b"nf", {}))
                self.send_response(status)
                for k, v in extra.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a):
                pass

        self._s = socketserver.TCPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self._s.server_address[1]}"
        threading.Thread(target=self._s.serve_forever, daemon=True).start()

    def json(self, path, obj):
        self.routes[path] = (200, json.dumps(obj).encode(), {"Content-Type": "application/json"})

    def raw(self, path, data):
        self.routes[path] = (200, data, {"Content-Type": "application/octet-stream"})

    def redirect(self, path, location):
        self.routes[path] = (302, b"", {"Location": location})

    def stop(self):
        self._s.shutdown()
        self._s.server_close()


def _fixture():
    man = json.loads((FIX / "manifest.json").read_text(encoding="utf-8"))
    pkg = (FIX / "package.bin").read_bytes()
    return man, pkg


class TestUpdaterKey(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="gh-upd-"))
        self.srv = _Srv()

    def tearDown(self):
        self.srv.stop()
        shutil.rmtree(self.td, ignore_errors=True)

    def test_item1_embedded_key_is_valid_prime_order_point(self):
        pub = bytes.fromhex(updater.EMBEDDED_PUBLIC_KEY_HEX)
        self.assertTrue(crypto_stdlib.ed25519_public_key_is_valid(pub))
        updater.validate_public_key_hex(updater.EMBEDDED_PUBLIC_KEY_HEX)  # no raise

    def test_item1_rust_shell_embeds_the_same_key(self):
        rs = (ROOT / "src-tauri" / "src" / "update_verify.rs").read_text(encoding="utf-8")
        self.assertIn(f'"{updater.EMBEDDED_PUBLIC_KEY_HEX}"', rs)
        main_rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("update_verify::verify_staged", main_rs)

    def test_item1_end_to_end_with_embedded_key_signed_passes_tampered_fails(self):
        man, pkg = _fixture()
        man = dict(man, url=self.srv.base + "/pkg.bin")  # URL is not signed; integrity is.
        self.srv.raw("/pkg.bin", pkg)
        self.srv.json("/m.json", man)
        clock = lambda: man["expires"] - 3600  # noqa: E731
        upd = updater.Updater(self.td, current_version=__version__, profile="core",
                              manifest_url=self.srv.base + "/m.json", now_fn=clock)
        self.assertEqual(upd.public_key_hex, updater.EMBEDDED_PUBLIC_KEY_HEX)
        st = upd.check()
        self.assertTrue(st["update_available"])
        target = self.td / "Gatehouse.exe"
        target.write_bytes(b"OLD")
        upd.download_and_stage(confirmed=True, target_exe=target)
        res = upd.apply_staged(health_check_fn=lambda: True)
        self.assertTrue(res["ok"])
        self.assertEqual(target.read_bytes(), pkg)

        # Tampered signature -> refused before any download.
        td2 = Path(tempfile.mkdtemp(prefix="gh-upd2-"))
        try:
            sig = man["signature"]
            bad = dict(man, signature=("0" if sig[0] != "0" else "1") + sig[1:])
            self.srv.json("/bad.json", bad)
            upd2 = updater.Updater(td2, current_version=__version__, profile="core",
                                   manifest_url=self.srv.base + "/bad.json", now_fn=clock)
            with self.assertRaises(updater.UpdaterError) as ctx:
                upd2.check()
            self.assertEqual(ctx.exception.code, "GH-UPD-02")
            self.assertTrue(ctx.exception.next_step)
            # Tampered expiry (attacker extends validity) breaks the signature too.
            self.srv.json("/ext.json", dict(man, expires=man["expires"] + 86400 * 30))
            upd3 = updater.Updater(td2, current_version=__version__, profile="core",
                                   manifest_url=self.srv.base + "/ext.json", now_fn=clock)
            with self.assertRaises(updater.UpdaterError) as ctx3:
                upd3.check()
            self.assertEqual(ctx3.exception.code, "GH-UPD-02")
        finally:
            shutil.rmtree(td2, ignore_errors=True)

    def test_item1_key_outside_prime_subgroup_refused_at_startup_with_guidance(self):
        old_invalid = "7c3f8a1e4d92b605c17e2a48f9306d5b81e4a72c9f053b6e8d12a4f7c90e513b"
        # Mixed-order point: valid key + the order-2 torsion point (0, -1).
        P = crypto_stdlib._point_decode(bytes.fromhex(updater.EMBEDDED_PUBLIC_KEY_HEX))
        T2 = (0, crypto_stdlib._P - 1, 1, 0)
        mixed = crypto_stdlib._point_encode(crypto_stdlib._point_add(P, T2)).hex()
        small_order = crypto_stdlib._point_encode(T2).hex()
        for bad in (old_invalid, mixed, small_order, "00" * 31, "zz" * 32):
            with self.assertRaises(updater.UpdaterError, msg=bad) as ctx:
                updater.Updater(self.td, profile="core", public_key_hex=bad)
            self.assertEqual(ctx.exception.code, "GH-UPD-08")
            self.assertIn("Baixe o Gatehouse de novo", ctx.exception.next_step)
        # The panel keeps working and shows the guided error instead of crashing.
        dis = updater.DisabledUpdater(ctx.exception)
        self.assertEqual(dis.status()["last_error"]["code"], "GH-UPD-08")
        with self.assertRaises(updater.UpdaterError):
            dis.check()

    def test_item1_manifest_expires(self):
        man, pkg = _fixture()
        man = dict(man, url=self.srv.base + "/pkg.bin")
        self.srv.raw("/pkg.bin", pkg)
        self.srv.json("/m.json", man)
        upd = updater.Updater(self.td, current_version=__version__, profile="core",
                              manifest_url=self.srv.base + "/m.json",
                              now_fn=lambda: man["expires"] + 1)
        with self.assertRaises(updater.UpdaterError) as ctx:
            upd.check()
        self.assertEqual(ctx.exception.code, "GH-UPD-09")
        self.assertIn("Nada foi baixado", ctx.exception.next_step)

    def test_item1_redirect_to_http_is_refused(self):
        man, pkg = _fixture()
        self.srv.json("/real.json", dict(man, url=self.srv.base + "/pkg.bin"))
        self.srv.redirect("/m.json", self.srv.base + "/real.json")
        upd = updater.Updater(self.td, current_version=__version__, profile="core",
                              manifest_url=self.srv.base + "/m.json",
                              now_fn=lambda: man["expires"] - 60)
        with self.assertRaises(updater.UpdaterError) as ctx:
            upd.check()
        self.assertEqual(ctx.exception.code, "GH-UPD-10")
        # Package download redirected to HTTP is refused as well.
        self.srv.json("/m2.json", dict(man, url=self.srv.base + "/redir.bin"))
        self.srv.redirect("/redir.bin", self.srv.base + "/pkg.bin")
        upd2 = updater.Updater(self.td / "b", current_version=__version__, profile="core",
                               manifest_url=self.srv.base + "/m2.json",
                               now_fn=lambda: man["expires"] - 60)
        upd2.check()
        with self.assertRaises(updater.UpdaterError) as ctx2:
            upd2.download_and_stage(confirmed=True, target_exe=self.td / "x.exe")
        self.assertEqual(ctx2.exception.code, "GH-UPD-10")

    def test_item1_apply_rechecks_version_and_signature_not_pending_json(self):
        man, pkg = _fixture()
        man = dict(man, url=self.srv.base + "/pkg.bin")
        self.srv.raw("/pkg.bin", pkg)
        self.srv.json("/m.json", man)
        clock = lambda: man["expires"] - 3600  # noqa: E731
        upd = updater.Updater(self.td, current_version=__version__, profile="core",
                              manifest_url=self.srv.base + "/m.json", now_fn=clock)
        upd.check()
        target = self.td / "Gatehouse.exe"
        target.write_bytes(b"OLD")
        upd.download_and_stage(confirmed=True, target_exe=target)
        pending_p = self.td / "updates" / "pending_update.json"
        pending = json.loads(pending_p.read_text(encoding="utf-8"))
        # Swap the staged file AND rewrite the hash in pending_update.json: still refused.
        evil = b"EVIL-BINARY"
        Path(pending["staged_exe"]).write_bytes(evil)
        pending["staged_sha256"] = hashlib.sha256(evil).hexdigest()
        pending["staged_size"] = len(evil)
        pending_p.write_text(json.dumps(pending), encoding="utf-8")
        with self.assertRaises(updater.UpdaterError) as ctx:
            upd.apply_staged()
        self.assertEqual(ctx.exception.code, "GH-UPD-02")
        self.assertEqual(target.read_bytes(), b"OLD")
        # Downgrade blocked at apply time: a newer app refuses the older staged package.
        newer = updater.Updater(self.td, current_version="99.0.0", profile="core",
                                manifest_url=self.srv.base + "/m.json", now_fn=clock)
        with self.assertRaises(updater.UpdaterError) as ctx2:
            newer.apply_staged()
        self.assertEqual(ctx2.exception.code, "GH-UPD-04")
        self.assertEqual(target.read_bytes(), b"OLD")

    def test_item1_private_key_never_in_repo(self):
        import subprocess
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout
        self.assertNotIn(".seed", out)
        self.assertNotIn(".secrets/", out)
        gi = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn(".secrets/", gi)


class _Panel:
    """Real HTTP server with the panel router and an owner session."""

    def __init__(self):
        import os
        from gatehouse import keys, mcp_server, oauth, sessions, store, web_api
        self.web_api = web_api
        self.home = Path(tempfile.mkdtemp(prefix="gh-panel-"))
        self._old_home = os.environ.get("GATEHOUSE_HOME")
        os.environ["GATEHOUSE_HOME"] = str(self.home)
        self.st = store.Store(self.home)
        self.sm = sessions.SessionManager(self.home)
        self.oa = oauth.OAuthServer(self.st)
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.router = web_api.WebAppRouter(self.st, self.sm, self.disp, oa=self.oa)
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0, route_handler=self.router, oauth_server=self.oa)
        self.port = self.srv.start()
        self.base = f"http://127.0.0.1:{self.port}"
        admin_key = keys.read_keys_file(self.st.keys_path)["admin"]
        self.admin_key = admin_key
        _, self.tok = self.sm.login_with_key(self.st, admin_key)
        self.cookie = f"{web_api.SESSION_COOKIE}={self.tok}"

    def req(self, method, path, body=None, headers=None, raw: bytes | None = None):
        import urllib.error
        import urllib.request
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        r = urllib.request.Request(self.base + path, data=data, headers=dict(headers or {}), method=method)
        try:
            with urllib.request.urlopen(r, timeout=8) as resp:
                return resp.status, dict(resp.headers), json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), json.loads(e.read() or b"{}")

    def close(self):
        import os
        self.srv.stop()
        if self._old_home is None:
            os.environ.pop("GATEHOUSE_HOME", None)
        else:
            os.environ["GATEHOUSE_HOME"] = self._old_home
        shutil.rmtree(self.home, ignore_errors=True)


class TestCsrfOrigin(unittest.TestCase):
    def setUp(self):
        self.p = _Panel()

    def tearDown(self):
        self.p.close()

    def _count_identities(self):
        return len(self.p.st.identities())

    def test_item2_text_plain_post_from_other_localhost_port_is_refused_403(self):
        before = self._count_identities()
        sc, _, body = self.p.req(
            "POST", "/api/identities/create",
            raw=b'{"name":"evil-ai","preset":"dev"}',
            headers={"Cookie": self.p.cookie, "Origin": "http://127.0.0.1:5173", "Content-Type": "text/plain"},
        )
        self.assertEqual(sc, 403)
        self.assertEqual(body["error"], "csrf_rejected")
        self.assertTrue(body["message"] and body["next_step"])
        self.assertEqual(self._count_identities(), before)
        # Same attack through Referer only (no Origin) is refused as well.
        sc2, _, _ = self.p.req("POST", "/api/identities/create", raw=b'{"name":"evil2"}',
                               headers={"Cookie": self.p.cookie, "Referer": "http://localhost:8080/x",
                                        "Content-Type": "text/plain"})
        self.assertEqual(sc2, 403)
        self.assertEqual(self._count_identities(), before)

    def test_item2_normal_panel_flow_still_works(self):
        hdr = {"Cookie": self.p.cookie, "Origin": self.p.base, "Content-Type": "application/json"}
        sc, _, body = self.p.req("POST", "/api/identities/create", {"name": "web-teste", "preset": "web"}, hdr)
        self.assertEqual(sc, 201, body)
        # Same origin but not JSON -> refused (415, guided).
        sc2, _, b2 = self.p.req("POST", "/api/identities/create", raw=b"name=x",
                                headers={"Cookie": self.p.cookie, "Origin": self.p.base, "Content-Type": "text/plain"})
        self.assertEqual(sc2, 415)
        self.assertTrue(b2["next_step"])

    def test_item2_csrf_token_per_session_when_browser_sends_no_origin(self):
        hdr = {"Cookie": self.p.cookie, "Content-Type": "application/json"}
        sc, _, _ = self.p.req("POST", "/api/identities/create", {"name": "sem-origem"}, hdr)
        self.assertEqual(sc, 403)
        sc_s, _, state = self.p.req("GET", "/api/state", headers={"Cookie": self.p.cookie})
        self.assertEqual(sc_s, 200)
        tok = state["csrf_token"]
        self.assertTrue(tok)
        sc2, _, _ = self.p.req("POST", "/api/identities/create", {"name": "com-token"},
                               dict(hdr, **{"X-Gatehouse-CSRF": tok}))
        self.assertEqual(sc2, 201)
        sc3, _, _ = self.p.req("POST", "/api/identities/create", {"name": "token-errado"},
                               dict(hdr, **{"X-Gatehouse-CSRF": "0" * 40}))
        self.assertEqual(sc3, 403)

    def test_item2_host_header_validated_against_dns_rebinding(self):
        sc, _, body = self.p.req("GET", "/api/state", headers={"Cookie": self.p.cookie, "Host": "evil.example:80"})
        self.assertEqual(sc, 403)
        self.assertEqual(body["error"], "host_rejected")
        for host in (f"localhost:{self.p.port}", f"127.0.0.1:{self.p.port}"):
            sc_ok, _, _ = self.p.req("GET", "/api/state", headers={"Cookie": self.p.cookie, "Host": host})
            self.assertEqual(sc_ok, 200, host)
        # The node's own tailnet name is accepted.
        self.p.router._cached_net = {"private_url": "https://gatehouse.tail1234.ts.net:8443/"}
        sc_n, _, _ = self.p.req("GET", "/api/state",
                                headers={"Cookie": self.p.cookie, "Host": "gatehouse.tail1234.ts.net:8443"})
        self.assertEqual(sc_n, 200)

    def test_item2_session_cookie_is_samesite_strict_and_login_requires_same_origin(self):
        sc, hdrs, _ = self.p.req("POST", "/api/auth/login", {"key": self.p.admin_key},
                                 {"Origin": self.p.base, "Content-Type": "application/json"})
        self.assertEqual(sc, 200)
        self.assertIn("SameSite=Strict", hdrs.get("Set-Cookie", ""))
        sc2, _, _ = self.p.req("POST", "/api/auth/login", {"key": self.p.admin_key},
                               {"Origin": "http://127.0.0.1:1", "Content-Type": "application/json"})
        self.assertEqual(sc2, 403)

    def test_item2_ui_sends_json_and_csrf_header_on_every_mutation(self):
        js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertIn('opt.headers["X-Gatehouse-CSRF"]', js)
        self.assertIn('method!=="GET"', js)


class _FakeMCP:
    """Local HTTP MCP server with configurable tools (annotations or none)."""

    def __init__(self, tools: list[dict]):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.calls: list = []
        parent = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                if msg.get("method") == "tools/list":
                    res = {"tools": tools}
                elif msg.get("method") == "tools/call":
                    p = msg.get("params") or {}
                    parent.calls.append((p.get("name"), p.get("arguments")))
                    res = {"ok": True}
                else:
                    res = {}
                body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _t(name, ann=None):
    d = {"name": name, "description": name, "inputSchema": {"type": "object"}}
    if ann is not None:
        d["annotations"] = ann
    return d


OV_TOOLS = [
    _t("read", {"readOnlyHint": True}),
    _t("find", {"readOnlyHint": True}),
    _t("write", {"readOnlyHint": False, "destructiveHint": False}),
    _t("rm"), _t("mv"), _t("invoke_mcp_tool"), _t("download"), _t("cancel_watch"),
]


class TestAggregatesDestructiveByDefault(unittest.TestCase):
    def setUp(self):
        import os
        from gatehouse import aggregator, mcp_server, store
        self.aggregator = aggregator
        self.home = Path(tempfile.mkdtemp(prefix="gh-agg-"))
        self._old = os.environ.get("GATEHOUSE_HOME")
        os.environ["GATEHOUSE_HOME"] = str(self.home)
        self.st = store.Store(self.home)
        self.ov = _FakeMCP(OV_TOOLS)
        self.agg = aggregator.Aggregator(self.st)
        self.agg.register_http("ov", "Memória", self.ov.url, is_memory=True)
        self.approve = False
        self.approvals_seen: list = []

        def handler(who, action, summary, details):
            self.approvals_seen.append((who, action, summary, details))
            return self.approve, ("ok" if self.approve else "acao negada pelo dono")

        self.handler = handler

    def tearDown(self):
        import os
        self.ov.stop()
        if self._old is None:
            os.environ.pop("GATEHOUSE_HOME", None)
        else:
            os.environ["GATEHOUSE_HOME"] = self._old
        shutil.rmtree(self.home, ignore_errors=True)

    def _ident(self, name):
        return self.st.identities()[name]

    def test_item3_read_only_ai_cannot_delete_memory(self):
        self.st.create_identity("leitor", preset="leitura")
        ident = self._ident("leitor")
        names = {t["name"] for t in self.agg.list_tools_for("leitor", ident)}
        self.assertIn("ov__read", names)
        for destructive in ("rm", "mv", "invoke_mcp_tool", "download", "cancel_watch", "write"):
            self.assertNotIn(f"ov__{destructive}", names)
            ok, payload, tag = self.agg.call_tool("leitor", ident, f"ov__{destructive}",
                                                  {"uri": "viking://user/x"}, self.handler)
            self.assertFalse(ok, destructive)
            self.assertEqual(tag, "denied")
            self.assertIn("memory_read_only", json.dumps(payload))
        self.assertEqual([c for c in self.ov.calls if c[0] != "read"], [])

    def test_item3_unannotated_memory_tools_are_destructive_and_pause(self):
        self.st.create_identity("web-claude", preset="web")
        ident = self._ident("web-claude")
        for name in ("rm", "mv", "invoke_mcp_tool", "download", "cancel_watch"):
            self.assertEqual(self.aggregator.classify_memory_tool(name, _t(name)), "memory_forget")
            self.approve = False
            ok, payload, _ = self.agg.call_tool("web-claude", ident, f"ov__{name}", {"uri": "viking://u/x"}, self.handler)
            self.assertFalse(ok)
            self.assertIn("approval_denied", json.dumps(payload))
        self.assertEqual(self.ov.calls, [])
        self.approve = True
        ok, _, tag = self.agg.call_tool("web-claude", ident, "ov__rm", {"uri": "viking://u/x"}, self.handler)
        self.assertTrue(ok)
        self.assertEqual(tag, "approved")
        # Name words no longer decide: 'search_and_delete' with readOnlyHint is read; 'get_info' bare is destructive.
        self.assertEqual(self.aggregator.classify_memory_tool("x", _t("search_and_delete", {"readOnlyHint": True})), "memory_read")
        self.assertEqual(self.aggregator.classify_memory_tool("x", _t("get_info")), "memory_forget")

    def test_item3_new_unannotated_aggregate_is_born_sensitive(self):
        other = _FakeMCP([_t("list_things"), _t("lookup", {"readOnlyHint": True})])
        try:
            self.agg.register_http("demo", "Demo", other.url)
            self.st.create_identity("web-claude", preset="web")
            ident = self._ident("web-claude")
            pub = {t["name"]: t for t in self.agg._public_server(self.agg._servers["demo"])["tools"]} \
                if self.agg._servers["demo"].get("cached_tools") else {}
            self.agg.list_tools_for("web-claude", ident)  # populate cache
            pub = {t["name"]: t for t in self.agg._public_server(self.agg._servers["demo"])["tools"]}
            self.assertTrue(pub["list_things"]["sensitive"])
            self.assertEqual(pub["list_things"]["scope"], "write")
            self.assertFalse(pub["lookup"]["sensitive"])
            self.approve = False
            ok, payload, _ = self.agg.call_tool("web-claude", ident, "demo__list_things", {}, self.handler)
            self.assertFalse(ok)
            self.assertIn("approval_denied", json.dumps(payload))
            ok2, _, _ = self.agg.call_tool("web-claude", ident, "demo__lookup", {}, self.handler)
            self.assertTrue(ok2)
            # Read-only AI does not even see the unannotated tool.
            self.st.create_identity("leitor", preset="leitura")
            names = {t["name"] for t in self.agg.list_tools_for("leitor", self._ident("leitor"))}
            self.assertNotIn("demo__list_things", names)
            self.assertIn("demo__lookup", names)
            # Owner explicit read-only annotation is honoured.
            self.agg.set_tool_config("demo", "list_things", scope="read")
            ok3, _, _ = self.agg.call_tool("web-claude", ident, "demo__list_things", {}, self.handler)
            self.assertTrue(ok3)
        finally:
            other.stop()

    def test_item3_namespace_checked_on_every_path_argument_and_missing_refused(self):
        self.st.create_identity("web-claude", preset="web")
        self.st.update_identity("web-claude", memory={"mode": "readwrite", "namespaces": ["viking://user/a"]})
        ident = self._ident("web-claude")
        self.approve = True
        cases = [
            ({"from_uri": "viking://user/a/x", "to_uri": "viking://user/b/y"}, "memory_namespace"),
            ({"target_uri": "viking://user/b/y"}, "memory_namespace"),
            ({"uris": ["viking://user/a/1", "viking://user/b/2"]}, "memory_namespace"),
            ({"path": "viking://user/a/../b/y"}, "memory_namespace"),
            ({"note": "sem caminho"}, "memory_namespace_missing"),
        ]
        for args, reason in cases:
            ok, payload, tag = self.agg.call_tool("web-claude", ident, "ov__mv", args, self.handler)
            self.assertFalse(ok, args)
            self.assertIn(reason, json.dumps(payload), args)
        ok, _, _ = self.agg.call_tool("web-claude", ident, "ov__write", {}, self.handler)
        self.assertFalse(ok)
        ok2, _, _ = self.agg.call_tool("web-claude", ident, "ov__mv",
                                       {"from_uri": "viking://user/a/x", "to_uri": "viking://user/a/y"}, self.handler)
        self.assertTrue(ok2)

    def test_item3_terminal_approval_summary_shows_whole_command(self):
        from gatehouse import mcp_server
        cmd = "python -m pytest tests -q && " + "echo " + "x" * 200 + " && dir C:\\Users"
        s = mcp_server._human_summary("run_terminal", {"command": cmd})
        self.assertIn(cmd, s)
        css = (ROOT / "gatehouse" / "ui" / "app.css").read_text(encoding="utf-8")
        self.assertIn(".apr-sum{max-height", css)
        self.assertIn("overflow:auto", css[css.index(".apr-sum{"):])


class _BigMCP(_FakeMCP):
    """Aggregate whose tools/call answer is far above the cut limit."""

    BIG = {"records": [{"id": i, "title": f"registro {i}", "body": "linha de dado agregado " * 12}
                       for i in range(120)],
           "note": "x" * 9000, "status": "ok"}

    def __init__(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        big = self.BIG

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                if msg.get("method") == "tools/list":
                    res = {"tools": [_t("dump", {"readOnlyHint": True})]}
                elif msg.get("method") == "tools/call":
                    res = {"content": [{"type": "text", "text": json.dumps(big)}], "structuredContent": big}
                else:
                    res = {}
                body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


class TestHonestEconomy(unittest.TestCase):
    def setUp(self):
        import os
        from gatehouse import aggregator, mcp_server, store
        self.home = Path(tempfile.mkdtemp(prefix="gh-eco-"))
        self._old = os.environ.get("GATEHOUSE_HOME")
        os.environ["GATEHOUSE_HOME"] = str(self.home)
        self.ws = self.home / "workspace"
        self.ws.mkdir()
        (self.ws / "nota.txt").write_text("conteudo de teste\n" * 50, encoding="utf-8")
        self.st = store.Store(self.home)
        self.st.set_root(str(self.ws))
        _, self.key = self.st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        self.big = _BigMCP()
        self.agg = aggregator.Aggregator(self.st)
        self.agg.register_http("big", "Grande", self.big.url)
        self.agg.test_connection("big")  # tools (and their annotations) known, as after tools/list
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0, aggregator=self.agg)
        self.port = self.srv.start()

    def tearDown(self):
        import os
        self.srv.stop()
        self.big.stop()
        if self._old is None:
            os.environ.pop("GATEHOUSE_HOME", None)
        else:
            os.environ["GATEHOUSE_HOME"] = self._old
        shutil.rmtree(self.home, ignore_errors=True)

    def _post(self, name, args, rid=1):
        import gzip as _gz
        import http.client
        body = json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                           "params": {"name": name, "arguments": args}}).encode()
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            c.request("POST", "/mcp", body=body, headers={
                "Content-Type": "application/json", "Authorization": f"Bearer {self.key}",
                "Accept-Encoding": "gzip"})
            r = c.getresponse()
            wire = r.read()
            raw = _gz.decompress(wire) if r.getheader("Content-Encoding") == "gzip" else wire
            return json.loads(raw.decode("utf-8")), raw, wire, body
        finally:
            c.close()

    def test_item4_aggregate_cut_is_valid_json_paginated_and_not_economy(self):
        data, raw, _, _ = self._post("big__dump", {})
        sc = data["result"]["structuredContent"]
        self.assertTrue(sc["truncated"])
        self.assertEqual(sc["status"], "ok")  # original shape kept, nothing split mid-token
        self.assertIsInstance(sc["records"], list)
        self.assertLess(len(sc["records"]), 120)
        cuts = {c["path"]: c for c in sc["truncation"]["cuts"]}
        self.assertIn("$.records", cuts)
        self.assertEqual(cuts["$.records"]["total"], 120)
        self.assertEqual(cuts["$.records"]["kept"], len(sc["records"]))
        # Paginated continuation returns the next items as structured JSON.
        cont = cuts["$.records"]["continue_with"]
        page, _, _, _ = self._post(cont["tool"], cont["arguments"], 2)
        pg = page["result"]["structuredContent"]
        self.assertEqual(pg["kind"], "list")
        items = json.loads(page["result"]["content"][0]["text"].split("\n", 1)[1])
        self.assertEqual(items[0]["id"], len(sc["records"]))
        self.assertEqual(pg["total"], 120)
        # A cut is not economy.
        self.assertNotIn("economy", sc)
        self._post("big__dump", {}, 3)
        self.assertEqual((last_call(self.disp)["bytes_saved"], last_call(self.disp)["economy_basis"]),
                         (0, "aggregate_truncated"))

    def test_item4_structured_truncate_never_breaks_json(self):
        from gatehouse import envelope
        for body in ({"a": "z" * 20000}, {"l": list(range(5000))},
                     {f"k{i}": "v" * 50 for i in range(800)},
                     {"deep": [{"t": "q" * 3000, "n": [1] * 400} for _ in range(10)]}):
            cut, cuts = envelope.structured_truncate(body, 2000)
            txt = json.dumps(cut, ensure_ascii=False)
            self.assertLessEqual(len(txt.encode("utf-8")), 2000 + 200)
            json.loads(txt)
            self.assertTrue(cuts)

    def test_item4_bytes_out_is_the_whole_final_response_and_wire_is_real(self):
        data, raw, wire, req = self._post("read_file", {"path": "nota.txt"})
        self.assertNotIn("economy", data["result"]["structuredContent"])
        rows = []
        import sqlite3
        self.disp.economy._settle()
        con = sqlite3.connect(str(self.disp.economy.db_path))
        try:
            rows = con.execute("SELECT bytes_out, wire_bytes FROM economy_events WHERE tool='read_file'").fetchall()
        finally:
            con.close()
        self.assertEqual(rows[-1][0], len(raw))
        # Real wire: request + response as they crossed the socket (headers included).
        self.assertGreaterEqual(rows[-1][1], len(req) + len(wire))
        self.assertLess(rows[-1][1], len(req) + len(wire) + 2048)
        summ = self.disp.economy.summary()
        self.assertIn("estimativa", summ["tokens_estimate_basis"])
        self.assertGreater(summ["wire_bytes"], 0)

    def test_item4_benchmark_has_no_constants_and_prints_a_report(self):
        from gatehouse import benchmark
        src = (ROOT / "gatehouse" / "benchmark.py").read_text(encoding="utf-8")
        self.assertNotIn("LIVE_BRIDGE_REFERENCE", src)
        import re
        for n in ("814", "10989", "21845", "8220"):
            self.assertNotIn(n, src.replace("2025-06-18", ""), n)
        # No latency or byte baseline made up by multiplying a measurement.
        self.assertIsNone(re.search(r"(lat|_ms|base|orig|raw)\w*\s*\*\s*\d", src))
        self.assertIn('if __name__ == "__main__":', src)
        self.assertTrue(callable(benchmark.main))
        for doc in ("README.md", "README.pt-BR.md", "PROVA.md"):
            p = ROOT / doc
            if p.is_file():
                t = p.read_text(encoding="utf-8")
                for n in ("10.989", "21.845", "10,989", "21,845"):
                    self.assertFalse(n in t, f"{doc} ainda cita {n}")


class _FilesCase(unittest.TestCase):
    def setUp(self):
        from gatehouse import files_tools
        self.ft_mod = files_tools
        self.td = Path(tempfile.mkdtemp(prefix="gh-files-"))
        self.home = self.td / "home"
        self.ws = self.td / "workspace"
        self.home.mkdir()
        self.ws.mkdir()
        self.ft = files_tools.FileTools(self.home)
        self.root = str(self.ws)

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def _h(self, rel):
        from gatehouse import envelope
        return envelope.sha256_short((self.ws / rel).read_bytes())


class TestUndo(_FilesCase):
    def test_item5_rename_has_snapshot_and_undo_moves_it_back(self):
        (self.ws / "a.txt").write_text("conteudo", encoding="utf-8")
        res = self.ft.rename_file(self.root, "", "a.txt", "sub/b.txt", who="ia")
        self.assertTrue(res["snapshot_id"].startswith("snap_"))
        snap = self.ft.snapshots.get(res["snapshot_id"])
        self.assertEqual(snap["kind"], "rename")
        self.assertFalse((self.ws / "a.txt").exists())
        out = self.ft.restore(res["snapshot_id"])
        self.assertEqual(out["action_done"], "renamed_back")
        self.assertTrue(out["verified"])
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "conteudo")
        self.assertFalse((self.ws / "sub" / "b.txt").exists())

    def test_item5_rename_undo_refuses_with_guidance_when_name_is_taken(self):
        (self.ws / "a.txt").write_text("1", encoding="utf-8")
        res = self.ft.rename_file(self.root, "", "a.txt", "b.txt", who="ia")
        (self.ws / "a.txt").write_text("outro", encoding="utf-8")
        with self.assertRaises(self.ft_mod.FileToolError) as cm:
            self.ft.restore(res["snapshot_id"])
        self.assertEqual(cm.exception.code, "restore_rename_taken")
        self.assertTrue(cm.exception.next_step)
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "outro")
        self.assertTrue((self.ws / "b.txt").exists())

    def test_item5_docs_and_ui_say_exactly_what_undo_covers(self):
        for doc, banned, needed in (
            ("README.md", "everything done can be undone", "does not cover terminal commands"),
            ("README.pt-BR.md", "tudo o que foi feito pode ser desfeito", "Não cobre comandos do terminal"),
        ):
            t = (ROOT / doc).read_text(encoding="utf-8")
            self.assertNotIn(banned, t)
            self.assertIn(needed, t)
        js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertIn("Não cobre comandos do terminal, MCPs agregados nem ações fora do PC", js)
        self.assertNotIn("Você ainda poderá desfazer.", js)


class TestEditKeepsEncoding(_FilesCase):
    def test_item6_cp1252_edit_preserves_bytes_outside_the_span(self):
        before = "Relatório de ação: café, pão e maçã.\r\nLinha dois — ç ã õ é\r\n".encode("cp1252")
        p = self.ws / "legado.txt"
        p.write_bytes(before)
        self.ft.edit_file(self.root, "", "legado.txt", "pão", "feijão", who="ia", expected_hash=self._h("legado.txt"))
        after = p.read_bytes()
        i = before.index("pão".encode("cp1252"))
        self.assertEqual(after[:i], before[:i])
        tail_old = before[i + len("pão".encode("cp1252")):]
        self.assertTrue(after.endswith(tail_old))
        self.assertEqual(after[i:len(after) - len(tail_old)], "feijão".encode("cp1252"))
        self.assertNotIn(b"\xc3", after)  # never re-encoded as UTF-8
        read = self.ft.read_file(self.root, "", "legado.txt")
        self.assertIn("feijão", read["content"])
        self.assertEqual(read["encoding"], "Windows-1252")

    def test_item6_utf8_bom_is_kept(self):
        p = self.ws / "bom.txt"
        p.write_bytes(b"\xef\xbb\xbf" + "olá mundo\n".encode("utf-8"))
        self.ft.edit_file(self.root, "", "bom.txt", "mundo", "gente", who="ia", expected_hash=self._h("bom.txt"))
        self.assertEqual(p.read_bytes(), b"\xef\xbb\xbf" + "olá gente\n".encode("utf-8"))
        self.ft.write_file(self.root, "", "bom.txt", " e mais", mode="append", who="ia")
        self.assertEqual(p.read_bytes(), b"\xef\xbb\xbf" + "olá gente\n e mais".encode("utf-8"))

    def test_item6_binary_is_refused_with_cause_and_next_step(self):
        p = self.ws / "imagem.bin"
        blob = bytes(range(256)) * 4
        p.write_bytes(blob)
        for call in (lambda: self.ft.edit_file(self.root, "", "imagem.bin", "\x01", "x", who="ia", expected_hash=self._h("imagem.bin")),
                     lambda: self.ft.write_file(self.root, "", "imagem.bin", "x", mode="append", who="ia")):
            with self.assertRaises(self.ft_mod.FileToolError) as cm:
                call()
            self.assertEqual(cm.exception.code, "binary_file")
            self.assertIn("Nada foi alterado", str(cm.exception))
            self.assertTrue(cm.exception.next_step)
        self.assertEqual(p.read_bytes(), blob)

    def test_item6_character_outside_the_encoding_is_refused_not_replaced(self):
        p = self.ws / "legado.txt"
        original = "preço: 10\n".encode("cp1252")
        p.write_bytes(original)
        with self.assertRaises(self.ft_mod.FileToolError) as cm:
            self.ft.edit_file(self.root, "", "legado.txt", "10", "10 ☃ 中", who="ia", expected_hash=self._h("legado.txt"))
        self.assertEqual(cm.exception.code, "encoding_mismatch")
        self.assertTrue(cm.exception.next_step)
        self.assertEqual(p.read_bytes(), original)

    def test_item6_no_lossy_decoding_in_the_write_path(self):
        import inspect
        for fn in (self.ft_mod.FileTools.write_file, self.ft_mod.FileTools.edit_file,
                   self.ft_mod.atomic_write_bytes):
            src = inspect.getsource(fn)
            self.assertNotIn('errors="replace"', src, fn.__name__)
            self.assertNotIn(".write_bytes(", src, fn.__name__)  # only the atomic writer


class TestTerminalGuard(unittest.TestCase):
    """Adversarial: short 8.3 path, variable and concatenation all hit the protected folder."""

    def setUp(self):
        from gatehouse import terminal_tools
        self.tt = terminal_tools
        self.td = Path(tempfile.mkdtemp(prefix="gh-guard-"))
        self.home = self.td / "Protected Gatehouse Home Folder"
        self.home.mkdir()
        (self.home / "config.json").write_text("{}", encoding="utf-8")
        self.root = self.td / "work"
        self.root.mkdir()

    def tearDown(self):
        os.environ.pop("GH_TEST_PROT", None)
        shutil.rmtree(self.td, ignore_errors=True)

    def _blocked(self, cmd):
        with self.assertRaises(self.tt.TerminalToolError, msg=f"deveria bloquear: {cmd}") as cm:
            self.tt.check_command(cmd, root=str(self.root), protected_dirs=[self.home])
        self.assertEqual(cm.exception.code, "guard_protected", cmd)
        self.assertTrue(cm.exception.next_step)

    def test_item10_guard_short_path_variable_and_concatenation(self):
        home = str(self.home)
        short = self.tt._win_path_api("GetShortPathNameW", home)
        if short and short.lower() != home.lower():
            self._blocked(f"type {short}\\config.json")
            # short path given to the guard as the protected folder itself (CI: RUNNER~1)
            with self.assertRaises(self.tt.TerminalToolError):
                self.tt.check_command(f"type {home}\\config.json", root=str(self.root),
                                      protected_dirs=[Path(short)])
        os.environ["GH_TEST_PROT"] = home
        self._blocked("type $env:GH_TEST_PROT\\config.json")
        self._blocked("Get-Content ${env:GH_TEST_PROT}\\config.json")
        self._blocked("type %GH_TEST_PROT%\\config.json")
        cut = len(home) // 2
        self._blocked(f"Get-Content ('{home[:cut]}' + '{home[cut:]}\\config.json')")
        self._blocked(f'Get-Content ("{home[:cut]}"+"{home[cut:]}\\config.json")')
        self._blocked("type " + home.replace("\\", "`\\", 1) + "\\config.json")
        self._blocked("type " + home.replace("/", "\\").upper() + "\\config.json")
        # a normal command inside the approved folder still passes
        self.tt.check_command("Get-ChildItem .", root=str(self.root), protected_dirs=[self.home])

    def test_item10_guard_is_declared_a_filter_not_a_sandbox(self):
        self.assertIn("não é um sandbox", self.tt.GUARD_DISCLAIMER)
        self.assertIn("FILTER, never a sandbox", self.tt.check_command.__doc__)


class TestApprovals(unittest.TestCase):
    def setUp(self):
        from gatehouse import approvals
        self.ap = approvals
        self.td = Path(tempfile.mkdtemp(prefix="gh-apr-"))
        self.q = approvals.ApprovalQueue(self.td)

    def tearDown(self):
        self.q.deny_all()
        shutil.rmtree(self.td, ignore_errors=True)

    def _ask(self, timeout=5.0, args=None):
        out = {}

        def run():
            out["res"] = self.q.request("claude", "delete_file", "apagar a.txt",
                                        {"tool": "delete_file", "args": args or {"path": "a.txt"},
                                         "rollback_supported": True}, timeout=timeout)
        th = threading.Thread(target=run)
        th.start()
        for _ in range(200):
            if self.q.pending():
                break
            threading.Event().wait(0.01)
        return th, out

    def test_item10_card_is_informed_and_bound_to_the_exact_args_hash(self):
        th, out = self._ask(args={"path": "a.txt", "note": "x" * 50})
        p = self.q.pending()[0]
        d = p["details"]
        self.assertEqual(d["server"], "Gatehouse")
        self.assertEqual(d["tool"], "delete_file")
        self.assertTrue(d["rollback_supported"])
        self.assertIn('"note": "' + "x" * 50, d["args_text"])  # FULL args, not a cut
        self.assertEqual(p["args_hash"], self.ap.args_digest("delete_file", {"path": "a.txt", "note": "x" * 50}))
        # an approval for other args (changed args → new approval) is refused
        other = self.ap.args_digest("delete_file", {"path": "b.txt"})
        with self.assertRaises(self.ap.ApprovalRefused) as cm:
            self.q.decide(p["id"], approved=True, args_hash=other)
        self.assertEqual(cm.exception.code, "approval_args_mismatch")
        with self.assertRaises(self.ap.ApprovalRefused):
            self.q.decide(p["id"], approved=True)  # no hash = not bound = refused
        self.q.decide(p["id"], approved=True, args_hash=p["args_hash"])
        th.join(5)
        self.assertEqual(out["res"][0], True)

    def test_item10_expired_approval_is_refused_in_decide(self):
        th, out = self._ask(timeout=30.0)
        p = self.q.pending()[0]
        with self.assertRaises(self.ap.ApprovalRefused) as cm:
            self.q.decide(p["id"], approved=True, args_hash=p["args_hash"], now=p["expires_at"] + 0.001)
        self.assertEqual(cm.exception.code, "approval_expired")
        th.join(5)
        self.assertEqual(out["res"][0], False)

    def test_item10_race_between_expiry_and_approval_never_runs_late(self):
        """The owner clicks right at the deadline, many times: the caller is only ever
        told 'approved' if decide() accepted BEFORE expires_at."""
        for _ in range(25):
            th, out = self._ask(timeout=0.05)
            pend = self.q.pending()
            accepted = False
            if pend:
                p = pend[0]
                threading.Event().wait(max(0.0, p["expires_at"] - __import__("time").time()))
                try:
                    accepted = self.q.decide(p["id"], approved=True, args_hash=p["args_hash"]) is not None
                except self.ap.ApprovalRefused:
                    accepted = False
            th.join(5)
            self.assertEqual(out["res"][0], accepted)

    def test_item10_dispatcher_executes_the_frozen_args_it_showed(self):
        from gatehouse import mcp_server
        self.assertEqual(mcp_server.ROLLBACK_TOOLS, frozenset({"write_file", "edit_file", "rename_file", "delete_file"}))
        src = Path(mcp_server.__file__).read_text(encoding="utf-8")
        self.assertIn("approvals.args_digest(tool, args) != bind_hash", src)
        self.assertIn("rollback_supported=(tool in ROLLBACK_TOOLS) and not ext_flag", src)


class TestSessionBudget(unittest.TestCase):
    def test_item10_budget_reservation_is_atomic_under_concurrency(self):
        from gatehouse import envelope
        g = envelope.SessionGuard(default_byte_budget=100 * 1024)
        barrier = threading.Barrier(24)
        got = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            tok, _, _ = g.reserve("s1", 64 * 1024)
            with lock:
                got.append(tok)

        ths = [threading.Thread(target=worker) for _ in range(24)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        ok = [t for t in got if t]
        self.assertEqual(len(ok), 2)  # 64 KiB + the remaining 36 KiB, nobody else
        for t in ok:
            g.settle("s1", t)
        g.add_session_bytes("s1", 100 * 1024)
        self.assertIsNone(g.reserve("s1", 10)[0])


class TestAuditWithoutSecrets(unittest.TestCase):
    def test_item10_urls_lose_userinfo_and_query_in_audit_and_terminal_log(self):
        from gatehouse import audit, terminal_tools
        td = Path(tempfile.mkdtemp(prefix="gh-aud-"))
        try:
            secret_url = "https://joao:S3nh4Forte@api.exemplo.com/v1/items?token=abc123&x=1#frag"
            f = td / "audit.jsonl"
            audit.record("tool_call", file=f, target=secret_url, nested={"u": [secret_url]})
            raw = f.read_text(encoding="utf-8")
            for leak in ("S3nh4Forte", "joao:", "abc123", "token="):
                self.assertNotIn(leak, raw)
            self.assertIn("https://api.exemplo.com/v1/items?…", raw)
            th = terminal_tools.TerminalHistory(td)
            th.record(who="ia", command=f"git clone {secret_url}", exit_code=0, duration_ms=1,
                      stdout=f"fetching {secret_url}")
            raw_t = (td / "audit" / "terminal.jsonl").read_text(encoding="utf-8")
            for leak in ("S3nh4Forte", "abc123"):
                self.assertNotIn(leak, raw_t)
            # declared retention: rotation keeps current + one previous file
            self.assertIn("Declared retention", audit.__doc__)
            big = td / "r.jsonl"
            big.write_bytes(b"x" * 2048)
            audit.rotate_if_big(big, 1024)
            self.assertTrue((td / "r.1.jsonl").exists())
            self.assertFalse(big.exists())
        finally:
            shutil.rmtree(td, ignore_errors=True)


class TestOAuthStrict(unittest.TestCase):
    def test_item10_pkce_s256_for_all_clients_and_exact_redirect(self):
        from gatehouse import oauth
        src = Path(oauth.__file__).read_text(encoding="utf-8")
        self.assertNotIn("rp.path.startswith", src)
        self.assertTrue(oauth._valid_s256_challenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"))
        self.assertFalse(oauth._valid_s256_challenge("plain-verifier"))


class TestHonestCI(unittest.TestCase):
    def test_item7_ci_runs_three_suites_on_core_and_badge_is_dynamic(self):
        wf = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for step in ("go test", "unittest discover", "cargo test", "build/ci_budgets.py"):
            self.assertIn(step, wf)
        for doc in ("README.md", "README.pt-BR.md"):
            t = (ROOT / doc).read_text(encoding="utf-8")
            self.assertNotIn("badge/tests-", t)  # no static test count
            self.assertIn("actions/workflows/ci.yml/badge.svg", t)


class TestLaunchDocs(unittest.TestCase):
    def test_item8_launch_docs_exist_and_say_the_right_things(self):
        for f in ("CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "SECURITY.md", "CHANGELOG.md",
                  ".github/PULL_REQUEST_TEMPLATE.md", ".github/ISSUE_TEMPLATE/bug_report.md",
                  ".github/ISSUE_TEMPLATE/feature_request.md", ".github/ISSUE_TEMPLATE/config.yml"):
            self.assertTrue((ROOT / f).is_file(), f)
        self.assertIn("## [1.0.0]", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        for needed in ("### 1. Updater", "### 2. Panel", "DNS rebinding", "TOCTOU", "never a sandbox"):
            self.assertIn(needed, sec)
        for doc, head, steps in (("README.md", "## Install and first use", ("Download", "Open it", "Connect your first AI")),
                                 ("README.pt-BR.md", "## Instalar e primeiro uso", ("Baixe", "Abra", "Conecte a primeira IA"))):
            t = (ROOT / doc).read_text(encoding="utf-8")
            self.assertIn(head, t)
            for s in steps:
                self.assertIn(s, t)


if __name__ == "__main__":
    unittest.main()
