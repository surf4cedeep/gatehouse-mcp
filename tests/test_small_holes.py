"""Small holes closed together: savings that were measured and lost, an approval mode shown as
something else, memory places hidden inside arguments, sessions and presets that changed hands,
malformed requests and things that never expired."""
import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from gatehouse import (aggregator, approvals, audit, backup_archive, backup_import, computer_use,
                       mcp_server, oauth, private_files, sessions, store, web_api)
from tests._util import ROOT, TempHome
from tests.ledger import last_call
from tests.test_secrets_at_rest import who_can_open
from tests.test_security_honesty import _FakeMCP, _t

DAY = 86400.0
MINE = "https://pc.tailnet.ts.net"


def pkce():
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


class TestScreenshotSavings(TempHome):
    def test_what_the_capture_saved_reaches_the_ledger(self):
        st = store.Store(self.home)
        st.create_identity("ia", preset="dev")
        st.update_identity("ia", scopes=["read", "screen"], approval="none")
        disp = mcp_server.MCPDispatcher(st)
        w, h = 320, 200
        screen = bytes((x * y) % 251 for y in range(h) for x in range(w * 3))
        frame = computer_use.package_frame(w, h, screen, (0, 0, w, h), max_width=160)
        saved = frame["bytes_saved"]
        self.assertGreater(saved, 0)
        with mock.patch.object(computer_use, "screenshot", lambda **_k: dict(frame)):
            res = disp.handle_rpc("ia", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                         "params": {"name": "screenshot", "arguments": {"max_width": 160}}})
        self.assertFalse(res["result"]["isError"], res)
        self.assertNotIn("bytes_saved", json.dumps(res))
        row = last_call(disp)
        self.assertEqual((row["tool"], row["bytes_saved"]), ("screenshot", saved))


class TestApprovalModeOnScreen(TempHome):
    def test_an_old_mode_is_shown_as_what_it_does(self):
        st = store.Store(self.home)
        st.create_identity("ia", preset="dev")
        cfg = json.loads(st.config_path.read_text(encoding="utf-8"))
        cfg["identities"]["ia"]["approval"] = "never"
        st.config_path.write_text(json.dumps(cfg), encoding="utf-8")
        self.assertEqual(store.Store(self.home).identity("ia")["approval"], "sensitive")
        self.assertNotIn('"never"', (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8"))


class TestPrivateConnections(TempHome):
    @unittest.skipUnless(os.name == "nt", "permissões do Windows")
    def test_aggregates_and_oauth_open_for_the_owner_only(self):
        st = store.Store(self.home)
        agg = aggregator.Aggregator(st)
        agg.register_http("docs", "Docs", "http://127.0.0.1:9/mcp")
        oa = oauth.OAuthServer(st)
        oa.register_client({"client_name": "X", "redirect_uris": ["https://x.example/cb"]})
        for name in ("aggregates.json", "oauth.json"):
            self.assertEqual(len(who_can_open(self.home / name)), 1, name)
        # A file left open by an older version is closed when it is read.
        for name in ("aggregates.json", "oauth.json"):
            p = self.home / name
            loose = self.home / "solto.tmp"
            loose.write_bytes(p.read_bytes())
            os.replace(loose, p)
            self.assertGreater(len(who_can_open(p)), 1)
        aggregator.Aggregator(st)
        oauth.OAuthServer(st)
        for name in ("aggregates.json", "oauth.json"):
            self.assertEqual(len(who_can_open(self.home / name)), 1, name)

    @unittest.skipUnless(os.name == "nt", "permissões do Windows")
    def test_the_backup_folder_is_closed_before_the_first_copy(self):
        st = store.Store(self.home)
        st.create_identity("ia", preset="web")
        (self.home / "tsnet-state").mkdir()
        (self.home / "tsnet-state" / "node.key").write_text("privado", encoding="utf-8")
        seen: dict[str, int] = {}
        real = shutil.copyfileobj

        out = Path(tempfile.mkdtemp(prefix="gh-copia-"))
        self.addCleanup(shutil.rmtree, out, True)

        def spy(a, b, *rest):
            seen[b.name] = len(who_can_open(Path(b.name)))
            return real(a, b, *rest)
        with mock.patch.object(shutil, "copyfileobj", spy):
            full = Path(backup_import.create_full_backup(self.home, out)["path"])
        files = [p for p in full.rglob("*") if p.is_file() and p.name in ("node.key", "chaves.txt", "config.json")]
        self.assertGreaterEqual(len(files), 3)
        for p in files:
            self.assertEqual(len(who_can_open(p)), 1, p.name)
        self.assertEqual([n for n, entries in seen.items() if entries != 1], [], "aberto durante a cópia")

    def test_a_session_file_the_disk_cannot_close_is_on_the_record(self):
        st = store.Store(self.home)
        with mock.patch.object(private_files, "protect", lambda _p: False):
            sm = sessions.SessionManager(self.home)
            sm.login_with_key(st, (self.home / "chaves.txt").read_text(encoding="utf-8").split("admin=")[1].split()[0])
        log = (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8")
        self.assertTrue([e for e in map(json.loads, log.splitlines())
                         if e["event"] == "private_file_not_restricted" and "sessions.json" in json.dumps(e)])


class TestMemory(TempHome):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.home)
        self.ov = _FakeMCP([_t("find", {"readOnlyHint": True}), _t("write", {"readOnlyHint": False, "destructiveHint": False})])
        self.addCleanup(self.ov.stop)
        self.agg = aggregator.Aggregator(self.st)
        self.agg.register_http("ov", "Memória", self.ov.url, is_memory=True)
        self.st.create_identity("ia", preset="web")
        self.st.update_identity("ia", memory={"mode": "readwrite", "namespaces": ["viking://user/ia"]})
        self.paused: list = []

    def call(self, tool, args):
        def owner(*a):
            self.paused.append(a)
            return False, "acao negada pelo dono"
        ok, payload, _ = self.agg.call_tool("ia", self.st.identities()["ia"], f"ov__{tool}", args, owner)
        return ok, json.dumps(payload, ensure_ascii=False)

    def test_a_tool_the_owner_marked_sensitive_pauses(self):
        args = {"uri": "viking://user/ia/nota"}
        self.assertTrue(self.call("find", args)[0])
        self.assertEqual(self.paused, [])
        self.agg.set_tool_config("ov", "find", sensitive=True)
        self.assertFalse(self.call("find", args)[0])
        self.assertEqual(len(self.paused), 1)
        self.st.update_identity("ia", approval="none")
        self.assertTrue(self.call("find", args)[0], "sem pausas é escolha do dono")

    def test_a_place_outside_is_refused_however_it_is_written(self):
        inside = [{"uri": "viking://user/ia/nota"}, {"uri": "viking://user//ia/nota"}, {"uri": r"viking:\\user\ia\nota"},
                  {"items": [{"deep": {"uri": "viking://user/ia/a"}}], "query": "o que é viking?"}]
        outside = [
            {"uri": "viking://user/outra"},
            {"uri": "viking://user/ia/../outra"},
            {"uri": "viking://user/ia/%2e%2e/outra"},
            {"uri": "viking://user/ia/%252e%252e/outra"},
            {"uri": "viking://user/ia%2f..%2foutra"},
            {"uri": r"viking:\\user\outra"},
            {"uri": "viking://user/iago/nota"},
            {"uri": "viking://user/ia/a", "filters": {"any": [{"target_uri": ["viking://user/outra"]}]}},
            {"uri": "viking://user/ia/a", "options": {"where": "viking://user/outra/x"}},
            {"items": [[{"uri": {"value": "viking://user/outra"}}]]},
        ]
        for args in inside:
            ok, payload = self.call("find", args)
            self.assertTrue(ok, f"{args}: {payload}")
        n = len(self.ov.calls)
        for args in outside:
            ok, payload = self.call("find", args)
            self.assertFalse(ok, args)
            self.assertIn("memory_namespace", payload)
        self.assertEqual(len(self.ov.calls), n, "nada chegou ao servidor de memória")


class TestPresetsAndNamespaces(TempHome):
    def test_a_preset_keeps_the_places_and_an_explicit_memory_changes_them(self):
        st = store.Store(self.home)
        st.create_identity("ia", preset="web")
        st.update_identity("ia", memory={"mode": "read", "namespaces": ["viking://user/ia"]})
        st.update_identity("ia", preset="dev")
        self.assertEqual(st.identity("ia")["memory"]["namespaces"], ["viking://user/ia"])
        st.update_identity("ia", preset="web", memory={"mode": "read", "namespaces": []})
        self.assertEqual(st.identity("ia")["memory"], {"mode": "read", "namespaces": []})

    def test_places_are_always_text(self):
        st = store.Store(self.home)
        st.create_identity("ia", preset="web")
        st.update_identity("ia", memory={"mode": "read", "namespaces": [7, " viking://a ", ""]})
        self.assertEqual(st.identity("ia")["memory"]["namespaces"], ["7", "viking://a"])
        st.update_identity("ia", memory={"mode": "read", "namespaces": "viking://b"})
        self.assertEqual(st.identity("ia")["memory"]["namespaces"], ["viking://b"])


class ServerCase(TempHome):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.home)
        _, self.key = self.st.create_identity("ia", preset="web")
        _, self.other = self.st.create_identity("outra", preset="web")
        self.oa = oauth.OAuthServer(self.st)
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0, oauth_server=self.oa)
        self.port = self.srv.start()
        self.addCleanup(self.srv.stop)

    def send(self, method, path, body=b"", headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(c.close)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read().decode("utf-8")

    def rpc(self, key, method, sid="", params=None):
        h = {"Authorization": f"Bearer {key}", "Content-Type": "application/json", "Accept": "application/json"}
        if sid:
            h["Mcp-Session-Id"] = sid
        return self.send("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}), h)


class TestSessions(ServerCase):
    def test_a_session_never_changes_hands(self):
        sid = self.rpc(self.key, "initialize")[1]["Mcp-Session-Id"]
        got = self.rpc(self.other, "ping", sid)[1]["Mcp-Session-Id"]
        self.assertNotEqual(got, sid)
        self.assertTrue(got.startswith("ghs_"))
        self.assertEqual(self.srv._mcp_sessions[sid]["identity"], "ia")
        self.assertEqual(self.rpc(self.key, "ping", sid)[1]["Mcp-Session-Id"], sid, "a dona continua na dela")

    def test_only_its_own_session_can_be_closed(self):
        sid = self.rpc(self.key, "initialize")[1]["Mcp-Session-Id"]
        status, _, body = self.send("DELETE", "/mcp", headers={"Authorization": f"Bearer {self.other}", "Mcp-Session-Id": sid})
        self.assertEqual(status, 404)
        self.assertTrue(json.loads(body)["next_step"])
        self.assertIn(sid, self.srv._mcp_sessions)
        self.assertEqual(self.send("DELETE", "/mcp", headers={"Authorization": f"Bearer {self.key}", "Mcp-Session-Id": sid})[0], 204)
        self.assertNotIn(sid, self.srv._mcp_sessions)


class TestMalformedRequests(ServerCase):
    def raw(self, data: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(data)
            out = b""
            while chunk := s.recv(65536):
                out += chunk
        return out

    def test_sizes_that_make_no_sense_are_refused(self):
        head = f"POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {self.key}\r\nContent-Type: application/json\r\n".encode()
        for tail in (b"Transfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n",
                     b"Transfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n",
                     b"Content-Length: -5\r\n\r\n", b"Content-Length: +5\r\n\r\nhello"):
            out = self.raw(head + tail)
            self.assertTrue(out.startswith(b"HTTP/1.1 400"), (tail, out[:80]))
            self.assertIn(b"next_step", out)
        out = self.raw(head + b"Content-Length: 99999999\r\n\r\n")
        self.assertTrue(out.startswith(b"HTTP/1.1 413"), out[:80])
        self.assertIn(b"2 MiB", out)

    def test_a_verifier_that_is_not_ascii_is_a_wrong_verifier(self):
        _, challenge = pkce()
        for bad in ("é" * 50, "a" * 49 + "\n", "a b" * 20, "x" * 42, "x" * 129):
            self.assertFalse(oauth.verify_pkce_s256(bad, challenge), bad)
        client, _ = self.oa.register_client({"client_name": "IA", "redirect_uris": ["https://x.example/cb"],
                                             "token_endpoint_auth_method": "none"})
        req = self.oa.start_authorize({"response_type": "code", "client_id": client["client_id"], "redirect_uri": "https://x.example/cb",
                                       "code_challenge": challenge, "code_challenge_method": "S256"})
        self.oa.decide_auth_request(req["id"], approved=True)
        url = self.oa.auth_request_status(req["id"])["redirect_url"]
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["code"][0]
        status, _, body = self.send("POST", "/oauth/token", urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code, "client_id": client["client_id"],
            "redirect_uri": "https://x.example/cb", "code_verifier": "é" * 50}),
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual((status, json.loads(body)["error"]), (400, "invalid_grant"))


class TestConnectionLimit(TempHome):
    def test_one_too_many_is_told_to_wait_and_places_come_back(self):
        st = store.Store(self.home)
        srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
        with mock.patch.object(mcp_server, "MAX_CONNECTIONS", 3):
            port = srv.start()
        self.addCleanup(srv.stop)
        open_ = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(3)]
        for s in open_:
            self.addCleanup(s.close)
        end = time.monotonic() + 5
        while srv._httpd.slots._value and time.monotonic() < end:
            time.sleep(0.01)

        def get():
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("GET", "/healthz", headers={"Connection": "close"})
                r = c.getresponse()
                return r.status, r.getheader("Retry-After"), r.read().decode("utf-8")
            finally:
                c.close()
        status, retry, body = get()
        self.assertEqual((status, retry), (503, "5"))
        self.assertTrue(json.loads(body)["next_step"])
        for s in open_:
            s.close()
        end = time.monotonic() + 5
        while srv._httpd.slots._value < 3 and time.monotonic() < end:
            time.sleep(0.01)
        self.assertNotEqual(get()[0], 503)


class TestOAuthLimits(TempHome):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.home)
        self.oa = oauth.OAuthServer(self.st)
        self.now = time.time()

    def client(self, name="IA", at=None, **extra):
        rec, _ = self.oa.register_client({"client_name": name, "redirect_uris": ["https://x.example/cb"],
                                          "token_endpoint_auth_method": "none", **extra}, now=at or self.now)
        return rec["client_id"]

    def ask(self, cid, at=None, bases=(MINE,), **extra):
        self.verifier, challenge = pkce()
        return self.oa.start_authorize({"response_type": "code", "client_id": cid, "redirect_uri": "https://x.example/cb",
                                        "code_challenge": challenge, "code_challenge_method": "S256", **extra},
                                       now=at or self.now, bases=bases)

    def connect(self, cid, **extra):
        req = self.ask(cid, **extra)
        self.oa.decide_auth_request(req["id"], approved=True, now=self.now)
        url = self.oa.auth_request_status(req["id"], now=self.now)["redirect_url"]
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["code"][0]
        return self.oa.token({"grant_type": "authorization_code", "code": code, "client_id": cid,
                              "redirect_uri": "https://x.example/cb", "code_verifier": self.verifier}, now=self.now, bases=(MINE,))

    def test_requests_and_codes_do_not_pile_up(self):
        cid = self.client()
        old = self.ask(cid)
        self.oa.decide_auth_request(old["id"], approved=True, now=self.now)
        self.assertEqual((len(self.oa._auth_requests), len(self.oa._codes)), (1, 1))
        self.ask(cid, at=self.now + 3600)
        self.assertNotIn(old["id"], self.oa._auth_requests)
        self.assertEqual((len(self.oa._auth_requests), len(self.oa._codes)), (1, 0))

    def test_one_client_cannot_fill_the_screen(self):
        cid, other = self.client(), self.client("Outra")
        kept = self.ask(other)
        ids = [self.ask(cid)["id"] for _ in range(8)]
        waiting = [r["id"] for r in self.oa.pending_auth_requests(now=self.now)]
        self.assertEqual(sorted(waiting), sorted([kept["id"], *ids[-3:]]), "ficam os mais novos, e os da outra IA")

    def test_a_registration_nobody_approved_is_gone_after_a_day(self):
        unused = self.client("Nunca aprovada")
        used = self.client("Aprovada")
        self.connect(used)
        manual = self.oa.register_client({"client_name": "Do dono", "redirect_uris": ["https://x.example/cb"]},
                                         manual=True, now=self.now)[0]["client_id"]
        self.client("Nova", at=self.now + DAY - 10)
        self.assertIn(unused, self.oa._clients)
        self.client("Mais nova", at=self.now + DAY + 10)
        self.assertNotIn(unused, self.oa._clients)
        self.assertIn(used, self.oa._clients)
        self.assertIn(manual, self.oa._clients)
        with self.assertRaises(oauth.OAuthError) as cm:
            self.ask(unused, at=self.now + DAY + 20)
        self.assertIn("Próximo passo", str(cm.exception))

    def test_a_refresh_token_only_when_it_was_asked_for(self):
        cid = self.client()
        self.assertNotIn("refresh_token", self.connect(cid, scope="mcp"))
        self.assertIn("refresh_token", self.connect(cid, scope="mcp offline_access"))
        self.assertIn("refresh_token", self.connect(cid), "sem dizer nada, vale o que o servidor anuncia")

    def test_a_token_without_the_mcp_scope_opens_nothing(self):
        cid = self.client()
        with self.assertRaises(oauth.OAuthError) as cm:
            self.ask(cid, scope="offline_access")
        self.assertEqual(cm.exception.error, "invalid_scope")
        raw = self.connect(cid)["access_token"]
        self.assertEqual(self.oa.authenticate_access_token_verbose(raw, now=self.now)[1], "ok")
        for rec in self.oa._tokens.values():
            rec["scope"] = "offline_access"
        self.assertEqual(self.oa.authenticate_access_token_verbose(raw, now=self.now), (None, "insufficient_scope"))

    def test_a_request_for_another_address_is_refused(self):
        cid = self.client()
        for mine in (MINE, MINE + "/", MINE + "/mcp", MINE + "/mcp/", MINE.upper().replace("HTTPS", "https") + "/mcp"):
            self.ask(cid, resource=mine)
        for other in ("https://outro.example/mcp", MINE + "/outra", MINE + ".evil.example/mcp", "mcp", "http://[", MINE + "/mcp?x=1"):
            with self.assertRaises(oauth.OAuthError, msg=other) as cm:
                self.ask(cid, resource=other)
            self.assertEqual(cm.exception.error, "invalid_target")
        tok = self.connect(cid, resource=MINE + "/mcp")
        with self.assertRaises(oauth.OAuthError) as cm:
            self.oa.token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid,
                           "resource": "https://outro.example/mcp"}, now=self.now, bases=(MINE,))
        self.assertEqual(cm.exception.error, "invalid_target")


class TestRecords(TempHome):
    def test_the_decision_names_what_was_decided(self):
        q = approvals.ApprovalQueue(self.home, default_timeout=5)
        args = {"path": "a.txt", "content": "x"}
        th = threading.Thread(target=q.request, args=("ia", "overwrite_file", "sobrescrever a.txt", {"tool": "write_file", "args": args}))
        th.start()
        end = time.monotonic() + 5
        while not q.pending() and time.monotonic() < end:
            time.sleep(0.005)
        item = q.pending()[0]
        q.decide(item["id"], approved=True, args_hash=item["args_hash"])
        th.join(5)
        log = (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        rows = [json.dumps(e) for e in map(json.loads, log) if item["id"] in json.dumps(e)]
        self.assertTrue(rows)
        for row in rows:
            self.assertIn(item["args_hash"][:16], row)

    def test_codes_of_a_connection_are_masked(self):
        for prefix in ("ghac_", "ghcs_"):
            self.assertNotIn("QQQQ", audit.mask_secrets(f"veio {prefix}{'Q' * 43} no texto"))

    def test_the_copy_of_the_log_in_a_backup_is_masked(self):
        store.Store(self.home)
        tok = "ghp_" + "x9Y8" * 9
        log = self.home / "audit" / "audit.jsonl"
        log.parent.mkdir(exist_ok=True)
        with log.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": 1, "event": "antigo", "details": {"summary": f'disse "{tok}" e saiu', "password": "abacaxi"}}) + "\n")
            f.write(f"linha quebrada com {tok}\n")
        res = backup_archive.create_backup(self.home)
        with zipfile.ZipFile(res["path"]) as z:
            text = z.read("data/audit/audit.jsonl").decode("utf-8")
        self.assertNotIn(tok[-12:], text)
        self.assertNotIn("abacaxi", text)
        row = next(json.loads(ln) for ln in text.splitlines() if "antigo" in ln)
        self.assertIn("e saiu", row["details"]["summary"])
        self.assertIn(tok, log.read_text(encoding="utf-8"), "o registro original não é reescrito")


class TestCookie(unittest.TestCase):
    def test_secure_on_https_and_plain_in_the_window(self):
        def cookie(**h):
            return web_api.WebAppRouter._set_cookie_hdr(SimpleNamespace(headers=h), "tok")["Set-Cookie"]
        self.assertTrue(cookie(**{"X-Forwarded-Proto": "https", "X-Gatehouse-Port": "private"}).endswith("; Secure"))
        self.assertNotIn("Secure", cookie())
        self.assertNotIn("Secure", cookie(**{"X-Forwarded-Proto": "http", "X-Gatehouse-Port": "private"}))


class TestCardIsFreeFromTheFirstPart(unittest.TestCase):
    def test_approve_waits_only_for_what_cannot_be_shown_and_deny_for_nothing(self):
        js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        yes = js[js.index("data-apr-yes=") - 120:js.index("data-apr-yes=")]
        no = js[js.index("data-apr-no=") - 120:js.index("data-apr-no=")]
        self.assertIn("aprShown(a)", yes)
        rule = js[js.index("const aprShown="):].split("\n")[0]
        self.assertIn("args_blocked", rule)
        self.assertNotIn("pages", rule, "faltar trecho não trava")
        self.assertNotIn("disabled", no.rsplit("<button", 1)[-1])
        self.assertIn('${aprEnd[id]?"":', js, "o aviso some depois do último trecho")
        self.assertIn("Há trechos que você ainda não viu.", js)


if __name__ == "__main__":
    unittest.main()
