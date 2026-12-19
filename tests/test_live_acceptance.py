"""The five defects the owner saw on 2026-12-18, one class per item."""
import base64
import hashlib
import http.client
import json
import re
import shutil
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from gatehouse import approvals, call_link, mcp_server, oauth, store
from gatehouse.app import GatehouseApp
from tests._util import ROOT, TempHome

CLAUDE = ["https://claude.ai/api/mcp/auth_callback"]
VERIFIER = "v" * 50 + "abcdef123456"
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()


class ReconnectIdentityTest(TempHome):
    """an AI that comes back is the same AI."""

    def setUp(self):
        super().setUp()
        self.st = store.Store(self.home)
        self.oa = oauth.OAuthServer(self.st)

    def ask(self, name="Claude", uris=CLAUDE, client=None):
        client = client or self.oa.register_client({"client_name": name, "redirect_uris": uris})[0]
        self.oa.start_authorize({"response_type": "code", "client_id": client["client_id"], "redirect_uri": uris[0],
                                 "code_challenge": CHALLENGE, "code_challenge_method": "S256"})
        return client, self.oa.pending_auth_requests()[-1]

    def finish(self, client, req, uris=CLAUDE, choice=""):
        dec = self.oa.decide_auth_request(req["id"], approved=True, choice=choice)
        return self.oa.token({"grant_type": "authorization_code", "code": dec["code"], "client_id": client["client_id"],
                              "redirect_uri": uris[0], "code_verifier": VERIFIER})

    def connect(self, name="Claude", uris=CLAUDE, choice=""):
        client, req = self.ask(name, uris)
        return client, self.finish(client, req, uris, choice)

    def test_a_new_client_with_the_same_name_and_address_never_reuses_by_itself(self):
        """Name and address are what a client says about itself: anyone may say the same."""
        c1, t1 = self.connect()
        client, req = self.ask()
        self.assertNotEqual(client["client_id"], c1["client_id"])
        self.assertEqual((req["match"]["kind"], req["match"]["identity"]), ("other_origin", "web-claude"))
        for choice in ("", "same", "qualquer"):
            with self.assertRaises(oauth.OAuthError) as ctx:
                self.oa.decide_auth_request(req["id"], approved=True, choice=choice)
            self.assertEqual((ctx.exception.error, ctx.exception.status), ("identity_choice_required", 409))
        self.assertEqual(self.oa.authenticate_access_token(t1["access_token"]), "web-claude")
        t2 = self.finish(client, req, choice="new")
        self.assertEqual(self.oa.authenticate_access_token(t2["access_token"]), "web-claude-2")
        self.assertEqual(self.oa.authenticate_access_token(t1["access_token"]), "web-claude")  # untouched

    def test_the_client_already_linked_comes_back_without_friction(self):
        client, _ = self.connect()
        _, req = self.ask(client=client)
        self.assertEqual((req["match"]["kind"], req["match"]["identity"]), ("same", "web-claude"))
        tok = self.finish(client, req)
        self.assertEqual(self.oa.authenticate_access_token(tok["access_token"]), "web-claude")
        self.assertEqual(list(self.st.identities()), ["web-claude"])

    def test_card_tells_fact_from_claim_and_how_old_the_registration_is(self):
        self.connect()
        client, _ = self.oa.register_client({"client_name": "Claude", "redirect_uris": CLAUDE}, now=time.time() - 7200)
        _, req = self.ask(client=client)
        self.assertAlmostEqual(time.time() - req["match"]["registered_at"], 7200, delta=60)
        js = (ROOT / "gatehouse/ui/app.js").read_text(encoding="utf-8")
        card = js[js.index("const oauthCard="):js.index("function renderHome")]
        self.assertIn("ageOf(m.registered_at", card)
        self.assertIn("Fato: este cliente foi registrado há ${age}", card)
        self.assertIn("Declaração dele, que o Gatehouse não tem como confirmar", card)
        other = card[card.index('"other_origin"'):card.index('"revoked"')]
        self.assertIn('b("btn-primary","new","Criar nova")+b("","reuse","Usar a existente")', other)
        self.assertNotIn("É a mesma IA", other)

    def test_identical_reconnection_reuses_the_identity_with_everything_it_had(self):
        self.connect()
        self.st.update_identity("web-claude", scopes=["read", "write", "terminal"], subfolder="projeto",
                                limits={"per_minute": 7}, approval="always", budget_tokens_per_hour=9000)
        self.st.rename_label("web-claude", "Claude do trabalho")
        before = self.st.identity("web-claude")
        client, req = self.ask()
        tok = self.finish(client, req, choice="reuse")
        self.assertEqual(list(self.st.identities()), ["web-claude"])
        after = self.st.identity("web-claude")
        for field in ("scopes", "subfolder", "limits", "approval", "budget_tokens_per_hour", "label", "created_at"):
            self.assertEqual(after[field], before[field], field)
        self.assertEqual(self.oa.authenticate_access_token(tok["access_token"]), "web-claude")

    def test_new_tokens_of_a_reused_identity_revoke_the_previous_ones(self):
        c1, t1 = self.connect()
        c2, t2 = self.connect(choice="reuse")
        self.assertEqual(self.oa.authenticate_access_token_verbose(t1["access_token"])[1], "token_revoked")
        with self.assertRaises(oauth.OAuthError):
            self.oa.token({"grant_type": "refresh_token", "client_id": c1["client_id"],
                           "refresh_token": t1["refresh_token"]})
        self.assertEqual(self.oa.authenticate_access_token(t2["access_token"]), "web-claude")
        live = [c["client_id"] for c in self.oa.list_clients() if not c["revoked"]]
        self.assertEqual(live, [c2["client_id"]])

    def test_same_client_authorizing_again_also_replaces_its_tokens(self):
        client, t1 = self.connect()
        _, req = self.ask(client=client)
        t2 = self.finish(client, req)
        self.assertIsNone(self.oa.authenticate_access_token(t1["access_token"]))
        self.assertEqual(self.oa.authenticate_access_token(t2["access_token"]), "web-claude")

    def test_tokens_already_valid_survive_until_the_new_connection_is_complete(self):
        _, t1 = self.connect()
        _, req = self.ask()
        self.oa.decide_auth_request(req["id"], approved=True, choice="reuse")  # approved, but the AI never finishes
        self.assertEqual(self.oa.authenticate_access_token(t1["access_token"]), "web-claude")

    def test_same_name_from_another_origin_waits_for_the_owners_choice(self):
        _, t1 = self.connect()
        evil = ["https://claude.example.net/cb"]
        client, req = self.ask(uris=evil)
        self.assertEqual(req["match"]["kind"], "other_origin")
        self.assertEqual((req["match"]["known_from"], req["match"]["from"]), ("claude.ai", "claude.example.net"))
        with self.assertRaises(oauth.OAuthError) as ctx:
            self.oa.decide_auth_request(req["id"], approved=True)
        self.assertEqual(ctx.exception.error, "identity_choice_required")
        self.assertIn("Próximo passo", str(ctx.exception))
        self.assertEqual([r["id"] for r in self.oa.pending_auth_requests()], [req["id"]])  # still waiting
        self.finish(client, req, evil, "new")
        self.assertEqual(set(self.st.identities()), {"web-claude", "web-claude-2"})
        self.assertEqual(self.oa.authenticate_access_token(t1["access_token"]), "web-claude")  # untouched

    def test_owner_may_reuse_the_identity_for_the_new_origin(self):
        _, t1 = self.connect()
        other = ["https://claude.com/cb"]
        client, _ = self.connect(uris=other, choice="reuse")
        self.assertEqual(list(self.st.identities()), ["web-claude"])
        self.assertIsNone(self.oa.authenticate_access_token(t1["access_token"]))
        self.assertEqual(self.ask(uris=other, client=client)[1]["match"]["kind"], "same")  # remembered

    def test_one_extra_unknown_origin_among_the_known_ones_is_not_the_same_client(self):
        self.connect()
        _, req = self.ask(uris=CLAUDE + ["https://evil.example/cb"])
        self.assertEqual(req["match"]["kind"], "other_origin")

    def test_new_client_is_born_waiting_for_the_owner(self):
        self.connect()
        _, req = self.ask("ChatGPT", ["https://chatgpt.com/connector/oauth/abc"])
        self.assertEqual((req["status"], req["match"]["kind"]), ("pending", "new"))
        self.assertEqual(list(self.st.identities()), ["web-claude"])  # nothing created yet

    def test_owner_may_still_ask_for_a_second_identity_of_the_same_ai(self):
        _, t1 = self.connect()
        _, t2 = self.connect(choice="new")
        self.assertEqual(self.oa.authenticate_access_token(t1["access_token"]), "web-claude")
        self.assertEqual(self.oa.authenticate_access_token(t2["access_token"]), "web-claude-2")

    def test_a_removed_ai_is_new_and_a_revoked_one_needs_the_owner(self):
        self.connect()
        self.st.revoke("web-claude")
        client, req = self.ask()
        self.assertEqual(req["match"]["kind"], "revoked")
        with self.assertRaises(oauth.OAuthError):
            self.oa.decide_auth_request(req["id"], approved=True)
        self.finish(client, req, choice="reuse")
        self.assertFalse(self.st.identity("web-claude")["revoked"])
        self.oa.revoke_by_identity("web-claude")
        self.st.remove_identity("web-claude")
        self.assertEqual(self.ask()[1]["match"]["kind"], "new")

    def test_revoking_after_approving_wins_over_the_pending_connection(self):
        self.connect()
        client, req = self.ask()
        dec = self.oa.decide_auth_request(req["id"], approved=True, choice="reuse")
        self.st.revoke("web-claude")
        with self.assertRaises(oauth.OAuthError):
            self.oa.token({"grant_type": "authorization_code", "code": dec["code"], "client_id": client["client_id"],
                           "redirect_uri": CLAUDE[0], "code_verifier": VERIFIER})
        self.assertTrue(self.st.identity("web-claude")["revoked"])

    def test_identities_from_before_this_version_are_recognized(self):
        self.connect()
        for field in ("client_name", "client_origins", "connected_at"):
            self.st.config["identities"]["web-claude"].pop(field)
        match = self.ask()[1]["match"]
        self.assertEqual((match["kind"], match["identity"], match["known_from"]), ("other_origin", "web-claude", "claude.ai"))
        # its client was purged: the origin is unknown
        self.oa._clients.clear()
        match = self.ask()[1]["match"]
        self.assertEqual((match["kind"], match["known_from"]), ("other_origin", ""))

    def test_loopback_client_with_a_new_port_has_the_same_address(self):
        self.connect("Claude Code", ["http://127.0.0.1:51000/callback"])
        _, req = self.ask("Claude Code", ["http://localhost:62000/callback"])
        self.assertEqual((req["match"]["from"], req["match"]["known_from"]), ("localhost", "localhost"))


class ApprovalWaitTest(TempHome):
    """a call that waits for the owner keeps its connection alive."""

    def setUp(self):
        super().setUp()
        for name, value in (("BEAT_S", 0.1), ("OPEN_AFTER_S", 0.3), ("TICK_S", 0.03)):
            p = mock.patch.object(call_link, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.st = store.Store(self.home)
        self.ws = Path(tempfile.mkdtemp(prefix="gh-"))
        self.addCleanup(shutil.rmtree, self.ws, True)
        self.st.set_root(str(self.ws))
        _, self.key = self.st.create_identity("ia", preset="web", kind="key", label="IA")
        self.aq = approvals.ApprovalQueue(self.home, default_timeout=10.0)
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0, approval_queue=self.aq)
        self.port = self.srv.start()
        self.addCleanup(self.srv.stop)
        self.file = self.ws / "a.txt"
        self.file.write_text("ok", encoding="utf-8")

    def send(self, accept="application/json, text/event-stream", token=None, tool="delete_file", args=None):
        params = {"name": tool, "arguments": args or {"path": "a.txt"}}
        if token is not None:
            params["_meta"] = {"progressToken": token}
        body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params}).encode()
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(s.close)
        s.sendall((f"POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {self.key}\r\nAccept: {accept}\r\n"
                   f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
        return s

    def wait_for(self, what, seconds=5.0):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            got = what()
            if got:
                return got
            time.sleep(0.02)
        self.fail("condição não chegou a tempo")

    def decide(self, approved=True):
        item = self.wait_for(self.aq.pending)[0]
        return self.aq.decide(item["id"], approved=approved, args_hash=item["args_hash"])

    @staticmethod
    def read(s):
        r = http.client.HTTPResponse(s)
        r.begin()
        return r, r.read().decode("utf-8")

    def events(self, name):
        raw = (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8")
        return [e for e in map(json.loads, raw.splitlines()) if e["event"] == name]

    def test_progress_is_sent_while_the_owner_decides(self):
        s = self.send(token="tk-1")
        self.wait_for(self.aq.pending)
        time.sleep(0.5)
        self.decide()
        r, body = self.read(s)
        self.assertIn("text/event-stream", r.getheader("Content-Type"))
        msgs = [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")]
        beats, answer = msgs[:-1], msgs[-1]
        self.assertGreaterEqual(len(beats), 3)
        self.assertEqual({m["method"] for m in beats}, {"notifications/progress"})
        self.assertEqual({m["params"]["progressToken"] for m in beats}, {"tk-1"})
        self.assertEqual(beats[0]["params"]["message"], "aguardando decisão do dono")
        steps = [m["params"]["progress"] for m in beats]
        self.assertEqual(steps, sorted(set(steps)), "o progresso só pode crescer")
        self.assertEqual(answer["id"], 7)
        self.assertFalse(answer["result"].get("isError"))
        self.assertFalse(self.file.exists())

    def test_first_sign_of_life_comes_right_away(self):
        s = self.send(token=1)
        self.wait_for(self.aq.pending)
        s.settimeout(2)
        self.assertTrue(s.recv(20).startswith(b"HTTP/1.1 200"))
        self.decide(False)

    def test_without_a_token_the_connection_stays_alive_by_comments(self):
        s = self.send()
        self.wait_for(self.aq.pending)
        time.sleep(0.4)
        self.decide(False)
        _, body = self.read(s)
        self.assertGreaterEqual(body.count(": aguardando decisão do dono"), 2)
        self.assertNotIn("notifications/progress", body)
        data = [x for x in body.splitlines() if x.startswith("data: ")]
        self.assertEqual(len(data), 1)
        self.assertTrue(json.loads(data[0][6:])["result"]["isError"])
        self.assertTrue(self.file.exists())

    def test_client_that_only_reads_json_gets_valid_json(self):
        s = self.send(accept="application/json", token="ignorado")
        self.wait_for(self.aq.pending)
        time.sleep(0.4)
        self.decide()
        r, body = self.read(s)
        self.assertIn("application/json", r.getheader("Content-Type"))
        self.assertTrue(body.startswith("  "), "espaços antes do JSON mantêm a conexão viva")
        self.assertEqual(json.loads(body)["id"], 7)

    def test_client_that_leaves_does_not_get_the_action_executed(self):
        s = self.send(token="t")
        self.wait_for(self.aq.pending)
        s.close()
        self.wait_for(lambda: self.aq.pending() and self.aq.pending()[0]["client_gone"])
        res = self.decide(True)
        self.assertTrue(res["client_gone"])
        self.wait_for(lambda: self.events("tool_call"))
        self.assertTrue(self.file.exists(), "a ação aprovada sem cliente não pode rodar")
        late = self.events("approval_decided_late")
        self.assertEqual(len(late), 1)
        self.assertEqual(late[0]["details"]["note"], "decidida após o cliente desistir")
        self.assertEqual((late[0]["result"], late[0]["details"]["decision"], late[0]["details"]["executed"]),
                         ("late", "approved", False))
        self.assertEqual(self.events("approval_decided"), [])
        self.assertIn("não foi executada", self.events("tool_call")[-1]["details"]["reason"])

    def test_action_that_ran_but_was_not_delivered_is_on_the_record(self):
        s = self.send()
        real = self.disp._exec_builtin

        def slow(*a, **kw):
            out = real(*a, **kw)
            s.close()
            time.sleep(0.2)
            return out
        with mock.patch.object(self.disp, "_exec_builtin", slow):
            self.decide()
            ev = self.wait_for(lambda: self.events("tool_answer_not_delivered"))
        self.assertFalse(self.file.exists())
        self.assertEqual((ev[0]["details"]["tool"], ev[0]["details"]["executed"]), ("delete_file", True))

    def test_client_that_reads_everything_and_closes_is_not_taken_for_gone(self):
        for approval in (False, True):
            s = self.send(token="t", tool="delete_file" if approval else "read_file")
            if approval:
                self.decide()
            self.read(s)
            s.close()
        time.sleep(0.3)
        self.assertEqual(self.events("tool_answer_not_delivered"), [])

    def test_the_time_limit_of_the_approval_is_the_same(self):
        self.assertEqual(approvals.DEFAULT_APPROVAL_TIMEOUT, 120.0)
        self.aq.default_timeout = 0.5
        t0 = time.monotonic()
        _, body = self.read(self.send(token="t"))
        self.assertLess(time.monotonic() - t0, 3)
        self.assertIn("tempo esgotado", body)
        self.assertTrue(self.file.exists())

    def test_a_slow_call_without_approval_is_also_kept_alive(self):
        real = self.disp._exec_builtin
        with mock.patch.object(self.disp, "_exec_builtin", lambda *a, **kw: (time.sleep(0.8), real(*a, **kw))[1]):
            _, body = self.read(self.send(token="t", tool="read_file"))
        self.assertIn("ação em andamento", body)
        self.assertIn('"id": 7', body)

    def test_a_quick_call_is_answered_exactly_as_before(self):
        r, body = self.read(self.send(token="t", tool="read_file"))
        self.assertEqual(r.getheader("Content-Type"), "application/json; charset=utf-8")
        self.assertEqual(int(r.getheader("Content-Length")), len(body.encode("utf-8")))
        self.assertTrue(body.startswith('{"jsonrpc"'))

    def test_failure_after_the_answer_opened_ends_with_cause_and_next_step(self):
        s = self.send(token="t")
        with mock.patch.object(self.disp, "_exec_builtin", side_effect=RuntimeError("pane")):
            self.decide()
            _, body = self.read(s)
        self.assertIn("Próximo passo", json.loads(body.splitlines()[-2][6:])["error"]["message"])

    def test_idle_server_has_no_beat_thread_working(self):
        self.assertIsNone(self.srv._calls._thread)


class HomeCardsTest(unittest.TestCase):
    """The cards of Home (the pictures at the four sizes come from build/ui_proof.py)."""

    def test_every_home_card_is_one_line_with_fixed_height_and_full_text_on_hover(self):
        css = (ROOT / "gatehouse/ui/app.css").read_text(encoding="utf-8")
        one_line = re.search(r"([^}]*)\{overflow:hidden;text-overflow:ellipsis;white-space:nowrap\}", css).group(1)
        for part in (".v11-p-eyebrow", ".v11-p-title", ".v11-p-sub"):
            self.assertIn(part, one_line)
        heights = re.findall(r"\.v11-panel\{[^}]*?height:(\d+)px", css)
        self.assertEqual(len(heights), 3, "uma altura fixa por faixa de tamanho de janela")
        js = (ROOT / "gatehouse/ui/app.js").read_text(encoding="utf-8")
        panel = next(x for x in js.splitlines() if x.startswith("const v11Panel="))
        self.assertIn('class="v11-p-sub" title="${esc(su+tp)}"', panel)
        self.assertIn('class="v11-p-title" title="${esc(ti)}"', panel)


class ShellNavigationTest(unittest.TestCase):
    """what cargo test cannot see, the wiring of the lock into the window."""

    def test_the_lock_is_installed_and_the_splash_leaves_no_history(self):
        src = (ROOT / "src-tauri/src/main.rs").read_text(encoding="utf-8")
        self.assertIn(".plugin(navlock::plugin())", src)
        boot = src[src.index("match start_core()"):src.index("Err(err) =>", src.index("match start_core()"))]
        self.assertLess(boot.index("navlock::panel_is_up()"), boot.index("navlock::replace_js"))
        self.assertLess(boot.index("navlock::replace_js"), boot.index("win.navigate"))
        self.assertIn("win_quit", src[src.index("Err(err) =>", src.index("match start_core()")):])

    def test_the_window_enters_the_panel_logged_in_and_the_cookie_stays_strict(self):
        app = GatehouseApp(home=Path(tempfile.mkdtemp(prefix="gh-")), port=0, open_window=False,
                           start_tray=False, start_network=False)
        self.addCleanup(shutil.rmtree, app.home, True)
        port = app.server.start()
        self.addCleanup(app.server.stop)

        def get(path, **headers):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.request("GET", path, headers=headers)
            r = c.getresponse()
            return r, r.read().decode("utf-8")
        token = app.sessions.issue_onetime_token(label="App local")
        r, page = get(f"/api/auth/bootstrap?token={token}&replace=1")
        self.assertEqual((r.status, r.getheader("Location")), (200, None))
        self.assertIn('location.replace("/")', page)
        cookie = r.getheader("Set-Cookie")
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn('id="stage"', get("/", Cookie=cookie.split(";")[0])[1])
        # the token works once, and anything else still meets the key screen
        r, _ = get(f"/api/auth/bootstrap?token={token}&replace=1")
        self.assertEqual((r.status, r.getheader("Location")), (302, "/login"))

    def test_the_panel_creates_no_previous_page(self):
        js = (ROOT / "gatehouse/ui/app.js").read_text(encoding="utf-8")
        self.assertNotRegex(js, r"pushState|location\.(?:href\s*=|assign)|history\.(?:back|forward|go)")


if __name__ == "__main__":
    unittest.main()
