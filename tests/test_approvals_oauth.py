"""Tests for real-time human approval queue and OAuth 2.1 server."""
import base64
import hashlib
import json
import shutil
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from gatehouse import approvals, mcp_server, oauth, store
from tests._util import TempHome


def _pkce():
    verifier = "v" * 50 + "abcdef123456"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


class ApprovalQueueTests(TempHome):
    def test_approve_deny_and_timeout(self):
        q = approvals.ApprovalQueue(self.home, default_timeout=0.2)
        # Timeout -> denied
        ok, reason = q.request("web-claude", "delete_file", "apagar a.txt", timeout=0.1)
        self.assertFalse(ok)
        self.assertIn("negada", reason.lower())

        # Approve in background thread
        box = []
        t = threading.Thread(target=lambda: box.append(
            q.request("web-claude", "delete_file", "apagar b.txt", timeout=5.0)))
        t.start()
        for _ in range(50):
            if q.pending():
                break
            time.sleep(0.02)
        pend = q.pending()
        self.assertEqual(len(pend), 1)
        q.decide(pend[0]["id"], approved=True, args_hash=pend[0]["args_hash"])
        t.join(5)
        self.assertEqual(box[0][0], True)

        # Deny in background thread
        box2 = []
        t2 = threading.Thread(target=lambda: box2.append(
            q.request("web-claude", "overwrite_file", "sobrescrever c.txt", timeout=5.0)))
        t2.start()
        for _ in range(50):
            if q.pending():
                break
            time.sleep(0.02)
        q.decide(q.pending()[0]["id"], approved=False)
        t2.join(5)
        self.assertEqual(box2[0][0], False)
        self.assertEqual(box2[0][1], "acao negada pelo dono")


class OAuth21EndToEndTests(TempHome):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="gh-oauth-root-"))
        self.st = store.Store(self.home)
        self.st.set_root(str(self.root))
        self.oa = oauth.OAuthServer(self.st)
        self.aq = approvals.ApprovalQueue(self.home, default_timeout=5.0)
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.srv = mcp_server.GatehouseHTTPServer(
            self.disp, port=0, oauth_server=self.oa, approval_queue=self.aq)
        self.port = self.srv.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.stop()
        shutil.rmtree(self.root, ignore_errors=True)
        super().tearDown()

    def _http(self, method: str, path: str, body=None, headers=None):
        hdrs = dict(headers or {})
        data = None
        if isinstance(body, dict):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read().decode("utf-8")
                return r.status, dict(r.headers), raw
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode("utf-8")

    def test_discovery_and_401_resource_metadata(self):
        # 401 on /mcp advertises resource_metadata
        st, hdrs, _ = self._http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(st, 401)
        self.assertIn("resource_metadata=", hdrs.get("WWW-Authenticate", ""))

        # Both standard and path-inserted discovery variants work
        for p in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
            st, _, raw = self._http("GET", p)
            self.assertEqual(st, 200)
            d = json.loads(raw)
            self.assertTrue(d["resource"].endswith("/mcp"))
        for p in ("/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/mcp"):
            st, _, raw = self._http("GET", p)
            self.assertEqual(st, 200)
            d = json.loads(raw)
            self.assertIn("client_secret_basic", d["token_endpoint_auth_methods_supported"])
            self.assertIn("none", d["token_endpoint_auth_methods_supported"])
            self.assertEqual(d["code_challenge_methods_supported"], ["S256"])

    def test_public_dcr_flow_mcp_and_refresh_rotation_replay(self):
        # 1. DCR (public client like Claude)
        st, _, raw = self._http("POST", "/oauth/register", {
            "client_name": "Claude Web",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            "token_endpoint_auth_method": "none",
        })
        self.assertEqual(st, 201)
        client = json.loads(raw)
        cid = client["client_id"]
        self.assertNotIn("client_secret", client)

        # 2. /oauth/authorize -> waiting page (no password input)
        verifier, challenge = _pkce()
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st123",
            "scope": "mcp offline_access",
        })
        st, _, html = self._http("GET", "/oauth/authorize?" + qs)
        self.assertEqual(st, 200)
        self.assertIn("Aprovar no Gatehouse", html)
        self.assertNotIn('type="password"', html)

        # 3. Owner approves in the app
        pending = self.oa.pending_auth_requests()
        self.assertEqual(len(pending), 1)
        dec = self.oa.decide_auth_request(pending[0]["id"], approved=True)
        self.assertEqual(dec["status"], "approved")
        # Identity is created only on successful /oauth/token exchange (no ghost identity)
        self.assertIsNone(dec["identity"])
        self.assertIsNone(self.st.identity("web-claude"))

        # Status endpoint now returns redirect_url with code & state
        st, _, raw = self._http("GET", "/oauth/authorize/status?id=" + pending[0]["id"])
        self.assertEqual(st, 200)
        st_json = json.loads(raw)
        self.assertIn("code=", st_json["redirect_url"])
        self.assertIn("state=st123", st_json["redirect_url"])
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(st_json["redirect_url"]).query)["code"][0]

        # 4. Wrong PKCE verifier fails; valid code exchanges once
        bad_form = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code, "client_id": cid,
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback", "code_verifier": "x" * 50,
        })
        # Re-issue code for clean PKCE test
        st_bad, _, _ = self._http("POST", "/oauth/token", bad_form,
                                  {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st_bad, 400)

        # Start another auth request and exchange properly
        r2 = self.oa.start_authorize({
            "response_type": "code", "client_id": cid,
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_challenge": challenge, "code_challenge_method": "S256",
        })
        code2 = self.oa.decide_auth_request(r2["id"], approved=True)["code"]
        ok_form = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code2, "client_id": cid,
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback", "code_verifier": verifier,
        })
        st, _, raw = self._http("POST", "/oauth/token", ok_form,
                                {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        tok1 = json.loads(raw)
        self.assertTrue(tok1["access_token"].startswith("gho_"))
        self.assertTrue(tok1["refresh_token"].startswith("ghr_"))

        # 5. Use access_token on /mcp -> web preset (no terminal, write create flows)
        st, _, raw = self._http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                                {"Authorization": "Bearer " + tok1["access_token"]})
        self.assertEqual(st, 200)
        names = {t["name"] for t in json.loads(raw)["result"]["tools"]}
        self.assertIn("write_file", names)
        self.assertNotIn("run_terminal", names)

        # 6. Refresh token rotation
        rf = urllib.parse.urlencode({
            "grant_type": "refresh_token", "client_id": cid, "refresh_token": tok1["refresh_token"],
        })
        st, _, raw = self._http("POST", "/oauth/token", rf,
                                {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        tok2 = json.loads(raw)
        self.assertNotEqual(tok2["refresh_token"], tok1["refresh_token"])
        # Old access token is invalidated; new one works
        self.assertIsNone(self.oa.authenticate_access_token(tok1["access_token"]))
        self.assertEqual(self.oa.authenticate_access_token(tok2["access_token"]), "web-claude")

        # 7. Replay of old refresh_token revokes the ENTIRE family (tok2 dies too!)
        st_rep, _, _ = self._http("POST", "/oauth/token", rf,
                                  {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st_rep, 400)
        self.assertIsNone(self.oa.authenticate_access_token(tok2["access_token"]))

    def test_confidential_client_basic_and_manual_revocation(self):
        # Confidential client (like Gemini)
        st, _, raw = self._http("POST", "/oauth/register", {
            "client_name": "Gemini Web",
            "redirect_uris": ["https://gemini.google.com/oauth/callback"],
            "token_endpoint_auth_method": "client_secret_basic",
        })
        self.assertEqual(st, 201)
        c = json.loads(raw)
        cid, csec = c["client_id"], c["client_secret"]
        self.assertTrue(csec.startswith("ghcs_"))
        # Secret never stored in plaintext on disk or in audit
        self.assertNotIn(csec, self.oa.path.read_text(encoding="utf-8"))
        self.assertNotIn(csec, (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8"))

        verifier, challenge = _pkce()
        r = self.oa.start_authorize({
            "response_type": "code", "client_id": cid,
            "redirect_uri": "https://gemini.google.com/oauth/callback",
            "code_challenge": challenge, "code_challenge_method": "S256",
        })
        code = self.oa.decide_auth_request(r["id"], approved=True)["code"]

        form = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "https://gemini.google.com/oauth/callback", "code_verifier": verifier,
        })
        # Missing Basic secret -> 401
        st_no, _, _ = self._http("POST", "/oauth/token", form + f"&client_id={cid}",
                                 {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st_no, 401)
        # Valid Basic header -> 200
        basic = base64.b64encode(f"{cid}:{csec}".encode()).decode()
        st_ok, _, raw = self._http("POST", "/oauth/token", form, {
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Basic {basic}",
        })
        self.assertEqual(st_ok, 200)
        access = json.loads(raw)["access_token"]
        self.assertEqual(self.oa.authenticate_access_token(access), "web-gemini")

        # Revoking the client invalidates its active access tokens immediately
        self.assertTrue(self.oa.revoke_client(cid))
        self.assertIsNone(self.oa.authenticate_access_token(access))

    def test_dcr_abuse_rate_limit_and_unsafe_redirect_uri(self):
        # Unsafe redirect_uri rejected
        st, _, _ = self._http("POST", "/oauth/register", {
            "client_name": "Evil", "redirect_uris": ["javascript:alert(1)"],
        })
        self.assertEqual(st, 400)
        st, _, _ = self._http("POST", "/oauth/register", {
            "client_name": "Evil2", "redirect_uris": ["http://evil.example/cb"],
        })
        self.assertEqual(st, 400)

        # DCR rate limit triggers 429
        got_429 = False
        for i in range(oauth.DCR_RATE_PER_MIN + 2):
            st, _, _ = self._http("POST", "/oauth/register", {
                "client_name": f"Spam{i}", "redirect_uris": ["https://example.com/cb"],
            })
            if st == 429:
                got_429 = True
                break
        self.assertTrue(got_429)


if __name__ == "__main__":
    unittest.main()
