"""Tests for internal Web API, gzip size budgets, /api/state p95 <= 50ms,
three-port 404 isolation and Gatehouse UI tokens."""
import base64
import gzip
import hashlib
import json
import re
import shutil
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from gatehouse import aggregator, approvals, keys, mcp_server, network, oauth, sessions, store, ui_budget, web_api
from tests._util import TempHome
from tests.test_qr import read as read_qr


class WebApiAndBudgetTests(TempHome):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="gh-ui-root-"))
        self.st = store.Store(self.home)
        self.st.set_root(str(self.root))
        self.sm = sessions.SessionManager(self.home)
        self.aq = approvals.ApprovalQueue(self.home)
        self.oa = oauth.OAuthServer(self.st)
        self.agg = aggregator.Aggregator(self.st)
        self.net = network.NetworkManager(self.st)
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.router = web_api.WebAppRouter(
            self.st, self.sm, self.disp, aq=self.aq, oa=self.oa, agg=self.agg, net=self.net)
        self.srv = mcp_server.GatehouseHTTPServer(
            self.disp, port=0, route_handler=self.router,
            oauth_server=self.oa, approval_queue=self.aq, aggregator=self.agg)
        self.port = self.srv.start()
        self.base = f"http://127.0.0.1:{self.port}"
        self.admin_key = keys.read_keys_file(self.st.keys_path)["admin"]
        _, self.sess_tok = self.sm.login_with_key(self.st, self.admin_key)

    def tearDown(self):
        self.srv.stop()
        shutil.rmtree(self.root, ignore_errors=True)
        super().tearDown()

    def _req(self, method: str, path: str, body=None, headers=None, auth=True):
        hdrs = dict(headers or {})
        if auth:
            hdrs.setdefault("Cookie", f"{web_api.SESSION_COOKIE}={self.sess_tok}")
            hdrs.setdefault("Origin", self.base)
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def test_gzip_size_budgets_and_local_fonts(self):
        ui = web_api.UI_DIR
        login_gz = len(gzip.compress((ui / "login.html").read_bytes(), compresslevel=6))
        shell_gz = ui_budget.ui_gzip_breakdown()["total_gzip"]
        self.assertLessEqual(login_gz, 15 * 1024, f"login.html gzip {login_gz} > 15 KB")
        self.assertLessEqual(shell_gz, 40 * 1024, f"app shell gzip {shell_gz} > 40 KB")
        self.assertTrue((ui / "fonts" / "fonts.css").exists())
        self.assertGreaterEqual(len(list((ui / "fonts").glob("*.woff2"))), 2)

        # Gatehouse glass/gradient palette and fixed-frame rule present in app.css
        css = (ui / "app.css").read_text(encoding="utf-8")
        for tok in ("#070812", "#0b0e1e", "#5E6BFF", "#50d8e9", "#17B7C8", "#ff9a4d", "rgba(255,255,255,.045)", "--r-pill:999px"):
            self.assertIn(tok, css)
        self.assertIn("overflow:hidden", css)

    def test_api_state_p95_under_50ms(self):
        # Warmup
        st, _, _ = self._req("GET", "/api/state")
        self.assertEqual(st, 200)
        times = []
        for _ in range(30):
            t0 = time.perf_counter()
            st, _, _ = self._req("GET", "/api/state")
            self.assertEqual(st, 200)
            times.append((time.perf_counter() - t0) * 1000)
        times.sort()
        p95 = times[int(len(times) * 0.95)]
        self.assertLessEqual(p95, 50.0, f"/api/state p95 = {p95:.1f} ms > 50 ms")

    def test_public_port_returns_404_private_returns_200(self):
        for p in ("/", "/login", "/api/state", "/ui/app.js"):
            st_pub, _, _ = self._req("GET", p, headers={"X-Gatehouse-Port": "public"})
            self.assertEqual(st_pub, 404, f"public {p} must be 404")
            st_xff, _, _ = self._req("GET", p, headers={"X-Forwarded-For": "198.51.100.10"})
            self.assertEqual(st_xff, 404, f"external XFF {p} must be 404")
        st_priv, _, _ = self._req("GET", "/api/state", headers={"X-Gatehouse-Port": "private"})
        self.assertEqual(st_priv, 200)

    def test_every_panel_page_has_a_closed_content_policy(self):
        boot = f"/api/auth/bootstrap?token={self.sm.issue_onetime_token()}&replace=1"
        for path in ("/", "/login", "/ui/ts-login.html", boot):
            st, hdrs, html = self._req("GET", path)
            self.assertEqual(st, 200, path)
            rules = {d.split()[0]: d.split()[1:] for d in hdrs["Content-Security-Policy"].split("; ")}
            self.assertEqual(rules["default-src"], ["'none'"], path)
            self.assertNotIn("'unsafe-inline'", rules["script-src"], path)
            self.assertNotIn("'unsafe-eval'", rules["script-src"], path)
            self.assertFalse([v for d in rules.values() for v in d if v in ("*", "https:", "http:", "data:")], path)
            self.assertIn("http://ipc.localhost", rules["connect-src"], "a janela do app fala por aqui")
            for body in re.findall(rb"<script>(.*?)</script>", html, re.S):
                digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
                self.assertIn(f"'sha256-{digest}'", rules["script-src"], path)
            # nothing in the page that the policy would refuse
            self.assertIsNone(re.search(rb"<[^>]+\son\w+=", html), path)
        js = (web_api.UI_DIR / "app.js").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"<[a-z][^>`]*\son(?:click|error|load|input|change)=", js))
        conf = json.loads((Path(__file__).parent.parent / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
        self.assertIn("default-src 'none'", conf["app"]["security"]["csp"])
        self.assertNotIn("script-src", conf["app"]["security"]["csp"], "a abertura não tem script")

    def test_panel_reads_every_part_of_a_long_approval(self):
        args = {"path": "a.txt", "content": "linha\n" * 60_000}  # > 256 KiB
        th = threading.Thread(target=self.aq.request, args=("ia", "overwrite_file", "sobrescrever a.txt",
                                                            {"tool": "write_file", "args": args}))
        th.start()
        self.addCleanup(th.join, 10)
        self.addCleanup(self.aq.deny_all)
        while not self.aq.pending():
            time.sleep(0.005)
        item = json.loads(self._req("GET", "/api/state")[2])["pending_approvals"][0]
        pages = item["details"]["args_pages"]
        self.assertGreater(pages, 4)
        text = "".join(json.loads(self._req("GET", f"/api/approvals/args?id={item['id']}&page={n}")[2])["text"]
                       for n in range(pages))
        self.assertEqual(json.loads(text), args)
        for bad in (f"id={item['id']}&page={pages}", f"id={item['id']}&page=-1", "id=outro&page=0"):
            st, _, raw = self._req("GET", "/api/approvals/args?" + bad)
            self.assertEqual(st, 404, bad)
            self.assertTrue(json.loads(raw)["next_step"])
        self.assertEqual(self._req("GET", f"/api/approvals/args?id={item['id']}&page=0", auth=False)[0], 401)

    def test_identity_create_duplicate_qr_and_audit_export(self):
        st, _, raw = self._req("POST", "/api/identities/create", {"name": "script1", "preset": "web"})
        self.assertEqual(st, 201)
        data = json.loads(raw)
        self.assertTrue(data["key"].startswith("gh_"))

        # Duplicate gives clear 400 error, never silent
        st_dup, _, raw_dup = self._req("POST", "/api/identities/create", {"name": "script1", "preset": "web"})
        self.assertEqual(st_dup, 400)
        self.assertEqual(json.loads(raw_dup)["error"], "duplicate")

        # QR SVG works offline
        st_qr, hdrs, svg = self._req("GET", "/api/qr?text=https://gatehouse.ts.net:8443/")
        self.assertEqual(st_qr, 200)
        self.assertIn("image/svg+xml", hdrs.get("Content-Type", ""))
        self.assertTrue(svg.startswith(b"<svg"))
        self.assertEqual(read_qr(svg.decode("utf-8"))[0], "https://gatehouse.ts.net:8443/")
        st_long, _, raw_long = self._req("GET", "/api/qr?text=" + "x" * 700)
        self.assertEqual(st_long, 400)
        self.assertTrue(json.loads(raw_long)["next_step"])

        # Audit CSV & JSON export
        st_csv, _, csv_b = self._req("GET", "/api/audit?format=csv")
        self.assertEqual(st_csv, 200)
        self.assertIn(b"ts,event,who,result,details", csv_b)


if __name__ == "__main__":
    unittest.main()
