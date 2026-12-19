"""Build name in the update channel, full signed update cycle, economy trends, embedded login
and the surface of the panel: three sections, no unknown route or tool."""
from __future__ import annotations

import hashlib
import http.server
import json
import re
import secrets
import shutil
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from gatehouse import (
    __version__,
    crypto_stdlib,
    economy,
    keys,
    mcp_server,
    network,
    oauth,
    procs,
    sessions,
    store,
    ui_budget,
    updater,
    web_api,
)

ROOT = Path(__file__).resolve().parent.parent


class _LocalReleaseServer:
    def __init__(self):
        self.routes: dict[str, tuple[int, bytes, str]] = {}
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status, body, ctype = parent.routes.get(self.path, (404, b"not found", "text/plain"))
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self._srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self._srv.server_address[1]}"
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()

    def set_json(self, path: str, obj: dict):
        self.routes[path] = (200, json.dumps(obj).encode("utf-8"), "application/json")

    def set_bytes(self, path: str, data: bytes):
        self.routes[path] = (200, data, "application/octet-stream")

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()


def _http_req(
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    body: dict | None = None,
    *,
    timeout: float = 25.0,
) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


class TestUpdateCycleAndProofs(unittest.TestCase):
    def test_surface_has_three_sections_and_refuses_unknown_tools_and_routes(self):
        td = Path(tempfile.mkdtemp(prefix="gh-core-"))
        try:
            st = store.Store(td)
            st.create_identity("web-claude", preset="web", kind="key", label="Claude")
            sm = sessions.SessionManager(td)
            disp = mcp_server.MCPDispatcher(st)
            self.assertGreater(len(disp._tools_for("web-claude")), 8)
            resp = disp.handle_rpc("web-claude", {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "does_not_exist", "arguments": {}},
            })
            self.assertTrue(resp["result"]["isError"])

            router = web_api.WebAppRouter(st, sm, disp)
            srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router)
            base = f"http://127.0.0.1:{srv.start()}"
            _, raw_sess = sm._create_session(label="core-test", origin="local")
            hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={raw_sess}", "Origin": base}
            try:
                sc, raw_st = _http_req(base + "/api/state", headers=hdrs)
                self.assertEqual(sc, 200)
                st_d = json.loads(raw_st.decode("utf-8"))
                self.assertEqual((st_d["profile"], st_d["version"]), ("core", "1.0.0"))
                self.assertEqual(_http_req(base + "/api/does-not-exist", headers=hdrs)[0], 404)
                sc_h, html_b = _http_req(base + "/", headers=hdrs)
                sc_j, js_b = _http_req(base + "/ui/app.js", headers=hdrs)
                self.assertEqual((sc_h, sc_j), (200, 200))
                navs = re.findall(r'class="tn-link[^"]*"\s+data-nav="([^"]+)"', html_b.decode("utf-8"))
                self.assertEqual(navs, ["home", "ais", "settings"])
                node = shutil.which("node")
                if node:
                    p = td / "app.js"
                    p.write_bytes(js_b)
                    chk = subprocess.run([node, "--check", str(p)], capture_output=True, text=True)
                    self.assertEqual(chk.returncode, 0, chk.stderr)
            finally:
                srv.stop()
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_item4_9_updater_cross_profile_refusal_and_real_cycle(self):
        td = Path(tempfile.mkdtemp(prefix="gh-upd-"))
        srv = _LocalReleaseServer()
        try:
            seed = secrets.token_bytes(32)
            pub = crypto_stdlib.ed25519_public_from_seed(seed).hex()

            # A package of another build is refused, both ways
            pkg_other = b"GH-OTHER-1.1.0"
            srv.set_bytes("/other.exe", pkg_other)
            srv.set_json("/other.json", updater.sign_manifest(
                seed, version="1.1.0", profile="other", url=srv.base + "/other.exe",
                sha256_hex=hashlib.sha256(pkg_other).hexdigest(), size=len(pkg_other),
            ))
            upd_core = updater.Updater(td, current_version="1.0.0", profile="core",
                                       manifest_url=srv.base + "/other.json", public_key_hex=pub)
            with self.assertRaises(updater.UpdaterError) as ctx1:
                upd_core.check()
            self.assertEqual(ctx1.exception.code, "GH-UPD-07")
            self.assertIn("other", ctx1.exception.message)
            self.assertTrue(ctx1.exception.next_step)

            pkg_core = b"GH-CORE-1.1.0"
            srv.set_bytes("/core.exe", pkg_core)
            srv.set_json("/core.json", updater.sign_manifest(
                seed, version="1.1.0", profile="core", url=srv.base + "/core.exe",
                sha256_hex=hashlib.sha256(pkg_core).hexdigest(), size=len(pkg_core),
                notes="Correções e estabilidade",
            ))
            upd_other = updater.Updater(td, current_version="1.0.0", profile="other",
                                       manifest_url=srv.base + "/core.json", public_key_hex=pub)
            with self.assertRaises(updater.UpdaterError) as ctx2:
                upd_other.check()
            self.assertEqual(ctx2.exception.code, "GH-UPD-07")

            # Real cycle on matching profile (core): sad path (health fail -> rollback) then happy path
            target = td / "Gatehouse.exe"
            old_bin = b"GH-CORE-1.0.0"
            target.write_bytes(old_bin)
            upd = updater.Updater(td, current_version="1.0.0", profile="core",
                                  manifest_url=srv.base + "/core.json", public_key_hex=pub)
            st = upd.check()
            self.assertTrue(st["update_available"])
            self.assertEqual(st["latest_version"], "1.1.0")

            upd.download_and_stage(confirmed=True, target_exe=target)
            rb = upd.apply_staged(health_check_fn=lambda: False)
            self.assertFalse(rb["ok"])
            self.assertTrue(rb["rolled_back"])
            self.assertEqual(rb["code"], "GH-UPD-06")
            self.assertEqual(target.read_bytes(), old_bin)
            self.assertIn("1.0.0", upd.status()["last_rollback_notice"])

            upd.check()
            upd.download_and_stage(confirmed=True, target_exe=target)
            ok = upd.apply_staged(health_check_fn=lambda: True)
            self.assertTrue(ok["ok"])
            self.assertFalse(ok["rolled_back"])
            self.assertEqual(target.read_bytes(), pkg_core)
            self.assertEqual(upd.status()["last_rollback_notice"], "")

            # No manifest published (404): a calm answer in both languages, not an error
            upd_404 = updater.Updater(td, current_version="1.0.0", profile="core",
                                      manifest_url=srv.base + "/missing.json", public_key_hex=pub)
            res = upd_404.check()
            self.assertEqual((res["message"], res["status"], res["update_available"], res["last_error"]),
                             ("Nenhuma atualização disponível no momento.", "no_release", False, None))
            en = json.loads((ROOT / "gatehouse" / "ui" / "i18n-en.json").read_text(encoding="utf-8"))
            self.assertEqual(en["exact"][res["message"]], "No update available right now.")
            with self.assertRaises(updater.UpdaterError) as none_yet:
                upd_404.download_and_stage(confirmed=True)
            self.assertEqual(none_yet.exception.message, "Nenhuma atualização nova disponível para instalar.")

            # Real failures keep the cause and the next step
            srv.routes["/quebrado.json"] = (500, b"", "text/plain")
            for url, cause in ((srv.base + "/quebrado.json", "HTTP 500"), ("http://127.0.0.1:9/x.json", "alcançar")):
                bad = updater.Updater(td, current_version="1.0.0", profile="core", manifest_url=url, public_key_hex=pub)
                with self.assertRaises(updater.UpdaterError) as ctx:
                    bad.check()
                self.assertEqual(ctx.exception.code, "GH-UPD-01")
                self.assertIn(cause, ctx.exception.message)
                self.assertTrue(ctx.exception.next_step)
                self.assertEqual(bad.status()["last_error"]["message"], ctx.exception.message)
        finally:
            srv.stop()
            shutil.rmtree(td, ignore_errors=True)

    def test_item7_ui_gzip_headroom_at_least_2kb(self):
        br = ui_budget.ui_gzip_breakdown()
        self.assertGreaterEqual(br["headroom"], 2048, br["files"])

    def test_item8_economy_trends_by_ai_day_and_week_in_settings(self):
        td = Path(tempfile.mkdtemp(prefix="gh-eco-"))
        try:
            st = store.Store(td)
            st.create_identity("web-claude", preset="web", kind="oauth", label="Claude")
            st.create_identity("web-gemini", preset="web", kind="oauth", label="Gemini")
            disp = mcp_server.MCPDispatcher(st)
            now = time.time()
            # Insert events today, 3 days ago, and 10 days ago (outside 7d window)
            con = disp.economy._connect()
            try:
                rows = [
                    (now - 600, "web-claude", "read_lines", 100, 300, 9000, 28, 83, 2500, "partial_read", "claude", "a.py", 0),
                    (now - 3 * 86400, "web-claude", "search_code", 80, 400, 6000, 22, 111, 1667, "search_vs_read", "claude", "b.py", 0),
                    (now - 10 * 86400, "web-claude", "read_lines", 80, 400, 99999, 22, 111, 25000, "partial_read", "claude", "old.py", 0),
                    (now - 1200, "web-gemini", "read_outline", 60, 250, 4000, 15, 62, 1000, "outline_vs_full", "gemini", "c.py", 0),
                ]
                con.executemany(
                    """INSERT INTO economy_events
                       (ts, identity, tool, bytes_in, bytes_out, bytes_saved,
                        tokens_in_est, tokens_out_est, tokens_saved_est,
                        economy_basis, model_family, target_path, reuse_saved_bytes)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    rows,
                )
                con.commit()
            finally:
                con.close()

            tr = disp.economy.trends(days=7, now=now)
            self.assertEqual(tr["days"], 7)
            self.assertIn("leitura integral", tr["basis_label"])
            self.assertEqual(tr["day_total_bytes_saved"], 13000)
            self.assertEqual(tr["week_total_bytes_saved"], 19000)
            by_id = {x["identity"]: x for x in tr["by_identity"]}
            self.assertEqual(by_id["web-claude"]["day_bytes_saved"], 9000)
            self.assertEqual(by_id["web-claude"]["week_bytes_saved"], 15000)
            self.assertEqual(len(by_id["web-claude"]["daily"]), 7)
            self.assertEqual(by_id["web-gemini"]["day_bytes_saved"], 4000)

            # Served via /api/economy (inside Settings, NOT a top-level section)
            sm = sessions.SessionManager(td)
            router = web_api.WebAppRouter(st, sm, disp)
            srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router)
            port = srv.start()
            _, raw_sess = sm._create_session(label="eco", origin="local")
            hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={raw_sess}", "Origin": f"http://127.0.0.1:{port}"}
            try:
                sc, raw = _http_req(f"http://127.0.0.1:{port}/api/economy?hours=24&days=7", headers=hdrs)
                self.assertEqual(sc, 200)
                data = json.loads(raw.decode("utf-8"))
                self.assertEqual(data["trends"]["week_total_bytes_saved"], 19000)
            finally:
                srv.stop()

            js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
            self.assertIn("Tendências por IA (dia e semana)", js)
            html = (ROOT / "gatehouse" / "ui" / "index.html").read_text(encoding="utf-8")
            self.assertNotIn('data-nav="economy"', html)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_item6_open_folder_visible_and_update_feedback(self):
        td = Path(tempfile.mkdtemp(prefix="gh-res-"))
        try:
            # 1) open_folder launches explorer visibly (SW_SHOWNORMAL=1) with hidden console & breakaway
            with mock.patch("gatehouse.procs.subprocess.Popen") as popen_m:
                ok = procs.open_folder(str(td / "ws"))
                self.assertTrue(ok)
                self.assertTrue((td / "ws").is_dir())
                self.assertEqual(popen_m.call_count, 1)
                args, kw = popen_m.call_args
                self.assertEqual(args[0][0], "explorer.exe")
                self.assertTrue(kw["creationflags"] & procs.CREATE_NO_WINDOW)
                self.assertTrue(kw["creationflags"] & procs.CREATE_BREAKAWAY_FROM_JOB)
                self.assertEqual(kw["startupinfo"].wShowWindow, 1)

            # 2) /api/root/open
            st = store.Store(td)
            sm = sessions.SessionManager(td)
            disp = mcp_server.MCPDispatcher(st)
            router = web_api.WebAppRouter(st, sm, disp)
            srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router)
            port = srv.start()
            _, raw_sess = sm._create_session(label="t", origin="local")
            hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={raw_sess}", "Origin": f"http://127.0.0.1:{port}"}
            try:
                with mock.patch("gatehouse.procs.open_folder", return_value=True) as of_m:
                    sc, raw = _http_req(f"http://127.0.0.1:{port}/api/root/open", method="POST", headers=hdrs, body={})
                    self.assertEqual(sc, 200)
                    d = json.loads(raw.decode("utf-8"))
                    self.assertTrue(d["opened"])
                    self.assertEqual(of_m.call_count, 1)
            finally:
                srv.stop()

            # 3) UI update check feedback & seamless top gradient markers
            js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
            css = (ROOT / "gatehouse" / "ui" / "app.css").read_text(encoding="utf-8")
            self.assertIn("updChecking", js)
            self.assertIn('id="upd-result"', js)
            self.assertIn('id="btn-open-root"', js)
            self.assertIn(".top-chrome-blur.is-scrolled{opacity:1}", css)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_item10_embedded_login_auto_close_and_clean_home_flow(self):
        td = Path(tempfile.mkdtemp(prefix="gh-login-"))
        try:
            # Verify Rust shell auto-close polling & profile handshake
            main_rs = (ROOT / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
            self.assertIn("poll_until_network_ready", main_rs)
            self.assertIn("probe_network_running", main_rs)
            self.assertIn("gatehouse:net-ready", main_rs)
            self.assertIn("check_profile_handshake", main_rs)

            # Fresh .gatehouse home starts cleanly with default workspace + onboarding + ts-login.html
            st = store.Store(td)
            self.assertTrue((td / "workspace").is_dir())
            sm = sessions.SessionManager(td)
            net = network.NetworkManager(st)
            disp = mcp_server.MCPDispatcher(st)
            router = web_api.WebAppRouter(st, sm, disp, net=net)
            srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            _, raw_sess = sm._create_session(label="fresh", origin="local")
            hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={raw_sess}", "Origin": f"http://127.0.0.1:{port}"}
            try:
                sc, raw_st = _http_req(base + "/api/state", headers=hdrs)
                self.assertEqual(sc, 200)
                st_d = json.loads(raw_st.decode("utf-8"))
                self.assertTrue(st_d["onboarding_needed"])
                self.assertEqual(Path(st_d["root"]).resolve(), (td / "workspace").resolve())

                sc_l, login_html = _http_req(base + "/ui/ts-login.html?url=https%3A%2F%2Flogin.tailscale.com%2Fa%2Ftest")
                self.assertEqual(sc_l, 200)
                txt = login_html.decode("utf-8")
                self.assertIn("Conectando à página do Tailscale", txt)
                self.assertIn("fecha sozinha", txt)
                self.assertIn("GH-NET-01", txt)
            finally:
                srv.stop()
        finally:
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
