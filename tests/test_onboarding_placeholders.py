"""Tests — Decisions #4 (guided onboarding order + explanations +
selftest fixes) and #5 (zero fake/placeholder URLs anywhere in the UI)."""
import json
import shutil
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from gatehouse import aggregator, approvals, keys, mcp_server, network, oauth, selftest, sessions, store, web_api
from tests._util import TempHome


class Decision4And5Tests(TempHome):
    def test_zero_placeholder_urls_in_ui_assets(self):
        forbidden = ("<seu-no>", "<nó>", "seu-no.ts.net", "your-node.ts.net")
        for p in web_api.UI_DIR.rglob("*"):
            if p.is_file() and p.suffix in (".html", ".js", ".css"):
                text = p.read_text(encoding="utf-8").lower()
                for bad in forbidden:
                    self.assertNotIn(bad, text, f"Placeholder URL {bad!r} found in {p.name}")

    def test_every_network_wait_state_has_human_explanation(self):
        for st in ("Starting", "NeedsLogin", "Stopped", "Running"):
            info = network.enrich_tsnet_status({"backend_state": st})
            self.assertTrue(info.get("status_explanation"), f"Missing explanation for {st}")
            self.assertGreater(len(info["status_explanation"]), 15)

    def test_onboarding_auto_creates_workspace_and_never_blocks_on_folder(self):
        st = store.Store(self.home)
        sm = sessions.SessionManager(self.home)
        oa = oauth.OAuthServer(st)
        agg = aggregator.Aggregator(st)
        net = network.NetworkManager(st)
        disp = mcp_server.MCPDispatcher(st)
        router = web_api.WebAppRouter(st, sm, disp, oa=oa, agg=agg, net=net)
        srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router, oauth_server=oa, aggregator=agg)
        port = srv.start()
        base = f"http://127.0.0.1:{port}"
        try:
            # Workspace .gatehouse/workspace is created automatically on first run
            self.assertTrue((self.home / "workspace").is_dir())
            self.assertEqual(Path(st.root).resolve(), (self.home / "workspace").resolve())

            admin_key = keys.read_keys_file(st.keys_path)["admin"]
            _, tok = sm.login_with_key(st, admin_key)
            hdrs = {"Cookie": f"{web_api.SESSION_COOKIE}={tok}", "Content-Type": "application/json", "Origin": base}

            # Onboarding completes directly without manual folder selection
            req = urllib.request.Request(
                base + "/api/onboarding/complete",
                data=json.dumps({"local_only": True}).encode("utf-8"),
                headers=hdrs, method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 200)
                body = json.loads(r.read().decode())
                self.assertEqual(Path(body["root"]).resolve(), (self.home / "workspace").resolve())

            # Selftest passes all critical checks immediately
            st_res = selftest.run_selftest(base, st, agg=agg, net=net)
            self.assertTrue(st_res["ok"])
            by_id = {c["id"]: c for c in st_res["checks"]}
            self.assertTrue(by_id["root_folder"]["ok"])
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
