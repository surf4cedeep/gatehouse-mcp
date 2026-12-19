"""Tests for network transport manager: tsnet default, SHA256 sidecar verification,
LocalAPI status enrichment (HTTPS/Funnel/suffix/expiry), external Tailscale
partial-route detection/repair and public vs private 404 defense in depth."""
import json
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gatehouse import mcp_server, network, store
from tests._util import TempHome


class NetworkManagerTests(TempHome):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.home)

    def test_default_transport_persisted_as_tsnet(self):
        nm = network.NetworkManager(self.st)
        self.assertEqual(nm.transport, network.TRANSPORT_TSNET)
        # Persisted in config.json immediately
        cfg = json.loads(self.st.config_path.read_text(encoding="utf-8"))
        self.assertEqual(cfg["network"]["transport"], "tsnet")

    def test_sidecar_sha256_verification_blocks_tampered_binary(self):
        src = self.home / "fake-net.exe"
        src.write_bytes(b"binary-content-v1")
        good_hash = network.sha256_file(src)
        dst = self.home / "staged" / "gatehouse-net.exe"
        staged = network.verify_and_stage_sidecar(src, dst, expected_sha256=good_hash)
        self.assertEqual(staged, dst)
        self.assertEqual(network.sha256_file(dst), good_hash)

        with self.assertRaises(network.NetworkError) as cm:
            network.verify_and_stage_sidecar(src, dst, expected_sha256="0" * 64)
        self.assertEqual(cm.exception.code, "sidecar_hash_mismatch")

    def test_enrich_tsnet_status_guided_steps_suffix_and_expiry(self):
        # NeedsLogin -> login guided step
        st1 = network.enrich_tsnet_status({
            "backend_state": "NeedsLogin",
            "auth_url": "https://login.tailscale.com/a/abc123",
        })
        self.assertFalse(st1["running"])
        self.assertEqual([s["id"] for s in st1["guided_steps"]], ["login"])

        # Running without HTTPS/Funnel, with -1 suffix and key expiring in 5 days
        soon = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
        st2 = network.enrich_tsnet_status({
            "backend_state": "Running",
            "fqdn": "gatehouse-1.tail88b983.ts.net",
            "hostname_wanted": "gatehouse",
            "hostname_actual": "gatehouse-1",
            "has_suffix": True,
            "https_enabled": False,
            "funnel_enabled": False,
            "key_expiry": soon,
        })
        self.assertTrue(st2["running"])
        self.assertEqual(st2["public_url"], "https://gatehouse-1.tail88b983.ts.net/mcp")
        self.assertEqual(st2["private_url"], "https://gatehouse-1.tail88b983.ts.net:8443/")
        self.assertIn("gatehouse-1", st2["suffix_note"])
        self.assertIsNotNone(st2["expiry_warning"])
        step_ids = [s["id"] for s in st2["guided_steps"]]
        self.assertEqual(step_ids, ["https", "funnel"])
        self.assertIn("nodeAttrs", st2["guided_steps"][1]["snippet"])

    def test_external_tailscale_detects_partial_and_repairs_all_routes(self):
        routes_state = {"/mcp": {"Proxy": "http://127.0.0.1:1934"}}
        calls = []

        def fake_runner(args, timeout=15.0):
            calls.append(args)
            if args[:3] == ["tailscale", "funnel", "status"]:
                payload = {"Web": {"node.ts.net:443": {"Handlers": dict(routes_state)}}}
                return 0, json.dumps(payload), ""
            if "--set-path=" in " ".join(args):
                for a in args:
                    if a.startswith("--set-path="):
                        routes_state[a.split("=", 1)[1]] = {"Proxy": "http://127.0.0.1:1934"}
                return 0, "", ""
            if "off" in args:
                routes_state.clear()
                return 0, "", ""
            return 1, "", "unknown"

        ext = network.ExternalTailscale(runner=fake_runner, core_port=1934)
        st_partial = ext.status()
        self.assertTrue(st_partial["partial"])
        self.assertFalse(st_partial["complete"])
        self.assertEqual(len(st_partial["missing_routes"]), 3)

        st_fixed = ext.repair_routes()
        self.assertTrue(st_fixed["complete"])
        self.assertFalse(st_fixed["partial"])
        self.assertEqual(st_fixed["missing_routes"], [])

        st_off = ext.disable_all_routes()
        self.assertFalse(st_off["complete"])
        self.assertEqual(st_off["routes"], [])

    def test_public_listener_404_defense_in_depth(self):
        disp = mcp_server.MCPDispatcher(self.st)

        def fake_app_route(handler, method):
            if handler._is_public_listener():
                handler._send_json(404, {"error": "not_found"})
                return True
            if handler.path == "/":
                handler._send_json(200, {"app": "gatehouse"})
                return True
            return False

        srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=fake_app_route)
        port = srv.start()
        try:
            base = f"http://127.0.0.1:{port}"
            # Local / private -> 200
            with urllib.request.urlopen(base + "/", timeout=5) as r:
                self.assertEqual(r.status, 200)
            req_priv = urllib.request.Request(base + "/", headers={"X-Gatehouse-Port": "private"})
            with urllib.request.urlopen(req_priv, timeout=5) as r:
                self.assertEqual(r.status, 200)
            # Public port header -> 404
            req_pub = urllib.request.Request(base + "/", headers={"X-Gatehouse-Port": "public"})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req_pub, timeout=5)
            self.assertEqual(cm.exception.code, 404)
            # External X-Forwarded-For -> 404
            req_xff = urllib.request.Request(base + "/", headers={"X-Forwarded-For": "203.0.113.5"})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req_xff, timeout=5)
            self.assertEqual(cm.exception.code, 404)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
