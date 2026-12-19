"""Tests (Item 3): embedded network login, clear wait copy, retry fallback."""
from __future__ import annotations

import unittest
from pathlib import Path

from gatehouse import network

ROOT = Path(__file__).resolve().parent.parent


class NetworkLoginFlowTests(unittest.TestCase):
    def test_starting_and_needs_login_explain_wait_clearly(self):
        st_start = network.enrich_tsnet_status({"backend_state": "Starting"})
        self.assertIn("Conectando sua rede", st_start["status_explanation"])
        self.assertIn("login", st_start["status_explanation"].lower())

        st_login = network.enrich_tsnet_status({
            "backend_state": "NeedsLogin",
            "auth_url": "https://login.tailscale.com/a/test123",
        })
        self.assertEqual(st_login["auth_url"], "https://login.tailscale.com/a/test123")
        self.assertIn("login", st_login["status_explanation"].lower())

    def test_sidecar_watches_ipn_bus_and_supports_retry_login(self):
        go_src = (ROOT / "net" / "main.go").read_text(encoding="utf-8")
        self.assertIn("WatchIPNBus", go_src)
        self.assertIn("BrowseToURL", go_src)
        self.assertIn("StartLoginInteractive", go_src)
        self.assertIn("/retry-login", go_src)

    def test_ui_wires_embedded_login_and_timeout_fallback(self):
        app_js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertIn("open_tailscale_login", app_js)
        self.assertIn("/api/network/retry-login", app_js)
        self.assertIn("ob-net-retry", app_js)
        self.assertIn("Usar só neste PC", app_js)

    def test_local_mode_never_exposes_phone_qr_url(self):
        import tempfile, shutil
        from gatehouse import store
        tmp = Path(tempfile.mkdtemp(prefix="gh_qr_local_"))
        try:
            st = store.Store(tmp / ".gatehouse")
            nm = network.NetworkManager(st)
            nm.set_transport(network.TRANSPORT_LOCAL)
            info = nm.status()
            self.assertEqual(info["transport"], "local")
            self.assertEqual(info["private_url"], "")
            self.assertEqual(info["public_url"], "")
            app_js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
            self.assertIn('n.transport === "tsnet" && n.running && rawPriv', app_js)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
