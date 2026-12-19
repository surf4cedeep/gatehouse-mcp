"""OAuth clients: active first, revoked ones purged."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from gatehouse import mcp_server, oauth, profile, sessions, store, web_api

ROOT = Path(__file__).resolve().parent.parent


def _mcp(base: str, key: str, method: str, params: dict, req_id: int = 1) -> dict:
    req = urllib.request.Request(
        f"{base}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read())["result"]


def _api(base: str, cookie: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Cookie": cookie, "Origin": base}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=8) as r:
        return r.status, json.loads(r.read())


class TestOAuthCleanup(unittest.TestCase):
    def test_ui_names_the_economy_section_and_lists_revoked_clients(self):
        js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertIn('economy: "Economia"', js)
        self.assertIn("ver revogados", js)
        self.assertIn("Limpar revogados", js)

    def test_item7_oauth_clients_active_first_purge_and_30d_auto_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="gh_oa_") as td:
            home = Path(td)
            st = store.Store(home)
            oa = oauth.OAuthServer(st)
            c_act, _ = oa.register_client({"client_name": "Claude Ativo", "redirect_uris": ["https://claude.ai/cb"]})
            c_old, _ = oa.register_client({"client_name": "Antigo Revogado", "redirect_uris": ["https://old.ai/cb"]})
            c_new, _ = oa.register_client({"client_name": "Novo Revogado", "redirect_uris": ["https://new.ai/cb"]})
            oa.revoke_client(c_old["client_id"])
            oa.revoke_client(c_new["client_id"])
            # Backdate c_old revocation by 35 days
            oa._clients[c_old["client_id"]]["revoked_at"] = time.time() - (35 * 86400)
            oa._save()

            # list_clients auto-purges >30d revoked and places active first
            listed = oa.list_clients(auto_purge_days=30)
            ids = [c["client_id"] for c in listed]
            self.assertNotIn(c_old["client_id"], ids)
            self.assertEqual(ids[0], c_act["client_id"])
            self.assertIn(c_new["client_id"], ids)

            # Manual purge removes remaining revoked, keeps active
            purged = oa.purge_revoked_clients()
            self.assertEqual(purged, 1)
            self.assertEqual([c["client_id"] for c in oa.list_clients()], [c_act["client_id"]])


if __name__ == "__main__":
    unittest.main()
