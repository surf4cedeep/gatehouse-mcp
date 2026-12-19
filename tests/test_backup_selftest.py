"""Tests for full backup + manifest, idempotent import, self-test and
session replay."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from gatehouse import app, backup_import, keys, oauth, selftest, store
from tests._util import TempHome


class BackupAndImportTests(TempHome):
    def setUp(self):
        super().setUp()
        self.bak_parent = Path(tempfile.mkdtemp(prefix="gh-bak-parent-"))
        self.new_home = Path(tempfile.mkdtemp(prefix="gh-new-home-"))

    def tearDown(self):
        shutil.rmtree(self.bak_parent, ignore_errors=True)
        shutil.rmtree(self.new_home, ignore_errors=True)
        super().tearDown()

    def test_full_backup_manifest_and_idempotent_import(self):
        # Old installation with 1 key AI + 1 OAuth client
        old_st = store.Store(self.home)
        _, old_ai_key = old_st.create_identity("bot-antigo", preset="web")
        old_oa = oauth.OAuthServer(old_st)
        old_oa.register_client({
            "client_name": "Claude Web",
            "redirect_uris": ["https://claude.ai/cb"],
            "token_endpoint_auth_method": "none",
        }, manual=False)

        # Create full backup
        res = backup_import.create_full_backup(self.home, self.bak_parent, {"transport": "tsnet"})
        bak_dir = Path(res["path"])
        self.assertTrue((bak_dir / "manifest.json").exists())
        self.assertTrue((bak_dir / "RESTAURAR.md").exists())
        self.assertIn("cd $HOME", (bak_dir / "RESTAURAR.md").read_text(encoding="utf-8"))
        self.assertEqual(res["manifest"]["identities_count"], 1)
        self.assertIsNotNone(res["manifest"]["hashes"]["config.json"])
        self.assertIsNotNone(res["manifest"]["hashes"]["chaves.txt"])

        # Detect previous install from bak_parent
        detected = backup_import.detect_previous_installs([self.bak_parent])
        self.assertEqual(len(detected), 1)
        self.assertIn("1 IA", detected[0]["summary"])

        # Fresh installation imports from backup, keeping its OWN admin key
        new_st = store.Store(self.new_home)
        new_admin_key = keys.read_keys_file(new_st.keys_path)["admin"]
        new_oa = oauth.OAuthServer(new_st)

        imp1 = backup_import.import_from(bak_dir, new_st, new_oa)
        self.assertEqual(imp1["imported_identities"], ["bot-antigo"])
        self.assertEqual(len(imp1["imported_oauth_clients"]), 1)
        # Current admin key preserved; imported AI key authenticates immediately
        self.assertTrue(new_st.verify_admin(new_admin_key))
        self.assertEqual(new_st.authenticate(old_ai_key), "bot-antigo")

        # 2nd import is idempotent (zero duplicates)
        imp2 = backup_import.import_from(bak_dir, new_st, new_oa)
        self.assertEqual(imp2["imported_identities"], [])
        self.assertEqual(imp2["skipped_identities"], ["bot-antigo"])
        self.assertEqual(imp2["imported_oauth_clients"], [])


class SelfTestAndReplayTests(TempHome):
    def test_selftest_and_replay_against_running_app(self):
        root = Path(tempfile.mkdtemp(prefix="gh-st-root-"))
        try:
            a = app.GatehouseApp(home=self.home, port=0, open_window=False,
                                 start_tray=False, start_network=False)
            a.store.set_root(str(root))
            a.network.set_transport("local")
            port = a.start()
            try:
                res = selftest.run_selftest(f"http://127.0.0.1:{port}", a.store,
                                            agg=a.aggregator, net=a.network)
                self.assertTrue(res["ok"], f"selftest failed: {res}")
                by_id = {c["id"]: c for c in res["checks"]}
                self.assertTrue(by_id["server"]["ok"])
                self.assertTrue(by_id["keys_sync"]["ok"])
                self.assertTrue(by_id["oauth_discovery"]["ok"])
                self.assertTrue(by_id["public_port_closed"]["ok"])

                rep = selftest.session_replay(self.home, who="owner")
                self.assertGreaterEqual(len(rep), 1)
            finally:
                a.stop()
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
