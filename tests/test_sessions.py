"""Tests for owner sessions: 30-day sliding window, revocation, one-time
bootstrap token, and zero secrets on disk/audit."""
import json
import unittest

from gatehouse import keys, sessions, store
from tests._util import TempHome


class OwnerSessionTests(TempHome):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.home)
        self.sm = sessions.SessionManager(self.home)
        self.admin_key = keys.read_keys_file(self.st.keys_path)["admin"]

    def test_login_valid_and_invalid_key(self):
        self.assertIsNone(self.sm.login_with_key(self.st, "gh_nope"))
        res = self.sm.login_with_key(self.st, self.admin_key, label="Desktop", now=1000.0)
        self.assertIsNotNone(res)
        pub, tok = res
        self.assertTrue(tok.startswith("ghs_"))
        self.assertEqual(pub["expires_at"], 1000.0 + sessions.SESSION_TTL)
        # Plaintext token must never be on disk or in audit
        self.assertNotIn(tok, self.sm.path.read_text(encoding="utf-8"))
        audit_raw = (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(tok, audit_raw)
        self.assertNotIn(self.admin_key, audit_raw)

    def test_sliding_30_day_renewal_and_expiry(self):
        t0 = 10_000.0
        _, tok = self.sm.login_with_key(self.st, self.admin_key, now=t0)
        # Activity after 20 days slides expiration to t0 + 50 days
        t1 = t0 + 20 * 86400
        info = self.sm.validate(tok, now=t1)
        self.assertIsNotNone(info)
        self.assertEqual(info["expires_at"], t1 + sessions.SESSION_TTL)
        # Still valid at t0 + 45 days (which would have expired without sliding)
        t2 = t0 + 45 * 86400
        self.assertIsNotNone(self.sm.validate(tok, touch=False, now=t2))
        # Persists across reloads
        sm2 = sessions.SessionManager(self.home)
        self.assertIsNotNone(sm2.validate(tok, touch=False, now=t2))
        # Expires if inactive > 30 days after t1
        t3 = t1 + sessions.SESSION_TTL + 1
        self.assertIsNone(sm2.validate(tok, now=t3))

    def test_login_recovers_from_desynced_config(self):
        cfg = json.loads(self.st.config_path.read_text(encoding="utf-8"))
        cfg["admin"]["key_hash"] = keys.hash_key("gh_stale")
        self.st.config_path.write_text(json.dumps(cfg), encoding="utf-8")
        self.st.config["admin"]["key_hash"] = keys.hash_key("gh_stale")
        res = self.sm.login_with_key(self.st, self.admin_key)
        self.assertIsNotNone(res)

    def test_list_and_revoke_sessions(self):
        p1, t1 = self.sm.login_with_key(self.st, self.admin_key, label="PC", now=100.0)
        p2, t2 = self.sm.login_with_key(self.st, self.admin_key, label="Celular", origin="private", now=200.0)
        p3, t3 = self.sm.login_with_key(self.st, self.admin_key, label="Outro", now=300.0)
        listed = self.sm.list_sessions(now=301.0)
        self.assertEqual([s["id"] for s in listed], [p3["id"], p2["id"], p1["id"]])
        self.assertNotIn("token_hash", listed[0])

        self.assertTrue(self.sm.revoke(p2["id"]))
        self.assertFalse(self.sm.revoke(p2["id"]))
        self.assertIsNone(self.sm.validate(t2, now=302.0))
        self.assertIsNotNone(self.sm.validate(t1, now=302.0))

        dropped = self.sm.revoke_all(except_id=p1["id"])
        self.assertEqual(dropped, 1)
        self.assertIsNotNone(self.sm.validate(t1, now=303.0))
        self.assertIsNone(self.sm.validate(t3, now=303.0))

    def test_onetime_bootstrap_token_single_use_and_ttl(self):
        ot = self.sm.issue_onetime_token(label="Primeira abertura", now=500.0)
        res = self.sm.exchange_onetime_token(ot, now=510.0)
        self.assertIsNotNone(res)
        pub, sess_tok = res
        self.assertEqual(pub["label"], "Primeira abertura")
        self.assertIsNotNone(self.sm.validate(sess_tok, now=511.0))
        # Replay must fail
        self.assertIsNone(self.sm.exchange_onetime_token(ot, now=512.0))

        # Expired token must fail
        ot2 = self.sm.issue_onetime_token(now=500.0)
        self.assertIsNone(self.sm.exchange_onetime_token(ot2, now=500.0 + sessions.ONETIME_TTL + 1))


if __name__ == "__main__":
    unittest.main()
