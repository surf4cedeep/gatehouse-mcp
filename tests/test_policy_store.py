"""Tests for keys, store anti-desync, identity CRUD, presets, session profiles,
rate limits and the human-language simulator."""
import json
import time
import unittest
from pathlib import Path

from gatehouse import keys, policy, store
from tests._util import TempHome


class KeysModuleTests(TempHome):
    def test_generate_hash_verify(self):
        k = keys.new_key()
        self.assertTrue(k.startswith("gh_"))
        h = keys.hash_key(k)
        self.assertTrue(h.startswith("sha256$"))
        self.assertTrue(keys.verify(k, h))
        self.assertFalse(keys.verify(k + "x", h))
        self.assertFalse(keys.verify(k, None))
        self.assertFalse(keys.verify("", h))

    def test_keys_file_roundtrip_ignores_comments(self):
        p = self.home / "chaves.txt"
        keys.write_keys_file(p, {"admin": "gh_aaa", "web-claude": "gh_bbb"})
        loaded = keys.read_keys_file(p)
        self.assertEqual(loaded, {"admin": "gh_aaa", "web-claude": "gh_bbb"})

    def test_valid_name(self):
        self.assertTrue(keys.valid_name("web-claude"))
        self.assertTrue(keys.valid_name("ia_1"))
        self.assertFalse(keys.valid_name("Web"))
        self.assertFalse(keys.valid_name("-bad"))
        self.assertFalse(keys.valid_name("a" * 33))


class AntiDesyncTests(TempHome):
    def test_first_boot_creates_admin_key_and_hash(self):
        st = store.Store(self.home)
        file_keys = keys.read_keys_file(st.keys_path)
        self.assertIn("admin", file_keys)
        self.assertTrue(st.verify_admin(file_keys["admin"]))
        raw_cfg = st.config_path.read_text(encoding="utf-8")
        self.assertNotIn(file_keys["admin"], raw_cfg)

    def test_startup_resyncs_divergent_config_with_backup_and_notice(self):
        st1 = store.Store(self.home)
        admin_key = keys.read_keys_file(st1.keys_path)["admin"]
        # Corrupt admin hash in config.json (simulating desync)
        cfg = json.loads(st1.config_path.read_text(encoding="utf-8"))
        cfg["admin"]["key_hash"] = keys.hash_key("gh_wrong_old_key")
        st1.config_path.write_text(json.dumps(cfg), encoding="utf-8")

        st2 = store.Store(self.home)
        self.assertTrue(st2.verify_admin(admin_key))
        baks = list(self.home.glob("config.json.bak-resync-*"))
        self.assertEqual(len(baks), 1)
        notices = st2.pop_notices()
        self.assertEqual(len(notices), 1)
        self.assertEqual(notices[0]["kind"], "keys_resynced")
        self.assertIn("admin", notices[0]["names"])
        audit_raw = (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8")
        self.assertIn("keys_resynced", audit_raw)
        self.assertNotIn(admin_key, audit_raw)

    def test_login_resyncs_on_the_fly_never_locks_owner_out(self):
        st = store.Store(self.home)
        new_admin = keys.new_key()
        keys.write_keys_file(st.keys_path, {"admin": new_admin})
        # In-memory hash still points to the old key; verify_admin must recover
        self.assertTrue(st.verify_admin(new_admin))
        self.assertTrue(list(self.home.glob("config.json.bak-resync-*")))

    def test_identity_authenticate_resyncs_on_divergence(self):
        st = store.Store(self.home)
        st.create_identity("bot1")
        fresh = keys.new_key()
        fk = keys.read_keys_file(st.keys_path)
        fk["bot1"] = fresh
        keys.write_keys_file(st.keys_path, fk)
        self.assertEqual(st.authenticate(fresh), "bot1")

    def test_corrupt_config_recovers_without_locking_owner(self):
        st1 = store.Store(self.home)
        admin_key = keys.read_keys_file(st1.keys_path)["admin"]
        st1.config_path.write_text("{not valid json", encoding="utf-8")
        st2 = store.Store(self.home)
        self.assertTrue(st2.verify_admin(admin_key))
        self.assertTrue(list(self.home.glob("config.json.corrupt-*")))


class IdentityCrudTests(TempHome):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.home)

    def test_create_duplicate_reserved_invalid(self):
        ident, key = self.st.create_identity("local-dev")
        self.assertEqual(ident["preset"], "web")
        self.assertTrue(key.startswith("gh_"))
        self.assertEqual(self.st.authenticate(key), "local-dev")
        with self.assertRaises(store.StoreError) as cm:
            self.st.create_identity("local-dev")
        self.assertEqual(cm.exception.code, "duplicate")
        with self.assertRaises(store.StoreError) as cm:
            self.st.create_identity("admin")
        self.assertEqual(cm.exception.code, "reserved_name")
        with self.assertRaises(store.StoreError) as cm:
            self.st.create_identity("Bad Name!")
        self.assertEqual(cm.exception.code, "invalid_name")

    def test_pause_revoke_rotate_rename_remove(self):
        _, k1 = self.st.create_identity("helper")
        self.st.set_paused("helper", True)
        self.assertEqual(self.st.decide("helper", "read_file").reason, "paused")
        self.st.set_paused("helper", False)
        self.assertTrue(self.st.decide("helper", "read_file").allowed)

        k2 = self.st.rotate_key("helper")
        self.assertIsNone(self.st.authenticate(k1))
        self.assertEqual(self.st.authenticate(k2), "helper")

        self.st.rename_identity("helper", "helper2")
        self.assertIsNone(self.st.identity("helper"))
        self.assertEqual(self.st.authenticate(k2), "helper2")

        self.st.revoke("helper2")
        self.assertIsNone(self.st.authenticate(k2))
        self.assertEqual(self.st.decide("helper2", "read_file").reason, "revoked")
        self.assertNotIn("helper2", keys.read_keys_file(self.st.keys_path))

        self.st.remove_identity("helper2")
        self.assertIsNone(self.st.identity("helper2"))

    def test_paired_backups_created_and_secrets_never_in_audit_or_config(self):
        _, k = self.st.create_identity("ia1")
        self.st.update_identity("ia1", limits={"terminal_timeout": 9999})
        self.assertEqual(self.st.identity("ia1")["limits"]["terminal_timeout"], policy.TERMINAL_TIMEOUT_MAX)
        baks = list(self.st.backup_dir.iterdir())
        self.assertGreaterEqual(len(baks), 2)
        self.assertTrue((baks[-1] / "config.json").exists())
        self.assertTrue((baks[-1] / "chaves.txt").exists())
        self.assertNotIn(k, self.st.config_path.read_text(encoding="utf-8"))
        self.assertNotIn(k, (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8"))

    def test_root_and_subfolder_guards(self):
        with self.assertRaises(store.StoreError) as cm:
            self.st.set_root(str(self.home))
        self.assertEqual(cm.exception.code, "root_overlaps_data")
        with self.assertRaises(store.StoreError) as cm:
            self.st.set_root(str(self.home.parent))
        self.assertEqual(cm.exception.code, "root_overlaps_data")

        self.st.create_identity("ia1")
        with self.assertRaises(store.StoreError) as cm:
            self.st.update_identity("ia1", subfolder="../escape")
        self.assertEqual(cm.exception.code, "invalid_subfolder")
        with self.assertRaises(store.StoreError) as cm:
            self.st.update_identity("ia1", subfolder="C:\\Windows")
        self.assertEqual(cm.exception.code, "invalid_subfolder")


class PolicyAndPresetsTests(unittest.TestCase):
    def test_five_presets_exist(self):
        self.assertEqual(set(policy.PRESETS), {"leitura", "web", "dev", "total", "memoria"})

    def test_web_working_preset_flow_vs_pause_vs_deny(self):
        ident = policy.identity_from_preset("web")
        # Flows without pause
        for act in ("get_config", "list_directory", "read_file", "create_file",
                    "append_file", "edit_file", "rename_file", "memory_read", "memory_write"):
            d = policy.decide(ident, act)
            self.assertEqual(d.verdict, policy.ALLOW, f"web preset should allow {act}, got {d}")
        # Pauses for approval
        for act in ("overwrite_file", "delete_file", "memory_forget", "external_tool_sensitive"):
            d = policy.decide(ident, act)
            self.assertEqual(d.verdict, policy.PAUSE, f"web preset should pause {act}, got {d}")
        # Denied (terminal, screen, control OFF by default)
        for act in ("run_terminal", "run_job", "run_terminal_elevated",
                    "screenshot", "mouse_click", "mouse_move", "key_press", "type_text"):
            d = policy.decide(ident, act)
            self.assertEqual(d.verdict, policy.DENY, f"web preset should deny {act}, got {d}")

    def test_floor_pauses_in_every_mode_except_none(self):
        ident = policy.identity_from_preset("total")
        floor = [a for a, (_, klass) in policy.ACTIONS.items() if klass == "floor"]
        self.assertEqual(sorted(floor), ["delete_file", "memory_forget", "run_terminal_elevated"])
        for mode in ("always", "sensitive"):
            ident["approval"] = mode
            for act in floor:
                self.assertEqual(policy.decide(ident, act).verdict, policy.PAUSE, (mode, act))
        ident["approval"] = "none"
        self.assertEqual([a for a in policy.ACTIONS if policy.decide(ident, a).verdict == policy.PAUSE],
                         ["run_terminal_elevated"], "no modo none só a elevação pausa")

    def test_unknown_approval_mode_asks_instead_of_running(self):
        self.assertEqual(policy.APPROVAL_MODES, ("always", "sensitive", "none"))
        ident = policy.identity_from_preset("total")
        for mode in ("never", "", None, "qualquer"):  # "never" existed in old configs
            ident["approval"] = mode
            for act in ("run_terminal", "overwrite_file", "delete_file"):
                self.assertEqual(policy.decide(ident, act).verdict, policy.PAUSE, (mode, act))
            self.assertEqual(policy.decide(ident, "read_file").verdict, policy.ALLOW)

    def test_session_profile_caps_all_identities_instantly(self):
        ident = policy.identity_from_preset("dev")
        self.assertEqual(policy.decide(ident, "edit_file", session_profile="leitura").reason, "session_profile")
        self.assertEqual(policy.decide(ident, "run_terminal", session_profile="escrita").reason, "session_profile")
        self.assertEqual(policy.decide(ident, "read_file", session_profile="leitura").verdict, policy.ALLOW)

    def test_expired_key_denied(self):
        ident = policy.identity_from_preset("web")
        ident["expires_at"] = 1000.0
        self.assertEqual(policy.decide(ident, "read_file", now=1001.0).reason, "expired")
        self.assertEqual(policy.decide(ident, "read_file", now=999.0).verdict, policy.ALLOW)

    def test_memory_modes_and_namespaces(self):
        ident = policy.identity_from_preset("leitura")
        self.assertEqual(policy.decide(ident, "memory_read").verdict, policy.ALLOW)
        self.assertEqual(policy.decide(ident, "memory_write").reason, "memory_read_only")
        ident["memory"] = {"mode": "readwrite", "namespaces": ["viking://user/dono/projetos"]}
        self.assertEqual(policy.decide(ident, "memory_read", namespace="viking://user/dono/projetos/a").verdict,
                         policy.ALLOW)
        self.assertEqual(policy.decide(ident, "memory_read", namespace="viking://user/dono/privado").reason,
                         "memory_namespace")
        # Nobody said which namespace: with a restriction on, the answer is no.
        for act in ("memory_read", "memory_write", "memory_forget"):
            self.assertEqual(policy.decide(ident, act).reason, "memory_namespace_missing", act)
        sim = policy.simulate(ident)["groups"]
        self.assertIn("ler sua memória", sim["allow"], "dentro do namespace liberado ela lê")
        ident["memory"]["namespaces"] = []
        self.assertEqual(policy.decide(ident, "memory_read").verdict, policy.ALLOW, "sem restrição nada muda")

    def test_rate_limiter_minute_and_hour(self):
        rl = policy.RateLimiter()
        lim = {"per_minute": 2, "per_hour": 3}
        self.assertTrue(rl.check("a", lim, now=0.0).allowed)
        self.assertTrue(rl.check("a", lim, now=10.0).allowed)
        self.assertEqual(rl.check("a", lim, now=20.0).reason, "rate_minute")
        # After 60s minute window frees up, 3rd call hits hour cap on 4th
        self.assertTrue(rl.check("a", lim, now=65.0).allowed)
        self.assertEqual(rl.check("a", lim, now=130.0).reason, "rate_hour")
        # After 3600s hour window frees up
        self.assertTrue(rl.check("a", lim, now=3605.0).allowed)

    def test_simulator_pt_and_en(self):
        ident = policy.identity_from_preset("web")
        ident["subfolder"] = "docs"
        pt = policy.simulate(ident, root=r"C:\Projetos", lang="pt")
        self.assertTrue(any(r"C:\Projetos\docs" in line for line in pt["lines"]))
        self.assertIn("ler arquivos", pt["groups"][policy.ALLOW])
        self.assertIn("apagar arquivos", pt["groups"][policy.PAUSE])
        self.assertIn("usar o terminal", pt["groups"][policy.DENY])

        en = policy.simulate(ident, root=r"C:\Projetos", lang="en")
        self.assertIn("read files", en["groups"][policy.ALLOW])

        ident["paused"] = True
        paused_pt = policy.simulate(ident, lang="pt")
        self.assertEqual(len(paused_pt["lines"]), 1)
        self.assertIn("pausada", paused_pt["lines"][0].lower())


if __name__ == "__main__":
    unittest.main()
