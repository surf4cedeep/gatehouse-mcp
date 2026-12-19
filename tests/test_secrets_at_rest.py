"""Secrets on disk: nothing secret in the audit log, chaves.txt and sessions.json open only
for their owner, and the Python signature check as strict as the Rust one."""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from gatehouse import audit, backup_import, crypto_stdlib as cs, keys, private_files, sessions, store, terminal_tools
from tests._util import TempHome

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkb25vIn0.c2lnbmF0dXJhLWRlLXRlc3Rl"
# Put together here so no secret scanner takes a test for a leak.
TOKENS = {"sk-" + "a1B2" * 6, "sk-ant-" + "a1B2" * 6, "ghp_" + "x9Y8" * 9, "github_pat_" + "11AB" * 8,
          "gh_" + "Zz09" * 8, "AKIA" + "ABCD" * 4, "xoxb-" + "1234" * 5, JWT}


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="gh-rest-"))
        self.addCleanup(shutil.rmtree, self.td, True)
        self.log = self.td / "audit.jsonl"

    def rec(self, **details):
        audit.record("teste", file=self.log, **details)
        return json.loads(self.log.read_text(encoding="utf-8").splitlines()[-1])["details"]

    def test_fields_with_secret_names_are_dropped(self):
        secret = ("authorization", "Authorization", "proxy_authorization", "cookie", "Set-Cookie", "bearer", "credential",
                  "db_credentials", "private", "privateKey", "jwt", "id_jwt", "pat", "github_pat", "githubPat", "dsn",
                  "sentry_dsn", "pass", "db_pass", "dbPass", "password", "passphrase", "token", "api_key")
        self.assertEqual(self.rec(**{k: "x" for k in secret}), {})
        self.assertEqual(self.rec(nested={"headers": {"Authorization": "x", "host": "h"}}), {"nested": {"headers": {"host": "h"}}})

    def test_ordinary_fields_that_look_alike_stay(self):
        plain = {"path": "a.txt", "passed": 3, "patch": "p", "pattern": "*.py", "compat": "ok", "bypass_count": 0,
                 "spaths": "x", "update": "u", "tokens_saved_est": 12}
        self.assertEqual(self.rec(**plain), plain)

    def test_tokens_in_free_text_never_reach_the_disk(self):
        for tok in TOKENS:
            got = self.rec(summary=f"rodou deploy --com {tok} agora", reason=[f"falhou com {tok}"])
            raw = self.log.read_text(encoding="utf-8")
            self.assertNotIn(tok, raw)
            self.assertNotIn(tok[-12:], raw)
            self.assertIn("rodou deploy --com", got["summary"])
            self.assertIn("agora", got["summary"])
        self.rec(error="Authorization: Basic dXNlcjpzZW5oYS1zZWNyZXRh; senha=abacaxi-azul")
        self.rec(error="-----BEGIN PRIVATE KEY-----\n" + "MIIEvQIBADAN" * 400)
        audit.record("teste", who=f"cliente {JWT}", file=self.log)
        raw = self.log.read_text(encoding="utf-8")
        for leak in ("dXNlcjpz", "abacaxi", "MIIEvQIBADAN", JWT[-12:]):
            self.assertNotIn(leak, raw)

    def test_a_token_is_not_split_by_the_length_limit(self):
        tok = "ghp_" + "Q" * 36
        for pad in range(audit.MAX_STR - 45, audit.MAX_STR + 5, 3):
            self.rec(summary="x" * pad + " " + tok)
        self.assertNotIn("QQQQ", self.log.read_text(encoding="utf-8"))

    def test_plain_text_is_kept(self):
        for text in ("abrir risk-assessment-long-name.txt", "editou src/app.py (linha 10)", "sk-curto",
                     "sha 3f5a" + "0" * 60):
            self.assertEqual(self.rec(summary=text)["summary"], text)

    def test_terminal_history_masks_the_same_shapes(self):
        for tok in TOKENS:
            self.assertNotIn(tok[-12:], terminal_tools.redact_text(f"echo {tok}"))


def who_can_open(path: Path) -> list[str]:
    """Entries of the access list as Windows itself prints them."""
    out = subprocess.run(["icacls", str(path)], capture_output=True, text=True, errors="replace",
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    return [ln.replace(str(path), "").strip() for ln in out.splitlines() if ":(" in ln]


@unittest.skipUnless(os.name == "nt", "permissões do Windows")
class TestPrivateFiles(TempHome):
    def assertPrivate(self, path):
        entries = who_can_open(path)
        self.assertEqual(len(entries), 1, f"{path.name}: {entries}")
        self.assertTrue(entries[0].lower().endswith(f"\\{os.environ['USERNAME'].lower()}:(f)"), entries)

    def test_keys_and_sessions_belong_to_the_owner_alone(self):
        plain = self.home / "comum.txt"
        plain.write_text("x", encoding="utf-8")
        self.assertGreater(len(who_can_open(plain)), 1, "um arquivo comum herda outras permissões")
        st = store.Store(self.home)
        sm = sessions.SessionManager(self.home)
        sm.login_with_key(st, keys.read_keys_file(st.keys_path)["admin"])
        self.assertPrivate(st.keys_path)
        self.assertPrivate(sm.path)
        st.create_identity("ia", preset="web")  # rewritten: still private
        self.assertPrivate(st.keys_path)
        self.assertFalse(list(self.home.glob("*.tmp")))

    def test_backup_copies_are_as_private_as_the_original(self):
        st = store.Store(self.home)
        st.create_identity("ia", preset="web")
        copies = list((self.home / "backups").rglob("chaves.txt"))
        self.assertTrue(copies)
        out = Path(tempfile.mkdtemp(prefix="gh-copia-"))
        self.addCleanup(shutil.rmtree, out, True)
        full = Path(backup_import.create_full_backup(self.home, out)["path"])
        for copy in copies + list(full.rglob("chaves.txt")):
            self.assertPrivate(copy)

    def test_resync_still_works_after_editing_by_hand_and_old_files_are_closed(self):
        st = store.Store(self.home)
        new = keys.new_key()
        # The owner edits the file in place, and a second time with an editor that replaces it.
        st.keys_path.write_text(st.keys_path.read_text(encoding="utf-8").replace(
            keys.read_keys_file(st.keys_path)["admin"], new), encoding="utf-8")
        self.assertTrue(st.verify_admin(new), "a chave trocada à mão vale na hora")
        newer = keys.new_key()
        other = self.home / "editor.txt"
        other.write_text(f"admin={newer}\n", encoding="utf-8")
        os.replace(other, st.keys_path)
        self.assertGreater(len(who_can_open(st.keys_path)), 1)
        again = store.Store(self.home)
        self.assertTrue(again.verify_admin(newer))
        self.assertPrivate(again.keys_path)

    def test_a_disk_without_permissions_does_not_stop_the_app(self):
        self.assertFalse(private_files.protect(self.home / "nao-existe.txt"))
        real = private_files.protect
        private_files.protect = lambda _p: False
        try:
            st = store.Store(self.home)
            self.assertTrue(st.verify_admin(keys.read_keys_file(st.keys_path)["admin"]))
            store.Store(self.home)
        finally:
            private_files.protect = real
        log = (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8")
        self.assertIn("private_file_not_restricted", log)


class TestCrypto(unittest.TestCase):
    def test_small_order_points_are_refused_in_a_and_r(self):
        identity = cs._point_encode(cs._NEUTRAL)
        # Key = R = identity and S = 0 satisfy the equation for ANY message.
        for msg in (b"", b"qualquer mensagem"):
            self.assertFalse(cs.ed25519_verify(identity, msg, identity + bytes(32)))
        seed = hashlib.sha256(b"semente de teste").digest()
        pub, msg = cs.ed25519_public_from_seed(seed), b"atualizacao"
        self.assertTrue(cs.ed25519_verify(pub, msg, cs.ed25519_sign(seed, msg)))
        # R small, A honest: S = k*a satisfies the equation too.
        a = cs._clamp_scalar(hashlib.sha512(seed).digest()[:32])
        k = int.from_bytes(hashlib.sha512(identity + pub + msg).digest(), "little") % cs._L
        forged = identity + (k * a % cs._L).to_bytes(32, "little")
        lhs = cs._point_mul(int.from_bytes(forged[32:], "little"), cs._B)
        self.assertTrue(cs._point_eq(lhs, cs._point_add(cs._NEUTRAL, cs._point_mul(k, cs._point_decode(pub)))),
                        "a equação fecha: só a checagem de ordem recusa")
        self.assertFalse(cs.ed25519_verify(pub, msg, forged))

    def test_new_blobs_start_at_200_thousand_iterations_and_old_ones_still_open(self):
        blob = cs.encrypt_secret_blob(b"segredo", "senha")
        self.assertGreaterEqual(blob["iterations"], 200_000)
        with self.assertRaises(ValueError):
            cs.encrypt_secret_blob(b"segredo", "senha", iterations=199_999)
        salt, nonce = bytes(16), bytes(12)

        def old(iters):
            key = hashlib.pbkdf2_hmac("sha256", b"senha", salt, iters, dklen=32)
            ct, tag = cs.chacha20_poly1305_encrypt(key, nonce, b"antigo", aad=b"gatehouse-backup-v2")
            return {"iterations": iters, "salt_hex": salt.hex(), "nonce_hex": nonce.hex(),
                    "tag_hex": tag.hex(), "ciphertext_hex": ct.hex()}
        self.assertEqual(cs.decrypt_secret_blob(old(10_000), "senha"), b"antigo")
        with self.assertRaises(ValueError):
            cs.decrypt_secret_blob(old(9_999), "senha")


if __name__ == "__main__":
    unittest.main()
