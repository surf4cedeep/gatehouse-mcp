"""Named regression & acceptance tests:
- Parte A: Signed updater (Ed25519 signature, SHA-256 hash, downgrade ignored,
  explicit confirmation, GitHub Releases config URL, local test server,
  auto-backup, first-boot self-test & automatic rollback).
- Parte B: Versioned single-file backup & safe restore (round-trip identities/
  policies/audit, encrypted secrets with password, clean refusal on wrong
  password / corrupt / incompatible, retention of 5 most recent, pre-restore
  automatic backup).
- Parte C: UI controls in Settings ("Atualização e backup"), subtle Home banner
  only when update available, plain language (no manifest/rollback/hash jargon),
  Premium shown only as "Em breve", nothing starts alone.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import secrets
import shutil
import socketserver
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from gatehouse import (
    __version__,
    audit,
    backup_archive,
    crypto_stdlib,
    keys,
    mcp_server,
    oauth,
    sessions,
    store,
    updater,
    web_api,
)

ROOT = Path(__file__).resolve().parent.parent


class _LocalReleaseServer:
    """Minimal local HTTP server serving GitHub-Releases-compatible manifest & binary."""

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
        self.port = self._srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._th.start()

    def set_json(self, path: str, obj: dict):
        self.routes[path] = (200, json.dumps(obj).encode("utf-8"), "application/json")

    def set_bytes(self, path: str, data: bytes):
        self.routes[path] = (200, data, "application/octet-stream")

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()


class TestCryptoAndUpdater(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="gh-upd-"))
        self.srv = _LocalReleaseServer()
        self.seed = secrets.token_bytes(32)
        self.pub_hex = crypto_stdlib.ed25519_public_from_seed(self.seed).hex()

    def tearDown(self):
        self.srv.stop()
        shutil.rmtree(self.td, ignore_errors=True)

    def test_crypto_rfc8032_ed25519_and_rfc8439_chacha20_poly1305(self):
        # RFC 8032 Test Vector 1
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pub = crypto_stdlib.ed25519_public_from_seed(seed)
        sig = crypto_stdlib.ed25519_sign(seed, b"")
        self.assertEqual(pub.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.assertEqual(
            sig.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        self.assertTrue(crypto_stdlib.ed25519_verify(pub, b"", sig))
        self.assertFalse(crypto_stdlib.ed25519_verify(pub, b"tampered", sig))

        # RFC 8439 Section 2.8.2 AEAD vector
        k = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        n = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        ct, tag = crypto_stdlib.chacha20_poly1305_encrypt(k, n, pt, aad)
        self.assertEqual(tag.hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(crypto_stdlib.chacha20_poly1305_decrypt(k, n, ct, tag, aad), pt)

    def test_updater_config_url_switch_and_no_private_key_in_repo(self):
        upd_core = updater.Updater(self.td, profile="core")
        self.assertIn("github.com", upd_core.get_manifest_url())
        self.assertIn("releases/latest/download/gatehouse-manifest.json", upd_core.get_manifest_url())
        # Switching URL is purely configuration
        cfg_url = self.srv.base + "/gatehouse-manifest.json"
        self.assertEqual(upd_core.get_manifest_url({"updater": {"manifest_url": cfg_url}}), cfg_url)
        # Private key must never appear in updater.py
        src = (ROOT / "gatehouse" / "updater.py").read_text(encoding="utf-8")
        self.assertIn("EMBEDDED_PUBLIC_KEY_HEX", src)
        self.assertNotIn("PRIVATE_KEY", src)

    def test_updater_rejects_invalid_and_missing_signature(self):
        pkg = b"GH-NEW-BINARY-0.3.0"
        sha = hashlib.sha256(pkg).hexdigest()
        self.srv.set_bytes("/pkg.exe", pkg)

        # Missing signature
        self.srv.set_json("/manifest.json", {
            "format": 1, "version": "0.3.0", "url": self.srv.base + "/pkg.exe",
            "sha256": sha, "size": len(pkg), "signature": "",
        })
        upd = updater.Updater(self.td, current_version="0.2.0",
                              manifest_url=self.srv.base + "/manifest.json",
                              public_key_hex=self.pub_hex)
        with self.assertRaises(updater.UpdaterError) as ctx:
            upd.check()
        self.assertEqual(ctx.exception.code, "GH-UPD-02")
        self.assertTrue(ctx.exception.next_step)

        # Wrong key signature
        wrong_seed = secrets.token_bytes(32)
        bad_man = updater.sign_manifest(
            wrong_seed, version="0.3.0", url=self.srv.base + "/pkg.exe", sha256_hex=sha, size=len(pkg)
        )
        self.srv.set_json("/manifest.json", bad_man)
        with self.assertRaises(updater.UpdaterError) as ctx2:
            upd.check()
        self.assertEqual(ctx2.exception.code, "GH-UPD-02")

    def test_updater_rejects_mismatched_hash(self):
        pkg_real = b"GH-LEGIT-BINARY-0.3.0"
        pkg_corrupt = b"GH-CORRUPT-BINARY-XXX"
        sha_real = hashlib.sha256(pkg_real).hexdigest()
        man = updater.sign_manifest(
            self.seed, version="0.3.0", url=self.srv.base + "/pkg.exe",
            sha256_hex=sha_real, size=len(pkg_real), notes="Correções",
        )
        self.srv.set_json("/manifest.json", man)
        self.srv.set_bytes("/pkg.exe", pkg_corrupt)

        upd = updater.Updater(self.td, current_version="0.2.0",
                              manifest_url=self.srv.base + "/manifest.json",
                              public_key_hex=self.pub_hex)
        st = upd.check()
        self.assertTrue(st["update_available"])

        target = self.td / "Gatehouse.exe"
        target.write_bytes(b"OLD-0.2.0")
        with self.assertRaises(updater.UpdaterError) as ctx:
            upd.download_and_stage(confirmed=True, target_exe=target)
        self.assertEqual(ctx.exception.code, "GH-UPD-03")
        self.assertEqual(target.read_bytes(), b"OLD-0.2.0")
        self.assertFalse((self.td / "updates" / "Gatehouse-0.3.0.exe").exists())

    def test_updater_ignores_downgrade_and_requires_confirmation(self):
        pkg = b"GH-OLD-0.1.9"
        sha = hashlib.sha256(pkg).hexdigest()
        old_man = updater.sign_manifest(
            self.seed, version="0.1.9", url=self.srv.base + "/old.exe", sha256_hex=sha, size=len(pkg)
        )
        self.srv.set_json("/manifest.json", old_man)
        upd = updater.Updater(self.td, current_version="0.2.0",
                              manifest_url=self.srv.base + "/manifest.json",
                              public_key_hex=self.pub_hex)
        st = upd.check()
        self.assertFalse(st["update_available"])
        self.assertTrue(st.get("downgrade_ignored"))

        # Even for valid newer version, never applies without owner confirmation
        new_pkg = b"GH-NEW-0.3.0"
        new_sha = hashlib.sha256(new_pkg).hexdigest()
        self.srv.set_bytes("/new.exe", new_pkg)
        self.srv.set_json("/manifest.json", updater.sign_manifest(
            self.seed, version="0.3.0", url=self.srv.base + "/new.exe", sha256_hex=new_sha, size=len(new_pkg)
        ))
        upd.check()
        with self.assertRaises(updater.UpdaterError) as ctx:
            upd.download_and_stage(confirmed=False)
        self.assertEqual(ctx.exception.code, "GH-UPD-05")

    def test_updater_full_flow_auto_backup_and_automatic_rollback(self):
        old_bin = b"OLD-GATEHOUSE-0.2.0-EXE"
        new_bin = b"NEW-GATEHOUSE-0.3.0-EXE"
        sha_new = hashlib.sha256(new_bin).hexdigest()
        self.srv.set_bytes("/new.exe", new_bin)
        self.srv.set_json("/manifest.json", updater.sign_manifest(
            self.seed, version="0.3.0", url=self.srv.base + "/new.exe",
            sha256_hex=sha_new, size=len(new_bin), notes="Melhorias de estabilidade",
        ))
        target = self.td / "Gatehouse.exe"
        target.write_bytes(old_bin)

        upd = updater.Updater(self.td, current_version="0.2.0",
                              manifest_url=self.srv.base + "/manifest.json",
                              public_key_hex=self.pub_hex)
        st = upd.check()
        self.assertTrue(st["update_available"])
        self.assertEqual(st["latest_version"], "0.3.0")

        # Stage with explicit confirmation
        staged = upd.download_and_stage(confirmed=True, target_exe=target)
        self.assertTrue(staged["staged"])
        self.assertTrue(Path(staged["backup_exe"]).exists())

        # 1) Failed first-boot self-test -> automatic rollback + clear notice
        rb = upd.apply_staged(health_check_fn=lambda: False)
        self.assertFalse(rb["ok"])
        self.assertTrue(rb["rolled_back"])
        self.assertEqual(rb["code"], "GH-UPD-06")
        self.assertEqual(target.read_bytes(), old_bin)
        self.assertIn("versão 0.2.0", upd.status()["last_rollback_notice"])

        # 2) Passing first-boot self-test -> applied cleanly (re-check after rollback)
        upd.check()
        upd.download_and_stage(confirmed=True, target_exe=target)
        ok = upd.apply_staged(health_check_fn=lambda: True)
        self.assertTrue(ok["ok"])
        self.assertFalse(ok["rolled_back"])
        self.assertEqual(target.read_bytes(), new_bin)
        self.assertEqual(upd.status()["last_rollback_notice"], "")


class TestBackupAndRestore(unittest.TestCase):
    def setUp(self):
        self.src_home = Path(tempfile.mkdtemp(prefix="gh-bkp-src-"))
        self.dst_home = Path(tempfile.mkdtemp(prefix="gh-bkp-dst-"))
        self.ext_dir = Path(tempfile.mkdtemp(prefix="gh-bkp-ext-"))

    def tearDown(self):
        for d in (self.src_home, self.dst_home, self.ext_dir):
            shutil.rmtree(d, ignore_errors=True)

    def _populate_rich_home(self, home: Path) -> dict:
        ws = home / "workspace"
        ws.mkdir(parents=True, exist_ok=True)
        (ws / "projeto.txt").write_text("conteudo-original\n", encoding="utf-8")
        st = store.Store(home)
        st.set_root(str(ws))
        _, key_local = st.create_identity("agente-local", preset="dev", kind="key", label="Agente Local")
        st.create_identity("web-claude", preset="web", kind="oauth", label="Claude")
        st.update_identity("web-claude", allow_outside_root=True, budget_tokens_per_hour=50000, budget_mode="soft_block")
        oa = oauth.OAuthServer(st)
        oa.register_client({
            "client_name": "Claude Web",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            "token_endpoint_auth_method": "none",
        }, manual=False)
        sm = sessions.SessionManager(home)
        sm.issue_onetime_token(label="Painel Principal")
        disp = mcp_server.MCPDispatcher(st)
        disp.files.snapshots.take(ws / "projeto.txt", who="web-claude", action="edit_file")
        return {"key_local": key_local}

    def test_backup_round_trip_no_secrets_and_item_by_item_verification(self):
        meta = self._populate_rich_home(self.src_home)
        res = backup_archive.create_backup(self.src_home, password="")
        self.assertTrue(res["ok"])
        self.assertFalse(res["includes_secrets"])
        self.assertIn("sem chaves", res["notice"].lower())

        # Verify zero secrets leaked inside archive
        with zipfile.ZipFile(res["path"], "r") as zf:
            self.assertNotIn("secrets.enc", zf.namelist())
            self.assertNotIn("chaves.txt", zf.namelist())
            blob_all = b"".join(zf.read(n) for n in zf.namelist())
            self.assertNotIn(meta["key_local"].encode("utf-8"), blob_all)

        # Inspect before restore
        insp = backup_archive.inspect_backup(Path(res["path"]))
        self.assertEqual(insp["summary"]["identities_count"], 2)
        self.assertGreaterEqual(insp["summary"]["audit_entries_count"], 3)
        self.assertEqual(insp["summary"]["snapshots_count"], 1)

        # Restore into completely fresh profile
        rest = backup_archive.restore_backup(Path(res["path"]), self.dst_home, confirmed=True)
        self.assertTrue(rest["ok"])
        self.assertTrue(rest["selftest_ok"])

        # Verify identities, policies and audit item by item
        src_st = store.Store(self.src_home)
        dst_st = store.Store(self.dst_home)
        self.assertEqual(set(dst_st.identities().keys()), set(src_st.identities().keys()))
        self.assertTrue(dst_st.identities()["web-claude"]["allow_outside_root"])
        self.assertEqual(dst_st.identities()["web-claude"]["budget_tokens_per_hour"], 50000)
        self.assertEqual(dst_st.identities()["web-claude"]["budget_mode"], "soft_block")

        src_aud = audit.read_all(self.src_home / "audit" / "audit.jsonl")
        dst_aud = audit.read_all(self.dst_home / "audit" / "audit.jsonl")
        # dst_aud has all src entries captured at backup time + backup_restored
        self.assertGreaterEqual(len(dst_aud), len(src_aud))
        self.assertTrue(any(e["event"] == "backup_restored" for e in dst_aud))

    def test_backup_with_password_wrong_password_refuses_cleanly_without_partial_restore(self):
        meta = self._populate_rich_home(self.src_home)
        dest_file = self.ext_dir / "meu-backup.ghbackup"
        res = backup_archive.create_backup(self.src_home, dest_path=dest_file, password="SenhaForte!2026")
        self.assertTrue(res["includes_secrets"])

        # Raw key must NOT appear in plaintext anywhere inside archive
        with zipfile.ZipFile(dest_file, "r") as zf:
            self.assertIn("secrets.enc", zf.namelist())
            raw_all = b"".join(zf.read(n) for n in zf.namelist())
            self.assertNotIn(meta["key_local"].encode("utf-8"), raw_all)

        # Prepare live dst_home with existing distinct identity to prove zero partial mutation
        dst_st_before = store.Store(self.dst_home)
        dst_st_before.create_identity("sentinel-keep", preset="leitura", kind="key", label="Sentinel")

        # Wrong password -> clean refusal GH-BKP-04, sentinel-keep intact, web-claude NOT written
        with self.assertRaises(backup_archive.BackupError) as ctx:
            backup_archive.restore_backup(dest_file, self.dst_home, confirmed=True, password="SenhaErrada")
        self.assertEqual(ctx.exception.code, "GH-BKP-04")
        dst_after_fail = store.Store(self.dst_home)
        self.assertIn("sentinel-keep", dst_after_fail.identities())
        self.assertNotIn("web-claude", dst_after_fail.identities())

        # Correct password -> pre-restore backup created + secrets restored and working
        ok = backup_archive.restore_backup(dest_file, self.dst_home, confirmed=True, password="SenhaForte!2026")
        self.assertTrue(ok["ok"])
        self.assertTrue(Path(ok["pre_backup_path"]).exists())
        dst_ok = store.Store(self.dst_home)
        self.assertEqual(dst_ok.authenticate(meta["key_local"]), "agente-local")

    def test_backup_corrupted_and_incompatible_refused_with_state_intact(self):
        self._populate_rich_home(self.src_home)
        bkp = backup_archive.create_backup(self.src_home)
        dst_st = store.Store(self.dst_home)
        dst_st.create_identity("keep-me", preset="leitura", kind="key")

        # 1) Corrupted / non-ZIP file
        bad_zip = self.ext_dir / "corrupt.ghbackup"
        bad_zip.write_bytes(b"not a zip at all 123456")
        with self.assertRaises(backup_archive.BackupError) as ctx1:
            backup_archive.restore_backup(bad_zip, self.dst_home, confirmed=True)
        self.assertEqual(ctx1.exception.code, "GH-BKP-02")

        # 2) Tampered internal file (hash mismatch)
        tampered = self.ext_dir / "tampered.ghbackup"
        with zipfile.ZipFile(bkp["path"], "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
            for nm in zin.namelist():
                data = zin.read(nm)
                if nm == "data/config.json":
                    data = data + b"\n"
                zout.writestr(nm, data)
        with self.assertRaises(backup_archive.BackupError) as ctx2:
            backup_archive.restore_backup(tampered, self.dst_home, confirmed=True)
        self.assertEqual(ctx2.exception.code, "GH-BKP-02")

        # 3) Incompatible format version
        incompat = self.ext_dir / "v99.ghbackup"
        with zipfile.ZipFile(bkp["path"], "r") as zin, zipfile.ZipFile(incompat, "w") as zout:
            for nm in zin.namelist():
                data = zin.read(nm)
                if nm == "manifest.json":
                    m = json.loads(data.decode("utf-8"))
                    m["format_version"] = 99
                    data = json.dumps(m).encode("utf-8")
                zout.writestr(nm, data)
        with self.assertRaises(backup_archive.BackupError) as ctx3:
            backup_archive.restore_backup(incompat, self.dst_home, confirmed=True)
        self.assertEqual(ctx3.exception.code, "GH-BKP-03")

        # Live home remained 100% untouched
        self.assertIn("keep-me", store.Store(self.dst_home).identities())

    def test_backup_retention_keeps_five_most_recent(self):
        self._populate_rich_home(self.src_home)
        for _ in range(7):
            backup_archive.create_backup(self.src_home)
        bdir = self.src_home / "backups"
        kept = list(bdir.glob("gatehouse-backup-*.ghbackup"))
        self.assertEqual(len(kept), 5)


class TestApiUiAndInvariants(unittest.TestCase):
    def test_http_api_updater_backup_and_ui_part_c(self):
        td = Path(tempfile.mkdtemp(prefix="gh-api-"))
        rel_srv = _LocalReleaseServer()
        try:
            seed = secrets.token_bytes(32)
            pub = crypto_stdlib.ed25519_public_from_seed(seed).hex()
            pkg = b"GH-1.1.0-PACKAGE"
            rel_srv.set_bytes("/g.exe", pkg)
            rel_srv.set_json("/manifest.json", updater.sign_manifest(
                seed, version="1.1.0", url=rel_srv.base + "/g.exe",
                sha256_hex=hashlib.sha256(pkg).hexdigest(), size=len(pkg), notes="Nova versão",
            ))

            st = store.Store(td)
            st.create_identity("web-claude", preset="web", kind="oauth", label="Claude")
            oa = oauth.OAuthServer(st)
            sm = sessions.SessionManager(td)
            disp = mcp_server.MCPDispatcher(st)
            router = web_api.WebAppRouter(st, sm, disp, oa=oa)
            router.updater = updater.Updater(
                td, current_version=__version__,
                manifest_url=rel_srv.base + "/manifest.json",
                public_key_hex=pub,
                audit_file=td / "audit" / "audit.jsonl",
            )
            srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router, oauth_server=oa)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            _, raw_sess = sm._create_session(label="test", origin="local")
            hdrs = {"Cookie": f"gh_session={raw_sess}", "Content-Type": "application/json", "Origin": base}

            def call(method: str, path: str, body=None):
                req = urllib.request.Request(
                    base + path,
                    data=json.dumps(body).encode("utf-8") if body is not None else None,
                    headers=hdrs,
                    method=method,
                )
                with urllib.request.urlopen(req, timeout=8) as r:
                    return r.status, json.loads(r.read().decode("utf-8"))

            try:
                sc, st_d = call("GET", "/api/state")
                self.assertEqual(sc, 200)
                self.assertIn("updates", st_d)
                self.assertEqual(st_d["premium_status"], "em breve")

                sc, chk = call("POST", "/api/updates/check", {})
                self.assertEqual(sc, 200)
                self.assertTrue(chk["update_available"])
                self.assertEqual(chk["latest_version"], "1.1.0")

                sc, cr = call("POST", "/api/backups/create", {"password": ""})
                self.assertEqual(sc, 200)
                self.assertTrue(cr["ok"])

                sc, bl = call("GET", "/api/backups")
                self.assertEqual(sc, 200)
                self.assertEqual(len(bl["backups"]), 1)

                sc, ins = call("POST", "/api/backups/inspect", {"path": cr["path"]})
                self.assertEqual(sc, 200)
                self.assertEqual(ins["summary"]["identities_count"], 1)

                sc, rst = call("POST", "/api/backups/restore", {"path": cr["path"], "confirmed": True})
                self.assertEqual(sc, 200)
                self.assertTrue(rst["restored"])
            finally:
                srv.stop()

            # Part C UI checks: plain language, no jargon visible, Premium = Em breve
            js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
            self.assertIn("Atualização e backup", js)
            self.assertIn("Verificar atualizações", js)
            self.assertIn("Criar backup", js)
            self.assertIn("Restaurar backup", js)
            self.assertIn('openSec("Gatehouse Premium", "Em breve"', js)
            self.assertIn("upd-banner", js)
            # No jargon terms in user-facing UI strings
            for jargon in ("manifest", "rollback", "sha256"):
                self.assertNotIn(f'"{jargon}', js.lower())

            # Nothing starts alone: zero autostart/scheduled task APIs in updater or backup
            for mod in ("updater.py", "backup_archive.py"):
                code = (ROOT / "gatehouse" / mod).read_text(encoding="utf-8").lower()
                for forbidden in ("schtasks", "runonce", "currentversion\\run", "sc create", "startup"):
                    self.assertNotIn(forbidden, code)
        finally:
            rel_srv.stop()
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
