"""Versioned single-file backup & safe restore for Gatehouse.

- Single versioned .ghbackup archive (ZIP) with manifest.json (format_version=2,
  created_at, app_version, includes_secrets, counts summary, SHA-256 of every file).
- Contents: config/identities/policies, sanitized OAuth clients & sessions metadata,
  snapshots index, audit log, UI prefs.
- Secrets (chaves.txt, full oauth.json tokens, full sessions.json): ONLY included when
  the owner provides a password, encrypted with ChaCha20-Poly1305 AEAD + PBKDF2-HMAC-SHA256
  (pure stdlib). Without a password, secrets are excluded and the app explicitly warns.
- Restore: inspects & verifies all hashes + decrypts secrets in memory BEFORE touching
  any live file (wrong password / corrupt / incompatible -> clean refusal, zero partial
  changes). Always creates an automatic pre-restore backup first, requires explicit
  confirmation, and runs a post-restore self-test with automatic rollback on failure.
- Default destination: .gatehouse/backups with retention of the 5 most recent backups.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Callable

from . import __version__, audit, crypto_stdlib, keys, private_files

FORMAT_VERSION = 2
DEFAULT_RETENTION = 5
SECRET_AAD = b"gatehouse-backup-v2"


class BackupError(Exception):
    def __init__(self, code: str, message: str, next_step: str = ""):
        super().__init__(message)
        self.code = code
        self.message = message
        self.next_step = next_step

    def to_dict(self) -> dict:
        return {
            "ok": False,
            "code": self.code,
            "message": self.message,
            "next_step": self.next_step,
        }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


def _build_snapshots_index(home: Path) -> list[dict]:
    snap_dir = home / "snapshots"
    idx_file = snap_dir / "index.json"
    if idx_file.is_file():
        try:
            data = json.loads(idx_file.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return [dict(x) for x in data if isinstance(x, dict)]
        except (OSError, ValueError):
            pass
    if not snap_dir.is_dir():
        return []
    entries = []
    for meta_file in sorted(snap_dir.glob("*.json")):
        if meta_file.name in ("index.json", "restored_index.json"):
            continue
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                entries.append(data)
        except (OSError, ValueError):
            continue
    return entries


def _sanitize_oauth_clients(oauth_path: Path) -> dict:
    """Keep OAuth client metadata without secrets, tokens, or auth codes."""
    if not oauth_path.exists():
        return {"clients": {}}
    try:
        raw = json.loads(oauth_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"clients": {}}
    clean_clients = {}
    for cid, rec in (raw.get("clients") or {}).items():
        if not isinstance(rec, dict):
            continue
        clean_clients[cid] = {
            k: v
            for k, v in rec.items()
            if k not in ("client_secret", "client_secret_hash", "access_token", "refresh_token")
        }
    return {"clients": clean_clients}


def _sanitize_sessions(sessions_path: Path) -> list[dict]:
    """Keep non-secret session metadata (labels, origins, timestamps)."""
    if not sessions_path.exists():
        return []
    try:
        raw = json.loads(sessions_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = raw if isinstance(raw, list) else (raw.get("sessions") if isinstance(raw, dict) else [])
    out = []
    if isinstance(items, dict):
        items = list(items.values())
    for s in items or []:
        if not isinstance(s, dict):
            continue
        out.append({
            "id": s.get("id", ""),
            "label": s.get("label", ""),
            "origin": s.get("origin", ""),
            "created_at": s.get("created_at", 0),
            "last_seen": s.get("last_seen", 0),
        })
    return out


def _enforce_retention(backups_dir: Path, keep: int = DEFAULT_RETENTION, prefix: str = "gatehouse-backup-") -> list[str]:
    if keep <= 0 or not backups_dir.is_dir():
        return []
    files = sorted(
        [p for p in backups_dir.glob(f"{prefix}*.ghbackup") if p.is_file()],
        key=lambda p: (p.stat().st_mtime, p.name),
        reverse=True,
    )
    removed = []
    for old in files[keep:]:
        try:
            old.unlink()
            removed.append(old.name)
        except OSError:
            pass
    return removed


def create_backup(
    home: Path,
    dest_path: Path | None = None,
    *,
    password: str = "",
    retention: int = DEFAULT_RETENTION,
    prefix: str = "gatehouse-backup-",
    audit_file: Path | None = None,
) -> dict:
    """Create a single versioned .ghbackup archive."""
    home = Path(home)
    backups_dir = home / "backups"
    backups_dir.mkdir(parents=True, exist_ok=True)
    aud_file = audit_file or (home / "audit" / "audit.jsonl")

    now_ts = round(time.time(), 3)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    if dest_path is None:
        target = backups_dir / f"{prefix}{stamp}.ghbackup"
        n = 1
        while target.exists():
            target = backups_dir / f"{prefix}{stamp}-{n}.ghbackup"
            n += 1
        use_default_dir = True
    else:
        target = Path(dest_path)
        if target.is_dir():
            target = target / f"{prefix}{stamp}.ghbackup"
        elif target.suffix.lower() != ".ghbackup":
            target = target.with_suffix(".ghbackup")
        target.parent.mkdir(parents=True, exist_ok=True)
        use_default_dir = (target.parent.resolve() == backups_dir.resolve())

    # Collect non-secret payloads
    payloads: dict[str, bytes] = {}
    cfg_path = home / "config.json"
    cfg_data: dict = {}
    if cfg_path.exists():
        cfg_bytes = cfg_path.read_bytes()
        payloads["data/config.json"] = cfg_bytes
        try:
            cfg_data = json.loads(cfg_bytes.decode("utf-8"))
        except ValueError:
            cfg_data = {}
    else:
        payloads["data/config.json"] = json.dumps({"version": 1, "identities": {}}, ensure_ascii=False, indent=2).encode("utf-8")

    oauth_clean = _sanitize_oauth_clients(home / "oauth.json")
    payloads["data/oauth_clients.json"] = json.dumps(oauth_clean, ensure_ascii=False, indent=2).encode("utf-8")

    sess_meta = _sanitize_sessions(home / "sessions.json")
    payloads["data/sessions_meta.json"] = json.dumps({"sessions": sess_meta}, ensure_ascii=False, indent=2).encode("utf-8")

    snaps_idx = _build_snapshots_index(home)
    payloads["data/snapshots_index.json"] = json.dumps({"snapshots": snaps_idx}, ensure_ascii=False, indent=2).encode("utf-8")

    audit_path = home / "audit" / "audit.jsonl"
    audit_bytes = audit_path.read_bytes() if audit_path.exists() else b""
    # Entries written before URL sanitising existed are cleaned on the
    # way into the backup too, so a backup never carries user:password@ or ?token=.
    audit_bytes = audit.sanitize_urls(audit_bytes.decode("utf-8", errors="replace")).encode("utf-8")
    payloads["data/audit/audit.jsonl"] = audit_bytes
    audit_entries = len([ln for ln in audit_bytes.splitlines() if ln.strip()])

    ui_prefs_path = home / "ui_prefs.json"
    if ui_prefs_path.exists():
        payloads["data/ui_prefs.json"] = ui_prefs_path.read_bytes()

    # Include skills/ and skills_state.json in .ghbackup
    skills_dir = home / "skills"
    skills_count = 0
    if skills_dir.is_dir():
        skill_folders: set[str] = set()
        for sp in sorted(skills_dir.rglob("*")):
            if not sp.is_file():
                continue
            rel_s = str(sp.relative_to(skills_dir)).replace("\\", "/")
            if "__pycache__" in rel_s or rel_s.startswith("."):
                continue
            payloads[f"data/skills/{rel_s}"] = sp.read_bytes()
            skill_folders.add(rel_s.split("/", 1)[0])
        skills_count = len(skill_folders)
    sk_state = home / "skills_state.json"
    if sk_state.is_file():
        payloads["data/skills_state.json"] = sk_state.read_bytes()

    # Include sanitized aggregates.json (auth_header excluded; stdio guarded on passwordless restore)
    agg_path = home / "aggregates.json"
    agg_count = 0
    if agg_path.is_file():
        try:
            agg_raw = json.loads(agg_path.read_text(encoding="utf-8"))
            srvs = (agg_raw.get("servers") or {}) if isinstance(agg_raw, dict) else {}
            clean_srvs = {}
            for pfx, srec in srvs.items():
                if isinstance(srec, dict):
                    c = dict(srec)
                    c.pop("auth_header", None)
                    clean_srvs[pfx] = c
            agg_count = len(clean_srvs)
            payloads["data/aggregates.json"] = json.dumps(
                {"version": 2, "servers": clean_srvs}, ensure_ascii=False, indent=2
            ).encode("utf-8")
        except (OSError, ValueError):
            pass

    # Optional encrypted secrets bundle (Item 10)
    includes_secrets = bool(password)
    if includes_secrets:
        secrets_bundle: dict[str, str] = {}
        for rel in ("chaves.txt", "oauth.json", "sessions.json"):
            p = home / rel
            if p.exists() and p.is_file():
                secrets_bundle[rel] = p.read_text(encoding="utf-8")
        plain_secrets = json.dumps(secrets_bundle, ensure_ascii=False).encode("utf-8")
        enc_blob = crypto_stdlib.encrypt_secret_blob(plain_secrets, password, aad=SECRET_AAD)
        payloads["secrets.enc"] = json.dumps(enc_blob, ensure_ascii=False).encode("utf-8")

    identities = cfg_data.get("identities") or {}
    policies_count = sum(
        1 for v in identities.values()
        if isinstance(v, dict) and (v.get("scopes") is not None or v.get("approval") or isinstance(v.get("policy"), dict))
    )
    summary = {
        "identities_count": len(identities),
        "policies_count": policies_count,
        "oauth_clients_count": len(oauth_clean.get("clients") or {}),
        "sessions_count": len(sess_meta),
        "snapshots_count": sum(1 for x in snaps_idx if not x.get("no_undo")),
        "audit_entries_count": audit_entries,
        "skills_count": skills_count,
        "aggregates_count": agg_count,
    }

    hashes = {arc: _sha256_bytes(data) for arc, data in sorted(payloads.items())}
    manifest = {
        "format_version": FORMAT_VERSION,
        "app_version": __version__,
        "created_at": datetime.fromtimestamp(now_ts).strftime("%d/%m/%Y %H:%M"),
        "created_ts": now_ts,
        "includes_secrets": includes_secrets,
        "summary": summary,
        "hashes": hashes,
    }

    tmp_zip = target.with_suffix(".ghbackup.tmp")
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))
            for arc, data in sorted(payloads.items()):
                zf.writestr(arc, data)
        os.replace(tmp_zip, target)
    except Exception as exc:
        tmp_zip.unlink(missing_ok=True)
        raise BackupError(
            "GH-BKP-01",
            "Não foi possível gravar o arquivo de backup.",
            "Verifique se há espaço em disco e permissão na pasta escolhida.",
        ) from exc

    pruned: list[str] = []
    if use_default_dir:
        pruned = _enforce_retention(backups_dir, keep=retention, prefix=prefix)

    audit.record(
        "backup_created",
        who="owner",
        file=aud_file,
        path=str(target),
        includes_secrets=includes_secrets,
        identities=summary["identities_count"],
        audit_entries=summary["audit_entries_count"],
    )

    return {
        "ok": True,
        "path": str(target),
        "name": target.name,
        "size": target.stat().st_size,
        "includes_secrets": includes_secrets,
        "notice": (
            "Backup criado com chaves e conexões protegidas pela sua senha."
            if includes_secrets
            else "Backup criado sem chaves nem conexões salvas — ao restaurar, você precisará reconectar as IAs."
        ),
        "manifest": manifest,
        "pruned": pruned,
    }


def inspect_backup(archive_path: Path) -> dict:
    """Validate a .ghbackup archive (format + all SHA-256 hashes) without touching live data."""
    p = Path(archive_path)
    if not p.exists() or not p.is_file():
        raise BackupError(
            "GH-BKP-02",
            "O arquivo de backup escolhido não foi encontrado.",
            "Escolha outro arquivo de backup e tente novamente.",
        )
    try:
        zf = zipfile.ZipFile(p, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise BackupError(
            "GH-BKP-02",
            "O arquivo escolhido está corrompido ou não é um backup válido do Gatehouse.",
            "Escolha outro arquivo de backup. Nenhum dado atual foi alterado.",
        ) from exc

    with zf:
        names = zf.namelist()
        # Reject any zip-slip / unsafe path
        for nm in names:
            if nm.startswith("/") or nm.startswith("\\") or ".." in Path(nm).parts:
                raise BackupError(
                    "GH-BKP-02",
                    "O arquivo de backup contém caminhos inválidos e foi recusado por segurança.",
                    "Use apenas backups gerados pelo próprio Gatehouse.",
                )
        if "manifest.json" not in names:
            raise BackupError(
                "GH-BKP-02",
                "O arquivo não contém o registro interno do backup.",
                "Escolha um arquivo .ghbackup válido. Seus dados atuais continuam intactos.",
            )
        try:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        except (ValueError, UnicodeDecodeError, zipfile.BadZipFile) as exc:
            raise BackupError(
                "GH-BKP-02",
                "Não foi possível ler os dados internos deste backup (arquivo danificado).",
                "Escolha outro arquivo de backup. Seus dados atuais continuam intactos.",
            ) from exc

        if not isinstance(manifest, dict):
            raise BackupError("GH-BKP-02", "Estrutura de backup inválida.", "Escolha outro arquivo de backup.")

        fmt = manifest.get("format_version")
        if fmt != FORMAT_VERSION:
            raise BackupError(
                "GH-BKP-03",
                f"Este backup usa uma versão incompatível (formato {fmt}).",
                "Atualize o Gatehouse ou escolha um backup compatível. Nada foi alterado.",
            )

        hashes = manifest.get("hashes")
        if not isinstance(hashes, dict) or "data/config.json" not in hashes:
            raise BackupError(
                "GH-BKP-02",
                "Backup incompleto: faltam informações essenciais de configuração.",
                "Escolha outro arquivo de backup. Nada foi alterado.",
            )

        # Verify every listed file's SHA-256
        for arc, expected_sha in hashes.items():
            if arc not in names:
                raise BackupError(
                    "GH-BKP-02",
                    "O backup está incompleto ou corrompido (arquivo interno ausente).",
                    "Escolha outro arquivo de backup. Nada foi alterado.",
                )
            try:
                raw = zf.read(arc)
            except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                raise BackupError(
                    "GH-BKP-02",
                    "Erro ao ler conteúdo interno do backup (arquivo corrompido).",
                    "Escolha outro arquivo de backup. Nada foi alterado.",
                ) from exc
            if _sha256_bytes(raw) != str(expected_sha).lower():
                raise BackupError(
                    "GH-BKP-02",
                    "Este arquivo de backup foi alterado ou corrompido e não pode ser restaurado.",
                    "Escolha outro arquivo de backup. Seus dados atuais continuam intactos.",
                )

        inc_sec = bool(manifest.get("includes_secrets"))
        if inc_sec and "secrets.enc" not in hashes:
            raise BackupError(
                "GH-BKP-02",
                "O backup indica chaves protegidas, mas o cofre está ausente.",
                "Escolha outro arquivo de backup. Nada foi alterado.",
            )

        summary = manifest.get("summary") or {}
        return {
            "ok": True,
            "path": str(p),
            "name": p.name,
            "size": p.stat().st_size,
            "format_version": fmt,
            "app_version": manifest.get("app_version", ""),
            "created_at": manifest.get("created_at", ""),
            "created_ts": manifest.get("created_ts", 0),
            "includes_secrets": inc_sec,
            "summary": summary,
        }


def _apply_extracted(
    home: Path,
    extracted: dict[str, bytes],
    decrypted_secrets: dict[str, str] | None,
) -> None:
    """Write verified backup contents into home atomically."""
    home.mkdir(parents=True, exist_ok=True)
    (home / "audit").mkdir(parents=True, exist_ok=True)
    (home / "snapshots").mkdir(parents=True, exist_ok=True)

    # 1. config.json
    cfg_tmp = home / "config.json.restore.tmp"
    cfg_tmp.write_bytes(extracted["data/config.json"])
    os.replace(cfg_tmp, home / "config.json")

    # 2. Audit log
    if "data/audit/audit.jsonl" in extracted:
        aud_tmp = home / "audit" / "audit.jsonl.restore.tmp"
        aud_tmp.write_bytes(extracted["data/audit/audit.jsonl"])
        os.replace(aud_tmp, home / "audit" / "audit.jsonl")

    # 3. Snapshots index (preserve index.json format used by SnapshotManager)
    if "data/snapshots_index.json" in extracted:
        try:
            snaps_obj = json.loads(extracted["data/snapshots_index.json"].decode("utf-8"))
            snaps_list = snaps_obj.get("snapshots") if isinstance(snaps_obj, dict) else snaps_obj
            if isinstance(snaps_list, list):
                idx_tmp = home / "snapshots" / "index.json.restore.tmp"
                idx_tmp.write_text(json.dumps(snaps_list, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(idx_tmp, home / "snapshots" / "index.json")
        except (OSError, ValueError):
            pass

    # 5. UI prefs
    if "data/ui_prefs.json" in extracted:
        up_tmp = home / "ui_prefs.json.restore.tmp"
        up_tmp.write_bytes(extracted["data/ui_prefs.json"])
        os.replace(up_tmp, home / "ui_prefs.json")

    # 5b. Skills & skills_state.json (Item 18)
    skill_arcs = [arc for arc in extracted if arc.startswith("data/skills/")]
    if skill_arcs:
        sk_root = home / "skills"
        sk_root.mkdir(parents=True, exist_ok=True)
        for arc in skill_arcs:
            rel_part = arc[len("data/skills/"):]
            if not rel_part or ".." in Path(rel_part).parts:
                continue
            dst_f = (sk_root / rel_part).resolve()
            try:
                dst_f.relative_to(sk_root.resolve())
            except ValueError:
                continue
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            dst_f.write_bytes(extracted[arc])
    if "data/skills_state.json" in extracted:
        sk_tmp = home / "skills_state.json.restore.tmp"
        sk_tmp.write_bytes(extracted["data/skills_state.json"])
        os.replace(sk_tmp, home / "skills_state.json")

    # 5c. Aggregates (A4: imported stdio definitions require password to reactivate automatically)
    if "data/aggregates.json" in extracted:
        try:
            agg_obj = json.loads(extracted["data/aggregates.json"].decode("utf-8"))
            if isinstance(agg_obj, dict) and isinstance(agg_obj.get("servers"), dict):
                if decrypted_secrets is None:
                    for srec in agg_obj["servers"].values():
                        if isinstance(srec, dict) and srec.get("transport") == "stdio":
                            srec["enabled"] = False
                            srec["pending_password_reactivation"] = True
                ag_tmp = home / "aggregates.json.restore.tmp"
                ag_tmp.write_text(json.dumps(agg_obj, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(ag_tmp, home / "aggregates.json")
        except (OSError, ValueError):
            pass

    # 6. Secrets (only when decrypted) OR sanitized OAuth clients
    if decrypted_secrets is not None:
        for rel in ("chaves.txt", "oauth.json", "sessions.json"):
            if rel in decrypted_secrets:
                dest = home / rel
                stmp = home / f"{rel}.restore.tmp"
                stmp.touch()
                if rel in private_files.NAMES:
                    private_files.protect(stmp)
                stmp.write_text(decrypted_secrets[rel], encoding="utf-8")
                os.replace(stmp, dest)
    else:
        # Ensure current admin key remains valid with restored config if keys.txt already exists
        cur_keys = keys.read_keys_file(home / "chaves.txt")
        if "admin" in cur_keys:
            try:
                cfg = json.loads((home / "config.json").read_text(encoding="utf-8"))
                cfg.setdefault("admin", {})["key_hash"] = keys.hash_key(cur_keys["admin"])
                ct = home / "config.json.admin.tmp"
                ct.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(ct, home / "config.json")
            except (OSError, ValueError):
                pass
        # Restore sanitized OAuth clients (without secret tokens) if no live oauth.json exists
        if "data/oauth_clients.json" in extracted and not (home / "oauth.json").exists():
            otmp = home / "oauth.json.restore.tmp"
            otmp.write_bytes(extracted["data/oauth_clients.json"])
            os.replace(otmp, home / "oauth.json")


def _structural_selftest(home: Path) -> bool:
    """Verify restored files parse cleanly."""
    try:
        cfg = json.loads((home / "config.json").read_text(encoding="utf-8"))
        if not isinstance(cfg, dict) or not isinstance(cfg.get("identities"), dict):
            return False
        return True
    except Exception:
        return False


def restore_backup(
    archive_path: Path,
    home: Path,
    *,
    confirmed: bool = False,
    password: str = "",
    selftest_fn: Callable[[], bool] | None = None,
    reload_fn: Callable[[], None] | None = None,
) -> dict:
    """Inspect, verify, auto-backup current state, restore, and self-test (rollback on failure)."""
    if not confirmed:
        raise BackupError(
            "GH-BKP-05",
            "A restauração precisa da sua confirmação antes de substituir os dados atuais.",
            "Revise o conteúdo do backup e confirme para continuar.",
        )

    info = inspect_backup(archive_path)
    p = Path(archive_path)
    home = Path(home)

    # Extract & decrypt everything into memory BEFORE touching live home
    extracted: dict[str, bytes] = {}
    decrypted_secrets: dict[str, str] | None = None
    with zipfile.ZipFile(p, "r") as zf:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        for arc in (manifest.get("hashes") or {}).keys():
            extracted[arc] = zf.read(arc)

    if info["includes_secrets"]:
        if not password:
            raise BackupError(
                "GH-BKP-04",
                "Este backup contém chaves e conexões protegidas por senha.",
                "Informe a senha escolhida na criação do backup e tente novamente. Nada foi alterado.",
            )
        try:
            enc_blob = json.loads(extracted["secrets.enc"].decode("utf-8"))
            plain = crypto_stdlib.decrypt_secret_blob(enc_blob, password, aad=SECRET_AAD)
            sec_obj = json.loads(plain.decode("utf-8"))
            if not isinstance(sec_obj, dict):
                raise ValueError("invalid_secrets_payload")
            decrypted_secrets = {str(k): str(v) for k, v in sec_obj.items()}
        except Exception as exc:
            raise BackupError(
                "GH-BKP-04",
                "A senha informada não abre este backup.",
                "Confira a senha e tente novamente. Nenhum dado atual foi alterado.",
            ) from exc

    # Automatic pre-restore backup of current state (only if home has existing config)
    pre_backup_path = ""
    if (home / "config.json").exists():
        # Include current live state so we can roll back cleanly if post-restore self-test fails
        pre_pw = f"pre-{os.getpid()}-{time.time_ns()}"
        pre_res = create_backup(
            home,
            password=pre_pw,
            retention=DEFAULT_RETENTION,
            prefix="pre-restore-",
            audit_file=home / "audit" / "audit.jsonl",
        )
        pre_backup_path = pre_res["path"]
    else:
        pre_pw = ""

    # Apply restored contents
    _apply_extracted(home, extracted, decrypted_secrets)
    if reload_fn is not None:
        try:
            reload_fn()
        except Exception:
            pass

    # Post-restore self-test
    ok_struct = _structural_selftest(home)
    ok_custom = True
    if ok_struct and selftest_fn is not None:
        try:
            ok_custom = bool(selftest_fn())
        except Exception:
            ok_custom = False

    if not (ok_struct and ok_custom):
        # Roll back automatically from pre-restore backup
        if pre_backup_path and Path(pre_backup_path).exists():
            try:
                restore_backup(
                    Path(pre_backup_path),
                    home,
                    confirmed=True,
                    password=pre_pw,
                    selftest_fn=None,
                    reload_fn=reload_fn,
                )
            except Exception:
                pass
        raise BackupError(
            "GH-BKP-06",
            "Os dados restaurados não passaram na verificação de saúde e voltamos ao estado anterior.",
            "Escolha outro backup ou verifique a instalação.",
        )

    audit.record(
        "backup_restored",
        who="owner",
        file=home / "audit" / "audit.jsonl",
        source=str(p),
        includes_secrets=info["includes_secrets"],
        pre_backup=pre_backup_path,
        identities=info["summary"].get("identities_count", 0),
    )
    return {
        "ok": True,
        "restored": True,
        "source": str(p),
        "pre_backup_path": pre_backup_path,
        "includes_secrets": info["includes_secrets"],
        "summary": info["summary"],
        "selftest_ok": True,
        "message": (
            "Backup restaurado e verificado com sucesso."
            if info["includes_secrets"]
            else "Backup restaurado e verificado. Como ele foi salvo sem senha, reconecte suas IAs para voltar a usá-las."
        ),
    }


def list_backups(home: Path) -> list[dict]:
    """List .ghbackup files stored in .gatehouse/backups (newest first)."""
    bdir = Path(home) / "backups"
    if not bdir.is_dir():
        return []
    out = []
    for p in sorted(bdir.glob("*.ghbackup"), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.name.startswith("pre-restore-"):
            continue
        try:
            info = inspect_backup(p)
            out.append(info)
        except BackupError:
            continue
    return out
