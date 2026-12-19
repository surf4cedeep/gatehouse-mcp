"""Idempotent import from previous installs/backups + full backup with manifest
and executable restore guide."""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
import time
from datetime import datetime
from pathlib import Path

from . import __version__, audit, keys, oauth, private_files, store


def _sha256_or_none(path: Path) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def detect_previous_installs(search_dirs: list[Path] | None = None) -> list[dict]:
    """Scan search_dirs for backup-gatehouse-* folders (read-only)."""
    dirs = search_dirs if search_dirs is not None else [Path.home(), Path.home() / "Downloads"]
    found = []
    seen = set()
    for base in dirs:
        if not base or not base.exists() or not base.is_dir():
            continue
        for cand in sorted(base.glob("backup-gatehouse-*"), reverse=True):
            if not cand.is_dir() or str(cand.resolve()) in seen:
                continue
            cfg_p = cand / "config.json"
            if not cfg_p.exists():
                continue
            seen.add(str(cand.resolve()))
            try:
                cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
            except ValueError:
                continue
            n_ais = len(cfg.get("identities") or {})
            oa_p = cand / "oauth.json"
            n_oa = 0
            if oa_p.exists():
                try:
                    n_oa = len((json.loads(oa_p.read_text(encoding="utf-8")).get("clients") or {}))
                except ValueError:
                    pass
            mtime = cfg_p.stat().st_mtime
            dt_str = datetime.fromtimestamp(mtime).strftime("%d/%m/%Y")
            label = f"{n_ais} IA" if n_ais == 1 else f"{n_ais} IAs"
            found.append({
                "path": str(cand),
                "name": cand.name,
                "identities_count": n_ais,
                "oauth_clients_count": n_oa,
                "date": dt_str,
                "summary": f"{label} · {dt_str}",
            })
    return found


def import_from(source_dir: Path, st: store.Store,
                oa: oauth.OAuthServer | None = None) -> dict:
    """Idempotently import identities, keys, OAuth clients and policies from a
    previous installation/backup, preserving the current admin key."""
    src = Path(source_dir)
    cfg_p = src / "config.json"
    if not cfg_p.exists():
        raise store.StoreError("import_missing_config", "config.json não encontrado na pasta de origem.")
    src_cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
    src_keys = keys.read_keys_file(src / "chaves.txt")

    imported_ais: list[str] = []
    skipped_ais: list[str] = []
    imported_clients: list[str] = []

    with st.lock:
        st.backup("pre-import")
        cur_keys = keys.read_keys_file(st.keys_path)
        keys_changed = False

        for name, rec in (src_cfg.get("identities") or {}).items():
            if name in store.RESERVED or not keys.valid_name(name):
                continue
            if name in st.config["identities"]:
                skipped_ais.append(name)
                continue
            ident = copy.deepcopy(rec)
            if name in src_keys:
                cur_keys[name] = src_keys[name]
                ident["key_hash"] = keys.hash_key(src_keys[name])
                keys_changed = True
            st.config["identities"][name] = ident
            imported_ais.append(name)

        if not st.root and src_cfg.get("root"):
            cand_root = Path(src_cfg["root"])
            if cand_root.is_dir():
                try:
                    st.set_root(str(cand_root))
                except store.StoreError:
                    pass

        if keys_changed:
            keys.write_keys_file(st.keys_path, cur_keys)
        st.save()

    if oa is not None and (src / "oauth.json").exists():
        try:
            src_oa = json.loads((src / "oauth.json").read_text(encoding="utf-8"))
        except ValueError:
            src_oa = {}
        with oa.lock:
            changed = False
            for cid, crec in (src_oa.get("clients") or {}).items():
                if cid not in oa._clients:
                    oa._clients[cid] = copy.deepcopy(crec)
                    imported_clients.append(cid)
                    changed = True
            if changed:
                oa._save()

    audit.record("import_completed", who="owner", file=st.home / "audit" / "audit.jsonl",
                 imported_ais=len(imported_ais), skipped_ais=len(skipped_ais),
                 imported_clients=len(imported_clients))
    return {
        "ok": True,
        "imported_identities": imported_ais,
        "skipped_identities": skipped_ais,
        "imported_oauth_clients": imported_clients,
    }


def create_full_backup(home: Path, dest_parent: Path,
                       network_status: dict | None = None) -> dict:
    """Create a complete backup of the Gatehouse data folder + manifest + restore guide."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = Path(dest_parent) / f"backup-gatehouse-{stamp}"
    dest.mkdir(parents=True, exist_ok=True)

    files_count = 0
    total_bytes = 0
    for item in home.iterdir():
        if item.name in ("backups", "edge-profile"):
            continue
        target = dest / item.name
        if item.is_dir():
            shutil.copytree(item, target, dirs_exist_ok=True)
            for f in target.rglob("*"):
                if f.is_file():
                    if f.name in private_files.NAMES:
                        private_files.protect(f)
                    files_count += 1
                    total_bytes += f.stat().st_size
        elif item.is_file():
            private_files.copy(item, target)
            files_count += 1
            total_bytes += target.stat().st_size

    n_ais = 0
    if (dest / "config.json").exists():
        try:
            n_ais = len(json.loads((dest / "config.json").read_text(encoding="utf-8")).get("identities") or {})
        except ValueError:
            pass

    manifest = {
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "source": str(home),
        "files_count": files_count,
        "total_bytes": total_bytes,
        "identities_count": n_ais,
        "hashes": {
            "config.json": _sha256_or_none(dest / "config.json"),
            "chaves.txt": _sha256_or_none(dest / "chaves.txt"),
            "oauth.json": _sha256_or_none(dest / "oauth.json"),
        },
        "network_status": network_status or {},
    }
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    guide = f"""# Restaurar backup do Gatehouse ({stamp})

1. Feche o aplicativo Gatehouse completamente.
2. Abra o PowerShell e execute:

```powershell
cd $HOME
$dst = "$env:USERPROFILE\\.gatehouse"
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item -Recurse -Force "{dest}\\*" $dst
```

3. Reabra o **Gatehouse**. Suas IAs, clientes OAuth e estado da rede voltam automaticamente.
"""
    (dest / "RESTAURAR.md").write_text(guide, encoding="utf-8")
    return {"path": str(dest), "manifest": manifest}


def detect_legacy_home(target_home: Path, candidates: list[Path]) -> dict | None:
    """Detect a legacy Gatehouse data folder without modifying anything.
    Used to prompt the owner explicitly before any migration happens."""
    state_p = target_home / "state.json"
    state = {}
    if state_p.exists():
        try:
            state = json.loads(state_p.read_text(encoding="utf-8"))
        except ValueError:
            state = {}
    if state.get("legacy_home_checked"):
        return None
    target_res = target_home.resolve()
    # Also detect if target_home itself came from a previous Gatehouse version
    cur_cfg_p = target_res / "config.json"
    if cur_cfg_p.is_file():
        try:
            cur_cfg = json.loads(cur_cfg_p.read_text(encoding="utf-8"))
            cur_ver = str(cur_cfg.get("app_version") or "")
            n_ais = len(cur_cfg.get("identities") or {})
            if n_ais > 0 and store.version_tuple(cur_ver) < store.LAYOUT_SINCE:
                n_oa = 0
                if (target_res / "oauth.json").is_file():
                    n_oa = len(json.loads((target_res / "oauth.json").read_text(encoding="utf-8")).get("clients") or {})
                return {
                    "path": str(target_res),
                    "in_place_upgrade": True,
                    "from_version": cur_ver or "0.1.0",
                    "identities_count": n_ais,
                    "oauth_clients_count": n_oa,
                }
        except Exception:
            pass
    for cand in candidates:
        if not cand:
            continue
        try:
            c_res = cand.resolve()
        except OSError:
            continue
        if c_res == target_res or not (c_res / "config.json").is_file():
            continue
        n_ais = 0
        n_oa = 0
        try:
            n_ais = len(json.loads((c_res / "config.json").read_text(encoding="utf-8")).get("identities") or {})
        except Exception:
            pass
        if (c_res / "oauth.json").is_file():
            try:
                n_oa = len(json.loads((c_res / "oauth.json").read_text(encoding="utf-8")).get("clients") or {})
            except Exception:
                pass
        return {
            "path": str(c_res),
            "identities_count": n_ais,
            "oauth_clients_count": n_oa,
        }
    return None


def dismiss_legacy_home(target_home: Path) -> None:
    state_p = target_home / "state.json"
    state = {}
    if state_p.exists():
        try:
            state = json.loads(state_p.read_text(encoding="utf-8"))
        except ValueError:
            state = {}
    state["legacy_home_checked"] = True
    state["legacy_dismissed"] = True
    state_p.write_text(json.dumps(state, indent=2), encoding="utf-8")
    audit.record("legacy_home_dismissed", who="owner", file=target_home / "audit" / "audit.jsonl")


def migrate_legacy_home(target_home: Path, candidates: list[Path],
                        st: store.Store, oa: oauth.OAuthServer | None = None) -> dict | None:
    """Explicit owner-triggered migration: backs up first, migrates, and audits."""
    state_p = target_home / "state.json"
    state = {}
    if state_p.exists():
        try:
            state = json.loads(state_p.read_text(encoding="utf-8"))
        except ValueError:
            state = {}
    if state.get("legacy_home_checked"):
        return None

    target_res = target_home.resolve()
    chosen: Path | None = None
    for cand in candidates:
        if not cand:
            continue
        try:
            c_res = cand.resolve()
        except OSError:
            continue
        if c_res == target_res or not (c_res / "config.json").is_file():
            continue
        chosen = c_res
        break

    if chosen is None:
        # Check in-place upgrade of existing .gatehouse from a previous version
        det = detect_legacy_home(target_home, [])
        if det and det.get("in_place_upgrade"):
            bak_root = target_home / "backups" / "pre-migration"
            bak_root.mkdir(parents=True, exist_ok=True)
            bak_info = create_full_backup(target_home, bak_root)
            with st.lock:
                st.config["app_version"] = __version__
                st.save()
            state["legacy_home_checked"] = True
            state["upgraded_from_version"] = det.get("from_version")
            state_p.write_text(json.dumps(state, indent=2), encoding="utf-8")
            audit.record("legacy_home_migrated", who="owner", file=target_home / "audit" / "audit.jsonl",
                         in_place=True, from_version=det.get("from_version"),
                         identities=det.get("identities_count", 0))
            return {
                "source": str(target_home),
                "target": str(target_home),
                "in_place_upgrade": True,
                "backup_path": bak_info["path"],
                "identities_count": det.get("identities_count", 0),
                "oauth_clients_count": det.get("oauth_clients_count", 0),
            }
        state["legacy_home_checked"] = True
        state_p.write_text(json.dumps(state, indent=2), encoding="utf-8")
        return None

    before_ais = len(st.identities())
    before_oa = len(oa.list_clients()) if oa else 0

    # Paired backup of the legacy folder AND current target before migrating
    bak_root = target_home / "backups" / "pre-migration"
    bak_root.mkdir(parents=True, exist_ok=True)
    bak_info = create_full_backup(chosen, bak_root)
    imp = import_from(chosen, st, oa)

    # Preserve tsnet-state if target does not have one yet
    src_ts = chosen / "tsnet-state"
    dst_ts = target_home / "tsnet-state"
    ts_copied = False
    if src_ts.is_dir() and not dst_ts.exists():
        shutil.copytree(src_ts, dst_ts)
        ts_copied = True

    after_ais = len(st.identities())
    after_oa = len(oa.list_clients()) if oa else 0

    report = {
        "source": str(chosen),
        "target": str(target_home),
        "backup_path": bak_info["path"],
        "before": {"identities": before_ais, "oauth_clients": before_oa},
        "after": {"identities": after_ais, "oauth_clients": after_oa},
        "imported_identities": imp["imported_identities"],
        "imported_oauth_clients": imp["imported_oauth_clients"],
        "tsnet_state_copied": ts_copied,
    }
    state["legacy_home_checked"] = True
    state["legacy_migrated_from"] = str(chosen)
    state_p.write_text(json.dumps(state, indent=2), encoding="utf-8")
    audit.record("legacy_home_migrated", who="system", file=target_home / "audit" / "audit.jsonl",
                 before_ais=before_ais, after_ais=after_ais,
                 before_oa=before_oa, after_oa=after_oa)
    return report
