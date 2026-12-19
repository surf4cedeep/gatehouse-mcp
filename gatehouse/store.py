"""Config + keys store with anti-desync.

chaves.txt is the source of truth for plaintext keys. config.json keeps
hashes and policies. On startup (and on any login that fails against the
config but matches chaves.txt) the hashes are resynced from chaves.txt, with
a `config.json.bak-resync-*` backup, an audit entry and a notice for the app.
The owner can never be locked out of their own app.

Every write to config/keys is preceded by a paired backup of both files.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import threading
import time
from pathlib import Path

from . import __version__, audit, keys, paths, policy, private_files

ADMIN = "admin"
RESERVED = {ADMIN, "owner", "system", "gatehouse"}
MAX_BACKUPS = 40


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(n) for n in str(text or "").split("-")[0].split(".") if n.isdecimal())


# Data folders written before this version have another layout and need the explicit upgrade.
LAYOUT_SINCE = (0, 2, 0)


class StoreError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _now() -> float:
    return time.time()


def _stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + f"-{int((time.time() % 1) * 1000):03d}"


def _default_config() -> dict:
    return {
        "version": 1,
        "app_version": __version__,
        "root": None,
        "session_profile": policy.DEFAULT_SESSION_PROFILE,
        "admin": {"key_hash": None},
        "identities": {},
    }


class Store:
    def __init__(self, home: Path | None = None) -> None:
        self.home = Path(home) if home else paths.data_dir()
        self.home.mkdir(parents=True, exist_ok=True)
        self.config_path = self.home / "config.json"
        self.keys_path = self.home / "chaves.txt"
        self.backup_dir = self.home / "backups"
        self.lock = threading.RLock()
        self.notices: list[dict] = []
        self.on_change: list = []  # called after every save; must return at once
        self.config = self._load()
        self.startup_sync()
        self.ensure_default_workspace()

    # ------------------------------------------------------------ persistence
    def _load(self) -> dict:
        if not self.config_path.exists():
            return _default_config()
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except ValueError:
            bad = self.config_path.with_name(f"config.json.corrupt-{_stamp()}")
            shutil.copy2(self.config_path, bad)
            audit.record("config_corrupt_recovered", file=self._audit_file())
            self.notices.append({"kind": "config_corrupt", "backup": bad.name})
            return _default_config()
        base = _default_config()
        base.update(data)
        if version_tuple(base["app_version"]) >= LAYOUT_SINCE:
            base["app_version"] = __version__  # same layout: nothing to upgrade, just the label
        for ident in (base.get("identities") or {}).values():
            # An old or hand-edited mode is shown as what it does.
            if isinstance(ident, dict) and ident.get("approval") not in policy.APPROVAL_MODES:
                ident["approval"] = "sensitive"
        return base

    def reload(self) -> None:
        """Reload config.json from disk after a backup restore."""
        with self.lock:
            self.config = self._load()
            self.startup_sync()
            self.ensure_default_workspace()

    def _audit_file(self) -> Path:
        d = self.home / "audit"
        d.mkdir(exist_ok=True)
        return d / "audit.jsonl"

    def backup(self, reason: str) -> Path | None:
        """Paired backup of config.json + chaves.txt before any change."""
        if not self.config_path.exists() and not self.keys_path.exists():
            return None
        target = self.backup_dir / f"{_stamp()}-{reason}"
        target.mkdir(parents=True, exist_ok=True)
        for p in (self.config_path, self.keys_path):
            if p.exists():
                private_files.copy(p, target / p.name)
        olds = sorted(self.backup_dir.iterdir())
        for old in olds[:-MAX_BACKUPS]:
            shutil.rmtree(old, ignore_errors=True)
        return target

    def save(self) -> None:
        with self.lock:
            tmp = self.config_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.config, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.config_path)
        for notify in list(self.on_change):
            notify()

    def _change(self, reason: str):
        """Context: backup both files, then caller mutates and saves."""
        self.backup(reason)

    # ------------------------------------------------------------ anti-desync
    def startup_sync(self) -> list[str]:
        with self.lock:
            # Also covers a file from an older version or replaced by a text editor.
            if self.keys_path.exists():
                private_files.keep(self.keys_path, self._audit_file())
            file_keys = keys.read_keys_file(self.keys_path)
            created = False
            if ADMIN not in file_keys:
                # No admin key on disk: create one. The owner reads it from the
                # data folder; the app also opens already logged in.
                self.backup("admin-created")
                file_keys = {ADMIN: keys.new_key(), **file_keys}
                keys.write_keys_file(self.keys_path, file_keys)
                created = True
                audit.record("admin_key_created", file=self._audit_file())
            fixed = self._resync(file_keys, reason="startup")
            if created or not self.config_path.exists():
                self.config["admin"]["key_hash"] = keys.hash_key(file_keys[ADMIN])
                self.save()
            return fixed

    def _resync(self, file_keys: dict[str, str], reason: str) -> list[str]:
        mismatched = []
        admin_key = file_keys.get(ADMIN)
        if admin_key and not keys.verify(admin_key, self.config["admin"].get("key_hash")):
            mismatched.append(ADMIN)
        for name, ident in self.config["identities"].items():
            k = file_keys.get(name)
            if k and ident.get("kind", "key") == "key" and not keys.verify(k, ident.get("key_hash")):
                mismatched.append(name)
        if not mismatched or not self.config_path.exists():
            return [] if not self.config_path.exists() else mismatched
        bak = self.config_path.with_name(f"config.json.bak-resync-{_stamp()}")
        shutil.copy2(self.config_path, bak)
        for name in mismatched:
            h = keys.hash_key(file_keys[name])
            if name == ADMIN:
                self.config["admin"]["key_hash"] = h
            else:
                self.config["identities"][name]["key_hash"] = h
        self.save()
        audit.record("keys_resynced", file=self._audit_file(), reason=reason, names=mismatched, backup=bak.name)
        self.notices.append({"kind": "keys_resynced", "names": mismatched, "backup": bak.name})
        return mismatched

    # ------------------------------------------------------------ auth
    def verify_admin(self, key: str) -> bool:
        with self.lock:
            if keys.verify(key, self.config["admin"].get("key_hash")):
                return True
            file_keys = keys.read_keys_file(self.keys_path)
            if ADMIN in file_keys and keys.verify(key, keys.hash_key(file_keys[ADMIN])):
                self._resync(file_keys, reason="login")
                return True
            return False

    def authenticate(self, key: str) -> str | None:
        """Return identity name for a valid identity key (paused/revoked are
        still returned: the policy engine produces the human denial)."""
        with self.lock:
            for name, ident in self.config["identities"].items():
                if ident.get("kind", "key") == "key" and keys.verify(key, ident.get("key_hash")):
                    return name
            file_keys = keys.read_keys_file(self.keys_path)
            for name, k in file_keys.items():
                if name in self.config["identities"] and keys.verify(key, keys.hash_key(k)):
                    self._resync(file_keys, reason="login")
                    return name
            return None

    # ------------------------------------------------------------ identities
    def identity(self, name: str) -> dict | None:
        ident = self.config["identities"].get(name)
        return copy.deepcopy(ident) if ident else None

    def identities(self) -> dict[str, dict]:
        return copy.deepcopy(self.config["identities"])

    def _check_new_name(self, name: str) -> None:
        if not keys.valid_name(name):
            raise StoreError("invalid_name", "Nome inválido: use letras minúsculas, números, - ou _ (até 32).")
        if name in RESERVED:
            raise StoreError("reserved_name", f"O nome '{name}' é reservado.")
        if name in self.config["identities"]:
            raise StoreError("duplicate", f"Já existe uma IA chamada '{name}'.")

    def create_identity(self, name: str, *, preset: str = policy.DEFAULT_PRESET, kind: str = "key",
                        scopes: list[str] | None = None, label: str | None = None,
                        client_id: str | None = None) -> tuple[dict, str | None]:
        """Create an identity. Returns (identity, plaintext key or None).
        The key is written to chaves.txt and returned once for display."""
        with self.lock:
            self._check_new_name(name)
            if preset not in policy.PRESETS:
                raise StoreError("invalid_preset", f"Preset desconhecido: {preset}")
            ident = policy.identity_from_preset(preset)
            if scopes is not None:
                bad = [s for s in scopes if s not in policy.SCOPES]
                if bad:
                    raise StoreError("invalid_scope", f"Escopo desconhecido: {', '.join(bad)}")
                ident["scopes"] = list(dict.fromkeys(scopes))
                ident["preset"] = "custom"
            ident.update({
                "kind": kind, "label": label or name, "allow_outside_root": False,
                "undo_copies": False,  # the owner turns it on per AI; existing AIs keep what they have
                "budget_tokens_per_hour": 0, "budget_mode": "warn",
                "session_max_bytes": 0,
                "disabled_skills": [], "disabled_aggregates": [], "disabled_tools": [],
                "created_at": _now(),
            })
            if client_id:
                ident["client_id"] = client_id
            plaintext = None
            self.backup(f"create-{name}")
            if kind == "key":
                plaintext = keys.new_key()
                file_keys = keys.read_keys_file(self.keys_path)
                file_keys[name] = plaintext
                keys.write_keys_file(self.keys_path, file_keys)
                ident["key_hash"] = keys.hash_key(plaintext)
            self.config["identities"][name] = ident
            self.save()
            audit.record("identity_created", who="owner", file=self._audit_file(),
                         identity=name, kind=kind, preset=ident["preset"])
            return copy.deepcopy(ident), plaintext

    def _get(self, name: str) -> dict:
        ident = self.config["identities"].get(name)
        if ident is None:
            raise StoreError("not_found", f"IA '{name}' não encontrada.")
        return ident

    def update_identity(self, name: str, **changes) -> dict:
        allowed = {"scopes", "approval", "memory", "limits", "subfolder", "paused", "expires_at",
                   "allowlist", "label", "preset", "allow_outside_root", "undo_copies",
                   "budget_tokens_per_hour", "budget_mode", "session_max_bytes",
                   "disabled_skills", "enabled_skills", "disabled_aggregates", "disabled_tools"}
        with self.lock:
            ident = self._get(name)
            unknown = set(changes) - allowed
            if unknown:
                raise StoreError("invalid_field", f"Campo não editável: {', '.join(sorted(unknown))}")
            if "allow_outside_root" in changes:
                changes["allow_outside_root"] = bool(changes["allow_outside_root"])
            if "undo_copies" in changes:
                changes["undo_copies"] = changes["undo_copies"] is not False  # only a plain "off" turns it off
            if "budget_tokens_per_hour" in changes:
                changes["budget_tokens_per_hour"] = max(0, int(changes["budget_tokens_per_hour"] or 0))
            if "session_max_bytes" in changes:
                changes["session_max_bytes"] = max(0, int(changes["session_max_bytes"] or 0))
            for lk in ("disabled_skills", "enabled_skills", "disabled_aggregates", "disabled_tools"):
                if lk in changes:
                    val = changes[lk]
                    changes[lk] = [str(x).strip() for x in (val or []) if str(x).strip()] if isinstance(val, list) else []
            if "budget_mode" in changes and changes["budget_mode"] not in ("warn", "soft_block"):
                raise StoreError("invalid_budget_mode", "Modo de orçamento deve ser 'warn' ou 'soft_block'.")
            if "scopes" in changes:
                bad = [s for s in changes["scopes"] if s not in policy.SCOPES]
                if bad:
                    raise StoreError("invalid_scope", f"Escopo desconhecido: {', '.join(bad)}")
                changes["scopes"] = list(dict.fromkeys(changes["scopes"]))
                changes.setdefault("preset", "custom")
            if "approval" in changes and changes["approval"] not in policy.APPROVAL_MODES:
                raise StoreError("invalid_approval", "Modo de aprovação inválido.")
            if "memory" in changes:
                m = changes["memory"]
                if m.get("mode") not in policy.MEMORY_MODES:
                    raise StoreError("invalid_memory", "Política de memória inválida.")
                ns = m.get("namespaces") or []
                ns = [ns] if isinstance(ns, str) else ns
                changes["memory"] = {"mode": m["mode"], "namespaces": [str(n).strip() for n in ns if str(n).strip()]}
            if "limits" in changes:
                lim = dict(ident.get("limits", policy.DEFAULT_LIMITS))
                lim.update({k: int(v) for k, v in changes["limits"].items() if k in policy.DEFAULT_LIMITS})
                lim["per_minute"] = max(0, lim["per_minute"])
                lim["per_hour"] = max(0, lim["per_hour"])
                lim["max_file_bytes"] = max(1024, min(lim["max_file_bytes"], 10 << 20))
                lim["terminal_timeout"] = max(1, min(lim["terminal_timeout"], policy.TERMINAL_TIMEOUT_MAX))
                changes["limits"] = lim
            if "subfolder" in changes:
                sub = (changes["subfolder"] or "").strip().strip("\\/")
                if ".." in sub.replace("\\", "/").split("/") or ":" in sub:
                    raise StoreError("invalid_subfolder", "Subpasta precisa ficar dentro da pasta aprovada.")
                changes["subfolder"] = sub
            if "preset" in changes and changes["preset"] in policy.PRESETS and "scopes" not in changes:
                base = policy.identity_from_preset(changes["preset"])
                changes.setdefault("scopes", base["scopes"])
                changes.setdefault("approval", base["approval"])
                # The places the owner chose outlive a preset; only an explicit memory changes them.
                kept = (ident.get("memory") or {}).get("namespaces") or []
                changes.setdefault("memory", {**base["memory"], "namespaces": list(kept)})
            self.backup(f"update-{name}")
            ident.update(changes)
            self.save()
            audit.record("identity_updated", who="owner", file=self._audit_file(),
                         identity=name, fields=sorted(changes))
            return copy.deepcopy(ident)

    def bind_oauth_client(self, name: str, *, client_id: str, client_name: str, origins: list[str],
                          now: float | None = None) -> None:
        """Record which web client an identity answers to, so that the same AI is recognized
        when it comes back. Scopes, folder, limits and history are not touched."""
        with self.lock:
            ident = self._get(name)
            was_revoked = bool(ident.get("revoked"))
            ident.update(client_id=client_id, client_name=client_name, client_origins=list(origins),
                         connected_at=round(time.time() if now is None else now, 3), revoked=False)
            self.save()
            audit.record("identity_connected", who="owner", file=self._audit_file(), identity=name,
                         client_id=client_id, access_restored=was_revoked)

    def set_paused(self, name: str, paused: bool) -> dict:
        ident = self.update_identity(name, paused=bool(paused))
        audit.record("identity_paused" if paused else "identity_resumed", who="owner",
                     file=self._audit_file(), identity=name)
        return ident

    def revoke(self, name: str) -> dict:
        with self.lock:
            ident = self._get(name)
            self.backup(f"revoke-{name}")
            ident["revoked"] = True
            ident["key_hash"] = None
            file_keys = keys.read_keys_file(self.keys_path)
            if file_keys.pop(name, None) is not None:
                keys.write_keys_file(self.keys_path, file_keys)
            self.save()
            audit.record("identity_revoked", who="owner", file=self._audit_file(), identity=name)
            return copy.deepcopy(ident)

    def rotate_key(self, name: str) -> str:
        with self.lock:
            ident = self._get(name)
            if ident.get("kind", "key") != "key":
                raise StoreError("not_key_identity", "Esta IA entra pelo navegador, não por chave.")
            self.backup(f"rotate-{name}")
            k = keys.new_key()
            file_keys = keys.read_keys_file(self.keys_path)
            file_keys[name] = k
            keys.write_keys_file(self.keys_path, file_keys)
            ident["key_hash"] = keys.hash_key(k)
            ident["revoked"] = False
            self.save()
            audit.record("identity_key_rotated", who="owner", file=self._audit_file(), identity=name)
            return k

    def rename_label(self, name: str, new_label: str) -> dict:
        """Rename displayed name without changing internal identity id."""
        clean = (new_label or "").strip()[:60]
        if not clean:
            raise StoreError("invalid_label", "Informe um nome de exibição válido (GH-ID-01).")
        with self.lock:
            ident = self._get(name)
            self.backup(f"relabel-{name}")
            old_label = ident.get("label") or name
            ident["label"] = clean
            self.save()
            audit.record("identity_relabeled", who="owner", file=self._audit_file(),
                         identity=name, old_label=old_label, new_label=clean)
            return copy.deepcopy(ident)

    def rename_identity(self, old: str, new: str) -> dict:
        with self.lock:
            ident = self._get(old)
            self._check_new_name(new)
            self.backup(f"rename-{old}")
            file_keys = keys.read_keys_file(self.keys_path)
            if old in file_keys:
                file_keys = {(new if n == old else n): k for n, k in file_keys.items()}
                keys.write_keys_file(self.keys_path, file_keys)
            self.config["identities"] = {(new if n == old else n): v
                                         for n, v in self.config["identities"].items()}
            if ident.get("label") == old:
                ident["label"] = new
            self.save()
            audit.record("identity_renamed", who="owner", file=self._audit_file(), old=old, new=new)
            return copy.deepcopy(ident)

    def remove_identity(self, name: str) -> None:
        with self.lock:
            self._get(name)
            self.backup(f"remove-{name}")
            del self.config["identities"][name]
            file_keys = keys.read_keys_file(self.keys_path)
            if file_keys.pop(name, None) is not None:
                keys.write_keys_file(self.keys_path, file_keys)
            self.save()
            audit.record("identity_removed", who="owner", file=self._audit_file(), identity=name)

    # ------------------------------------------------------------ global settings
    @property
    def session_profile(self) -> str:
        return self.config.get("session_profile", policy.DEFAULT_SESSION_PROFILE)

    def set_session_profile(self, profile: str) -> None:
        if profile not in policy.SESSION_PROFILES:
            raise StoreError("invalid_profile", "Perfil de sessão inválido.")
        with self.lock:
            self.backup("session-profile")
            self.config["session_profile"] = profile
            self.save()
            audit.record("session_profile_set", who="owner", file=self._audit_file(), profile=profile)

    @property
    def default_workspace(self) -> Path:
        return self.home / "workspace"

    def ensure_default_workspace(self) -> Path:
        """Create .gatehouse/workspace automatically so no folder step blocks onboarding."""
        with self.lock:
            cur = self.config.get("root")
            if cur and Path(cur).is_dir():
                return Path(cur)
            ws = self.default_workspace
            ws.mkdir(parents=True, exist_ok=True)
            self.config["root"] = str(ws.resolve())
            self.save()
            return ws.resolve()

    @property
    def root(self) -> str | None:
        return self.config.get("root")

    def set_root(self, root: str) -> None:
        p = Path(root)
        if not p.is_absolute() or not p.is_dir():
            raise StoreError("invalid_root", "Escolha uma pasta existente.")
        resolved = p.resolve()
        home = self.home.resolve()
        ws = (home / "workspace").resolve()
        is_in_workspace = resolved == ws or ws in resolved.parents
        if not is_in_workspace and (resolved == home or home in resolved.parents or resolved in home.parents):
            raise StoreError("root_overlaps_data", "A pasta aprovada não pode conter os dados do Gatehouse.")
        with self.lock:
            self.backup("root")
            self.config["root"] = str(resolved)
            self.save()
            audit.record("root_set", who="owner", file=self._audit_file(), root=str(resolved))

    def decide(self, name: str, action: str, **kw) -> policy.Decision:
        ident = self.config["identities"].get(name)
        if ident is None:
            return policy.Decision(policy.DENY, "unknown_identity")
        return policy.decide(ident, action, session_profile=self.session_profile, **kw)

    def simulate(self, name: str, lang: str = "pt") -> dict:
        return policy.simulate(self._get(name), session_profile=self.session_profile,
                               root=self.root, lang=lang)

    def pop_notices(self) -> list[dict]:
        with self.lock:
            out, self.notices = self.notices, []
            return out
