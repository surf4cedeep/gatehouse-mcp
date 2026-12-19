"""Owner sessions: 30-day sliding sessions + one-time local bootstrap token.

Rules:
  * Owner logs in with the admin key (via Store.verify_admin, which auto-resyncs
    from chaves.txt if config.json diverged).
  * Sessions last 30 days and slide forward on activity.
  * Only token hashes are persisted in sessions.json; plaintext tokens are
    returned once on creation and never written to disk or audit logs.
  * Sessions can be listed and revoked individually or all at once.
  * First open: the app opens already logged in via a short-lived, single-use
    local bootstrap token kept strictly in memory.
"""
from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from pathlib import Path

from . import audit, keys, paths, private_files

SESSION_TTL = 30 * 86400  # 30 days sliding
ONETIME_TTL = 120         # 2 minutes
TOUCH_PERSIST_INTERVAL = 5
MAX_SESSIONS = 32


class SessionManager:
    def __init__(self, home: Path | None = None) -> None:
        self.home = Path(home) if home else paths.data_dir()
        self.home.mkdir(parents=True, exist_ok=True)
        self.path = self.home / "sessions.json"
        self.lock = threading.RLock()
        self._sessions: dict[str, dict] = {}
        self._onetime: dict[str, dict] = {}  # hash -> {expires_at, label}
        self._load()

    def _audit_file(self) -> Path:
        d = self.home / "audit"
        d.mkdir(exist_ok=True)
        return d / "audit.jsonl"

    def _load(self) -> None:
        if not self.path.exists():
            return
        private_files.keep(self.path, self._audit_file())  # written by an older version, or restored by hand
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except ValueError:
            self._sessions = {}
            return
        if isinstance(data, dict):
            self._sessions = {k: v for k, v in data.items() if isinstance(v, dict) and v.get("token_hash")}

    def _save(self) -> None:
        done = private_files.write_text(self.path, json.dumps(self._sessions, indent=2, ensure_ascii=False))
        private_files.keep(self.path, self._audit_file(), done)

    def _prune(self, now: float) -> bool:
        expired = [sid for sid, s in self._sessions.items() if now >= float(s.get("expires_at", 0))]
        for sid in expired:
            del self._sessions[sid]
        ot_expired = [h for h, info in self._onetime.items() if now >= info["expires_at"]]
        for h in ot_expired:
            del self._onetime[h]
        return bool(expired)

    @staticmethod
    def _public(s: dict) -> dict:
        return {
            "id": s["id"],
            "label": s.get("label", ""),
            "origin": s.get("origin", "local"),
            "created_at": s["created_at"],
            "last_seen": s["last_seen"],
            "expires_at": s["expires_at"],
        }

    def _create_session(self, *, label: str, origin: str, now: float | None = None) -> tuple[dict, str]:
        now = now if now is not None else time.time()
        with self.lock:
            self._prune(now)
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions, key=lambda sid: self._sessions[sid]["last_seen"])
                del self._sessions[oldest]
            sid = secrets.token_hex(8)
            raw = "ghs_" + secrets.token_urlsafe(32)
            rec = {
                "id": sid,
                "token_hash": keys.hash_key(raw),
                "label": (label or "Gatehouse")[:80],
                "origin": origin or "local",
                "created_at": now,
                "last_seen": now,
                "expires_at": now + SESSION_TTL,
            }
            self._sessions[sid] = rec
            self._save()
            return self._public(rec), raw

    def login_with_key(self, store, admin_key: str, *, label: str = "App local",
                       origin: str = "local", now: float | None = None) -> tuple[dict, str] | None:
        if not store.verify_admin(admin_key):
            audit.record("owner_login_failed", who="owner", result="denied",
                         file=self._audit_file(), origin=origin)
            return None
        pub, raw = self._create_session(label=label, origin=origin, now=now)
        audit.record("owner_login", who="owner", file=self._audit_file(),
                     session_id=pub["id"], origin=origin)
        return pub, raw

    def issue_onetime_token(self, *, label: str = "App local", now: float | None = None) -> str:
        now = now if now is not None else time.time()
        raw = "ghot_" + secrets.token_urlsafe(32)
        h = keys.hash_key(raw)
        with self.lock:
            self._prune(now)
            self._onetime[h] = {"expires_at": now + ONETIME_TTL, "label": (label or "App local")[:80]}
        return raw

    def exchange_onetime_token(self, raw_token: str, *, label: str | None = None,
                               origin: str = "local", now: float | None = None) -> tuple[dict, str] | None:
        now = now if now is not None else time.time()
        candidate = keys.hash_key(raw_token or "")
        with self.lock:
            matched_key = None
            for h in list(self._onetime):
                if hmac.compare_digest(candidate, h):
                    matched_key = h
            if matched_key is None:
                return None
            info = self._onetime.pop(matched_key)
            if now >= info["expires_at"]:
                return None
            pub, raw = self._create_session(label=label or info["label"], origin=origin, now=now)
            audit.record("owner_bootstrap_login", who="owner", file=self._audit_file(),
                         session_id=pub["id"], origin=origin)
            return pub, raw

    def validate(self, raw_token: str, *, touch: bool = True, now: float | None = None) -> dict | None:
        if not raw_token:
            return None
        now = now if now is not None else time.time()
        candidate = keys.hash_key(raw_token)
        with self.lock:
            pruned = self._prune(now)
            found = None
            for rec in self._sessions.values():
                if hmac.compare_digest(candidate, rec["token_hash"]):
                    found = rec
            if found is None:
                if pruned:
                    self._save()
                return None
            if touch:
                prev = float(found["last_seen"])
                found["last_seen"] = now
                found["expires_at"] = now + SESSION_TTL
                if pruned or (now - prev) >= TOUCH_PERSIST_INTERVAL:
                    self._save()
            elif pruned:
                self._save()
            return self._public(found)

    def list_sessions(self, *, now: float | None = None) -> list[dict]:
        now = now if now is not None else time.time()
        with self.lock:
            if self._prune(now):
                self._save()
            return sorted((self._public(s) for s in self._sessions.values()),
                          key=lambda x: x["last_seen"], reverse=True)

    def revoke(self, session_id: str) -> bool:
        with self.lock:
            if session_id not in self._sessions:
                return False
            del self._sessions[session_id]
            self._save()
            audit.record("owner_session_revoked", who="owner", file=self._audit_file(),
                         session_id=session_id)
            return True

    def revoke_all(self, *, except_id: str | None = None) -> int:
        with self.lock:
            to_drop = [sid for sid in self._sessions if sid != except_id]
            for sid in to_drop:
                del self._sessions[sid]
            if to_drop:
                self._save()
                audit.record("owner_sessions_revoked_all", who="owner", file=self._audit_file(),
                             count=len(to_drop), kept=except_id or "")
            return len(to_drop)
