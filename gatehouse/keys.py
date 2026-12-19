"""Keys: generation, hashing and the chaves.txt file (source of truth).

Plaintext keys exist ONLY in chaves.txt inside the data folder. config.json
stores hashes. Keys are 256-bit random tokens, so a single SHA-256 is the
right hash (no password stretching needed); comparison is constant-time.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path

PREFIX = "gh_"
HASH_PREFIX = "sha256$"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
HEADER = ("# Gatehouse - chaves de acesso. Nao compartilhe este arquivo.\n"
          "# Gatehouse - access keys. Do not share this file.\n")


def new_key() -> str:
    return PREFIX + secrets.token_urlsafe(32)


def hash_key(key: str) -> str:
    return HASH_PREFIX + hashlib.sha256(key.encode("utf-8")).hexdigest()


def verify(key: str, stored_hash: str | None) -> bool:
    """Constant-time check. Always hashes, even with no stored hash."""
    candidate = hash_key(key or "")
    return hmac.compare_digest(candidate, stored_hash or (HASH_PREFIX + "0" * 64)) and bool(stored_hash)


def valid_name(name: str) -> bool:
    return bool(NAME_RE.match(name or ""))


def read_keys_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, key = line.partition("=")
        name, key = name.strip(), key.strip()
        if valid_name(name) and key:
            out[name] = key
    return out


def write_keys_file(path: Path, keys: dict[str, str]) -> None:
    body = HEADER + "".join(f"{n}={k}\n" for n, k in keys.items())
    tmp = path.with_suffix(".tmp")
    tmp.write_text(body, encoding="utf-8")
    os.replace(tmp, path)
