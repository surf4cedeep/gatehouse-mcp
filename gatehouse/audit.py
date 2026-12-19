"""Append-only audit log (JSON Lines).

Never records file contents nor secrets: any field whose name looks like a
secret is dropped, long string values are truncated, and URLs lose their
userinfo (user:password@) and query string (?token=…) before being written.

Declared retention: the audit log keeps at most AUDIT_MAX_BYTES (10 MB) in the
current file plus ONE previous file (audit.1.jsonl); older entries are deleted.
The terminal history follows the same rule with 2 MB. Everything stays in the
Gatehouse home on this PC.
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path

from . import paths

_LOCK = threading.Lock()
_SECRET_FIELD = re.compile(r"(key|token|secret|password|senha|chave|content|conteudo|value|valor)", re.I)
_ECONOMY_SAFE_FIELDS = {"tokens_saved_est", "tokens_out_est", "tokens_in_est"}
MAX_STR = 300
AUDIT_MAX_BYTES = 10 * 1024 * 1024
TERMINAL_MAX_BYTES = 2 * 1024 * 1024

# scheme://[userinfo@]host[/path][?query][#fragment]
_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{1,15}://)(?:[^\s/@?#\"'<>]*@)?([^\s/?#\"'<>]+)([^\s?#\"'<>]*)(\?[^\s#\"'<>]*)?(#[^\s\"'<>]*)?")


def sanitize_urls(text: str) -> str:
    """Strip credentials from every URL in a string: userinfo and query go, scheme,
    host and path stay (enough to know WHERE without keeping the secret)."""
    if not text or "://" not in text:
        return text

    def _one(m: re.Match) -> str:
        out = m.group(1) + m.group(2) + (m.group(3) or "")
        if m.group(4) and len(m.group(4)) > 1:
            out += "?…"
        return out
    return _URL.sub(_one, text)


def rotate_if_big(target: Path, max_bytes: int) -> None:
    """Size-based retention: current file + one previous (<name>.1<suffix>)."""
    try:
        if target.exists() and target.stat().st_size >= max_bytes:
            prev = target.with_name(target.stem + ".1" + target.suffix)
            prev.unlink(missing_ok=True)
            target.replace(prev)
    except OSError:
        pass


def _clean(obj, depth: int = 0):
    if depth > 4:
        return "…"
    if isinstance(obj, dict):
        return {k: _clean(v, depth + 1) for k, v in obj.items()
                if str(k) in _ECONOMY_SAFE_FIELDS or not _SECRET_FIELD.search(str(k))}
    if isinstance(obj, (list, tuple)):
        return [_clean(v, depth + 1) for v in list(obj)[:50]]
    if isinstance(obj, str):
        obj = sanitize_urls(obj)
        return obj if len(obj) <= MAX_STR else obj[:MAX_STR] + "…"
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return str(obj)[:MAX_STR]


def record(event: str, *, who: str = "system", result: str = "ok", file: Path | None = None, **details) -> dict:
    entry = {"ts": round(time.time(), 3), "event": event, "who": who, "result": result}
    if details:
        entry["details"] = _clean(details)
    target = file or paths.audit_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
    with _LOCK:
        rotate_if_big(target, AUDIT_MAX_BYTES)
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    return entry


def read_all(file: Path | None = None) -> list[dict]:
    target = file or paths.audit_file()
    if not target.exists():
        return []
    out = []
    with open(target, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    return out
