"""Append-only audit log (JSON Lines).

Never records file contents nor secrets: any field whose name looks like a
secret is dropped, token shapes found in free text are masked, long string values
are truncated, and URLs lose their userinfo (user:password@) and query string
(?token=…) before being written.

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
_SECRET_FIELD = re.compile(
    r"key|token|secret|passw|passphrase|senha|chave|content|conteudo|value|valor|"
    r"authorization|cookie|bearer|credential|private|jwt", re.I)
# Short names only count as a whole word: "path", "passed" and "compat" are not secrets.
_SECRET_WORD = re.compile(r"(?<![a-z])(?:pat|dsn|pass)(?![a-z])")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_ECONOMY_SAFE_FIELDS = {"tokens_saved_est", "tokens_out_est", "tokens_in_est"}
MAX_STR = 300
AUDIT_MAX_BYTES = 10 * 1024 * 1024
TERMINAL_MAX_BYTES = 2 * 1024 * 1024

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[CHAVE-PRIVADA-REDIGIDA]"),
    (re.compile(r"\b(gh|ghs|gho|ghp|ghu|ghr|ghot|ghac|ghcs)_[A-Za-z0-9_\-]{12,}\b"), r"\1_***"),
    (re.compile(r"\b(sk-(?:proj-|ant-|live-|test-)?)[A-Za-z0-9_\-]{16,}\b"), r"\1***"),
    (re.compile(r"\b(AIza)[0-9A-Za-z\-_]{24,}\b"), r"\1***"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), r"\1***"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{12,}", re.I), r"\1***"),
    (re.compile(r"((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:)([^@\s]+)(@)", re.I), r"\1***\3"),
    (re.compile(r"((?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key|password|passwd|senha)\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})", re.I), r"\1***"),
]
# What the log also masks in free text: it stays on disk, so it errs on the side of masking.
_AUDIT_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*"), "[CHAVE-PRIVADA-REDIGIDA]"),
    (re.compile(r"\b(eyJ)[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}(?:\.[A-Za-z0-9_\-]*)?"), r"\1***"),
    (re.compile(r"\b(github_pat_|glpat-|xox[a-z]-|npm_|hf_)[A-Za-z0-9_\-]{10,}"), r"\1***"),
    (re.compile(r"\b(Basic\s+)[A-Za-z0-9+/]{12,}={0,2}", re.I), r"\1***"),
]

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


def mask_secrets(text: str) -> str:
    """Mask token shapes (sk-…, ghp_…, JWT, Bearer, password=…) wherever they appear."""
    for pat, repl in SECRET_PATTERNS + _AUDIT_PATTERNS:
        text = pat.sub(repl, text)
    return text


def _secret_name(name: str) -> bool:
    return bool(_SECRET_FIELD.search(name) or _SECRET_WORD.search(_CAMEL.sub("_", name).lower()))


def _text(value: str) -> str:
    # Cut before masking so a huge text costs nothing, and after it so the cut never splits a token.
    value = mask_secrets(sanitize_urls(value[:MAX_STR * 20]))
    return value if len(value) <= MAX_STR else value[:MAX_STR] + "…"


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
                if str(k) in _ECONOMY_SAFE_FIELDS or not _secret_name(str(k))}
    if isinstance(obj, (list, tuple)):
        return [_clean(v, depth + 1) for v in list(obj)[:50]]
    if isinstance(obj, str):
        return _text(obj)
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return _text(str(obj))


def clean_line(line: str) -> str:
    """One line of an older log with today's masking, for the copy that goes into a backup."""
    try:
        entry = json.loads(line)
    except ValueError:
        return mask_secrets(sanitize_urls(line))
    if not isinstance(entry, dict):
        return mask_secrets(sanitize_urls(line))
    out = {k: _clean(v) if isinstance(v, (dict, list)) else _text(v) if isinstance(v, str) else v for k, v in entry.items()}
    return json.dumps(out, ensure_ascii=False)


def record(event: str, *, who: str = "system", result: str = "ok", file: Path | None = None, **details) -> dict:
    entry = {"ts": round(time.time(), 3), "event": event, "who": _text(str(who)), "result": result}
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
