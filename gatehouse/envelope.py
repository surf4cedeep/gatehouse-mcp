"""Unified Efficiency Envelope & Single Source of Truth for Content Hashes.

Every flow across the Gatehouse bridge — native tools, aggregated MCPs, and skills —
passes through this single pipeline without side paths:
  * Content-addressed SHA-256 hash index (serves read deltas, freshness guard, quorum)
  * Deterministic secret redaction on outbound payloads (no embedded ML model)
  * Content in the text block; structured JSON keeps metadata (aggregated tools carry both)
  * Oversized payload deterministic summarization (head + tail + count + chunk pointer)
  * Per-session byte budget + deterministic anti-loop circuit breaker
  * Local wire inspector ring buffer (latency, req/resp/wire bytes, delta hit/miss, source)
"""
from __future__ import annotations

import collections
import difflib
import hashlib
import json
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

# Default per-session byte budget (5 MB of response bytes per identity/session)
DEFAULT_SESSION_BYTE_BUDGET = 5 * 1024 * 1024
# Loop circuit breaker: identical (tool, args_hash, result_hash) repeated N times consecutively
LOOP_BREAKER_THRESHOLD = 5
_LOOP_EXEMPT_TOOLS = frozenset({"get_config", "tool_describe", "skill_list", "job_status"})
# Oversized external/aggregate payload summarization threshold
DEFAULT_AGGREGATE_MAX_BYTES = 4096

# Deterministic secret redaction patterns (A5 — zero ML model)
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[CHAVE-PRIVADA-REDIGIDA]"),
    (re.compile(r"\b(gh|ghs|gho|ghp|ghu|ghr|ghot)_[A-Za-z0-9_\-]{12,}\b"), r"\1_***"),
    (re.compile(r"\b(sk-(?:proj-|ant-|live-|test-)?)[A-Za-z0-9_\-]{16,}\b"), r"\1***"),
    (re.compile(r"\b(AIza)[0-9A-Za-z\-_]{24,}\b"), r"\1***"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), r"\1***"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{12,}", re.I), r"\1***"),
    (re.compile(r"((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:)([^@\s]+)(@)", re.I), r"\1***\3"),
    (re.compile(r"((?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key|password|passwd|senha)\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})", re.I), r"\1***"),
]

# Privilege vocabulary forbidden on the MCP surface (A6)
FORBIDDEN_MCP_VOCAB = ("bypass", "override", "force", "raw", "control", "outside_root")


def sha256_short(data: bytes | str) -> str:
    """16-hex-char content hash used as ETag / freshness guard token."""
    raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()[:16]


def sha256_full(data: bytes | str) -> str:
    raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def dir_etag(entries: list[dict]) -> str:
    """Deterministic content hash for a directory listing."""
    canon = [
        (str(e.get("name", "")), str(e.get("type", "")), int(e.get("size", 0)), round(float(e.get("mtime", 0)), 3))
        for e in entries
    ]
    return sha256_short(json.dumps(canon, separators=(",", ":"), ensure_ascii=False))


def redact_string(text: str) -> tuple[str, int]:
    """Deterministically mask known secret patterns. Returns (redacted_text, count)."""
    if not text:
        return text, 0
    out = text
    hits = 0
    for pat, repl in _SECRET_PATTERNS:
        out, n = pat.subn(repl, out)
        hits += n
    return out, hits


def redact_keep_lines(text: str) -> str:
    """Redact the whole text while keeping every line number: a multi-line secret (a private
    key) is masked even when the caller later returns only a slice of it."""
    out = text or ""
    for pat, repl in _SECRET_PATTERNS:
        def _mask(m: re.Match, repl: str = repl) -> str:
            new = m.expand(repl)
            return new + "\n" * max(0, m.group(0).count("\n") - new.count("\n"))
        out = pat.sub(_mask, out)
    return out


_ERROR_LINE_RE = re.compile(r"(?i)(error|erro\b|fail|falh|exception|traceback|panic|assert|fatal|denied|✗|not ok)")
_VARIABLE_RE = re.compile(r"0x[0-9a-fA-F]+|\b[0-9a-f]{8,}\b|\d+")


def group_lines(lines: list[str], *, context: int = 2) -> tuple[list[str], dict]:
    """Collapse identical or equivalent lines (they differ only in numbers/ids) into the first
    one with a count. Error lines and their neighbours stay literal, one by one, so a failure
    can never disappear inside an aggregate."""
    errors = [i for i, ln in enumerate(lines) if _ERROR_LINE_RE.search(ln)]
    literal = set()
    for i in errors:
        literal.update(range(max(0, i - context), min(len(lines), i + context + 1)))
    keys = [None if i in literal else _VARIABLE_RE.sub("#", ln) for i, ln in enumerate(lines)]
    counts = collections.Counter(k for k in keys if k is not None)
    out: list[str] = []
    seen: set[str] = set()
    for line, key in zip(lines, keys):
        if key is None or counts[key] == 1:
            out.append(line)
        elif key not in seen:
            seen.add(key)
            out.append(f"{line}  (×{counts[key]})")
    return out, {"errors": len(errors)}


def condense_output(text: str, *, limit: int = 8192) -> tuple[str, int]:
    """Group repeated lines; if still above `limit`, keep the start, the end and every error
    block that fits. Returns (compact_text, error_lines_left_out) so a failure that did not
    fit is counted out loud instead of vanishing."""
    rows, _info = group_lines(text.splitlines())
    rows = [r if len(r) <= 2000 else r[:2000] + CUT_MARKER for r in rows]
    if len("\n".join(rows).encode("utf-8")) <= limit:
        return "\n".join(rows), 0
    errors = [i for i, r in enumerate(rows) if _ERROR_LINE_RE.search(r)]
    keep: set[int] = set()
    used = 0

    def take(i: int) -> None:
        nonlocal used
        if 0 <= i < len(rows) and i not in keep:
            size = len(rows[i].encode("utf-8")) + 1
            if used + size <= limit:
                keep.add(i)
                used += size

    for i in errors:
        take(i)
    for i in range(len(rows) - 1, max(-1, len(rows) - 31), -1):
        take(i)
    for i in range(min(20, len(rows))):
        take(i)
    for i in errors:
        for k in (i - 2, i - 1, i + 1, i + 2):
            take(k)
    out: list[str] = []
    last = -1
    for i in sorted(keep):
        if i > last + 1:
            out.append(f"… [{i - last - 1} linhas fora deste resumo] …")
        out.append(rows[i])
        last = i
    if last < len(rows) - 1:
        out.append(f"… [{len(rows) - 1 - last} linhas fora deste resumo] …")
    return "\n".join(out), sum(1 for i in errors if i not in keep)


def redact_payload(obj: Any) -> tuple[Any, int]:
    """Recursively mask known secret patterns in outbound tool data."""
    if isinstance(obj, str):
        return redact_string(obj)
    if isinstance(obj, list):
        total = 0
        out_l = []
        for item in obj:
            v, n = redact_payload(item)
            out_l.append(v)
            total += n
        return out_l, total
    if isinstance(obj, dict):
        total = 0
        out_d = {}
        for k, v in obj.items():
            # Preserve cryptographic hashes untouched
            if k in ("content_hash", "etag", "sha256", "expected_hash", "current_hash", "snapshot_id", "log_id", "chunk_id"):
                out_d[k] = v
                continue
            nv, n = redact_payload(v)
            out_d[k] = nv
            total += n
        return out_d, total
    return obj, 0


def format_ai_error(
    code: str,
    message: str,
    *,
    next_step: str = "",
    error_key: str = "",
    file_path: str = "",
    line: int | None = None,
    owner_switch: str = "",
    extra: dict | None = None,
) -> dict:
    """Build a collaborative, stack-trace-free error object for an AI caller (Item 31 & A6)."""
    payload: dict[str, Any] = {
        "error": error_key or code,
        "code": code,
        "message": message.strip(),
    }
    if next_step:
        payload["next_step"] = next_step.strip()
    if file_path:
        payload["file"] = str(file_path)
    if line is not None:
        payload["line"] = int(line)
    if owner_switch:
        payload["owner_switch"] = owner_switch
    if extra:
        for k, v in extra.items():
            if k not in payload and v is not None:
                payload[k] = v
    return payload


def verification_excerpt(text: str, needle: str, *, context: int = 2) -> dict:
    """Return numbered final lines around an edited snippet for zero-roundtrip confirmation (Item 29)."""
    lines = text.splitlines()
    if not lines:
        return {"start_line": 1, "end_line": 0, "lines": []}
    start_idx = 0
    end_idx = min(len(lines), 10)
    if needle:
        pos = text.find(needle)
        if pos >= 0:
            start_idx = text[:pos].count("\n")
            span = max(1, needle.count("\n") + 1)
            end_idx = min(len(lines), start_idx + span + context)
            start_idx = max(0, start_idx - context)
    numbered = [f"{i + 1}: {lines[i]}" for i in range(start_idx, end_idx)]
    return {
        "start_line": start_idx + 1,
        "end_line": end_idx,
        "lines": numbered,
    }


# Envelope bookkeeping: not part of what an aggregated server answered.
_AGGREGATE_META_KEYS = frozenset({
    "server", "content_hash", "origin", "rollback_supported",
    "bytes_saved", "baseline_bytes", "economy",
})
_SUMMARY_META_KEYS = frozenset({"summarized", "truncated", "truncation", "chunk_id", "returned_bytes"})


def compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


_compact_json = compact_json


_TABLE_MARK = "#tabela "
_OBJECT_MARK = "#objeto "


def _is_rows(value: Any) -> bool:
    return isinstance(value, list) and len(value) >= 3 and all(isinstance(r, dict) and r for r in value)


def _table(rows: list[dict], key: str | None = None) -> str:
    """Header once, one line per item. Lossless: each cell is the JSON of the value, cells
    are split by |, and an empty cell means the item does not have that field."""
    fields = list(dict.fromkeys(k for r in rows for k in r))
    where = f"chave={compact_json(key)} " if key is not None else ""
    head = (f"{_TABLE_MARK}{where}n={len(rows)} campos={compact_json(fields)} "
            "(1 linha = 1 item; células JSON separadas por |; célula vazia = campo ausente)")
    body = ["|".join(compact_json(r[f]) if f in r else "" for f in fields) for r in rows]
    return "\n".join([head, *body])


def render_value(value: Any) -> str:
    """A JSON value as text: collections of objects as a table when that is clearly smaller."""
    plain = compact_json(value)
    dense = ""
    if _is_rows(value):
        dense = _table(value)
    elif isinstance(value, dict):
        tables = {k: v for k, v in value.items() if _is_rows(v)}
        if tables:
            rest = {k: v for k, v in value.items() if k not in tables}
            dense = "\n".join([_OBJECT_MARK + compact_json(rest)] + [_table(v, k) for k, v in tables.items()])
    return dense if dense and len(dense) <= len(plain) * 0.85 else plain


def parse_dense(text: str) -> Any:
    """Inverse of render_value: the original JSON value."""
    if not text.startswith((_TABLE_MARK, _OBJECT_MARK)):
        return json.loads(text)
    dec = json.JSONDecoder()
    lines = text.split("\n")
    out: Any = {}
    i = 0
    if lines[0].startswith(_OBJECT_MARK):
        out = json.loads(lines[0][len(_OBJECT_MARK):])
        i = 1
    while i < len(lines):
        head = lines[i][len(_TABLE_MARK):]
        key = None
        if head.startswith("chave="):
            key, end = dec.raw_decode(head, 6)
            head = head[end + 1:]
        count = int(head[2:head.index(" ")])
        fields, _end = dec.raw_decode(head, head.index("campos=") + 7)
        rows = []
        for line in lines[i + 1:i + 1 + count]:
            row, pos = {}, 0
            for n, field in enumerate(fields):
                if pos < len(line) and line[pos] != "|":
                    row[field], pos = dec.raw_decode(line, pos)
                pos += 1 if n < len(fields) - 1 else 0
            rows.append(row)
        i += 1 + count
        if key is None:
            return rows
        out[key] = rows
    return out


def densify(text: str) -> str:
    """Same text, or its table form when it is a JSON collection. Never loses a field."""
    stripped = text.strip()
    if not stripped.startswith(("[", "{")):
        return text
    try:
        value = json.loads(stripped)
    except ValueError:
        return text
    dense = render_value(value)
    return dense if dense.startswith((_TABLE_MARK, _OBJECT_MARK)) else text


def _main_text(body: dict) -> str:
    """The text an AI should read: `result`/`text` verbatim when it is a string (other
    fields follow as compact JSON), otherwise the whole body as compact JSON."""
    for key in ("result", "text"):
        if isinstance(body.get(key), str):
            rest = {k: v for k, v in body.items() if k != key}
            return densify(body[key]) + (f"\n{_compact_json(rest)}" if rest else "")
    return render_value(body) if body else ""


def _aggregate_text(tool: str, payload: dict) -> str:
    """Text block of an aggregated tool. Some web clients hand the model only this block,
    never structuredContent, so it must carry the content itself."""
    orig = payload.get("server") or tool.split("__", 1)[0]
    h = payload.get("content_hash") or ""
    summarized = bool(payload.get("summarized"))
    skip = _AGGREGATE_META_KEYS | (_SUMMARY_META_KEYS if summarized else frozenset())
    body = {k: v for k, v in payload.items() if k not in skip}
    if payload.get("unchanged") and set(body) <= {"tool", "unchanged"}:
        return f"Sem mudança em {tool} (hash {h})."

    text = _main_text(body)
    raw = text.encode("utf-8", errors="replace")
    capped = len(raw) > DEFAULT_AGGREGATE_MAX_BYTES
    if capped:
        text = raw[:DEFAULT_AGGREGATE_MAX_BYTES].decode("utf-8", errors="ignore") + CUT_MARKER
    if not summarized and not capped:
        head = f"Resposta de {orig} (hash {h})"
        return f"{head}\n{text}" if text else head

    trunc = payload.get("truncation") if isinstance(payload.get("truncation"), dict) else {}
    original = int(trunc.get("original_bytes") or payload.get("original_bytes") or 0) or _jlen(body)
    delivered = len(text.encode("utf-8", errors="replace"))
    chunk = payload.get("chunk_id") or trunc.get("chunk_id") or ""
    head = f"Resposta de {orig} ({tool}, hash {h}) resumida: {original} B no original, {delivered} B abaixo."
    lines = [head, text]
    for cut in (trunc.get("cuts") or []):
        args = (cut.get("continue_with") or {}).get("arguments") or {}
        if args:
            lines.append(
                f"Continuar {cut.get('path')} ({cut.get('kept')} de {cut.get('total')} {cut.get('unit')}): "
                f"read_file(path='{args.get('path')}', offset={args.get('offset')}, limit={args.get('limit')})."
            )
    if chunk:
        lines.append(f"Conteúdo integral: read_file(path='{chunk}').")
    return "\n".join(lines)


def _chunk_page_text(payload: dict) -> str:
    """Text block of one page of a summarized aggregate response (read_terminal_log chk_*)."""
    if isinstance(payload.get("content"), str):
        text = payload["content"]
    else:
        text = _compact_json(payload.get("items") if "items" in payload else payload.get("entries"))
    head = f"Trecho de {payload.get('log_id')} a partir de {payload.get('offset', 0)}"
    nxt = payload.get("next_offset")
    if nxt is None and payload.get("truncated"):
        nxt = int(payload.get("offset", 0)) + int(payload.get("bytes_read", 0))
    tail = f"continua em offset={nxt}" if nxt is not None else "fim"
    return f"{head} ({tail}):\n{text}"


# Ceiling of the content one native answer puts in its text block.
NATIVE_TEXT_MAX_BYTES = 32768

# Native payload fields that are the answer itself: they travel once, in the
# text block, and are left out of structuredContent.
NATIVE_BODY_KEYS: dict[str, tuple[str, ...]] = {
    "read_file": ("content", "diff", "symbols", "imports", "imported_by", "anchor"),
    "read_lines": ("content", "anchor"),
    "read_outline": ("symbols", "imports", "imported_by", "anchor"),
    "list_directory": ("entries", "added", "removed", "changed"),
    "search_code": ("matches", "symbols", "stats"),
    "run_terminal": ("stdout", "stderr"),
    "job_status": ("stdout", "stderr"),
    "read_terminal_log": ("content", "items", "entries"),
    "skill_load": ("content", "sections", "refs", "scripts"),
    "skill_list": ("skills",),
    "skill_run": ("excerpt", "failures", "data"),
    "tool_describe": ("description", "usage", "inputSchema", "tools"),
    "read_chunk": ("content",),
    "query_context": ("report",),
    "context_query": ("report",),
}


# Numbers about the call itself. They go to the local ledger and the owner's
# panel; no AI needs them to choose its next step, so they do not travel.
_TELEMETRY_KEYS = frozenset({"economy", "bytes_saved", "baseline_bytes"})
# File, search and terminal tools: what the text block already says, or what only repeats
# the request. What stays is state: hash, etag, cut and continuation, staleness, conflict.
_SAID_IN_TEXT = frozenset({
    "path", "query", "mode", "offset", "limit", "chunk", "from", "to", "start_line", "end_line",
    "total_lines", "total_bytes", "bytes_read", "bytes_written", "bytes_after", "total_entries", "entries_count",
    "diff", "verification", "snapshot_id", "no_undo", "applied", "steps", "refs", "cache_hits", "total_indexed_bytes",
    "cached_reuse", "mapped_by", "duration_ms", "tests_line", "guard_note", "ctx",
})
_LEAN_TOOLS = frozenset({
    "list_directory", "read_file", "read_lines", "read_outline", "search_code", "read_chunk",
    "query_context", "context_query", "write_file", "edit_file", "rename_file", "delete_file", "run_terminal",
    "run_terminal_elevated",
})


def structured_metadata(tool: str, payload: dict, *, source: str = "native") -> dict:
    """structuredContent of an answer. Native: metadata only, the body is in the text.
    Aggregated: the whole answer of the other server, without our telemetry."""
    out = {k: v for k, v in payload.items() if k not in _TELEMETRY_KEYS}
    if source == "aggregate":
        return out
    skip = NATIVE_BODY_KEYS.get(tool, ()) + ("ctx",)
    out = {k: v for k, v in out.items() if k not in skip}
    if tool in _LEAN_TOOLS:
        out = {k: v for k, v in out.items()
               if k not in _SAID_IN_TEXT and v is not False and v not in (None, "", [], {})}
    return out


def _entry_line(entry: Any) -> str:
    if not isinstance(entry, dict):
        return str(entry)
    if entry.get("type") == "dir":
        line = f"[DIR] {entry.get('name', '')}"
    else:
        line = f"{entry.get('name', '')} · {entry.get('size', 0)} B"
    mtime = entry.get("mtime")
    if mtime:  # like `ls -l`: the time for today's files, the date for older ones
        when = time.localtime(float(mtime))
        today = time.strftime("%Y-%m-%d", when) == time.strftime("%Y-%m-%d")
        line += f" · {time.strftime('%H:%M' if today else '%Y-%m-%d', when)}"
    stat = stat_label({k: v for k, v in entry.items() if k != "tokens_est"})  # the size already tells
    return f"{line} · {stat}" if stat else line


def symbol_rows(symbols: list[dict]) -> list[str]:
    """`3-9 def f(a)`, methods indented under their class; a search row starts with its file."""
    rows = []
    for s in symbols:
        first, last = s.get("line", 0), s.get("end_line") or s.get("line", 0)
        name = str(s.get("name") or "")
        sig = str(s.get("signature") or name)
        if "." in name and s.get("path"):  # a method found by search: say whose it is
            sig = f"{name.rsplit('.', 1)[0]}: {sig}"
        where = f"{first}-{last}" if last != first else str(first)
        rows.append(f"{s['path'] + ':' if s.get('path') else ''}{where} {sig}")
        rows += ["  " + r for r in symbol_rows(s.get("methods") or [])]
    return rows


def stat_label(stat: dict) -> str:
    """'~1200 tok · 90 linhas · minificado': what reading the file would cost."""
    parts = []
    if stat.get("tokens_est"):
        parts.append(f"~{stat['tokens_est']} tok")
    if stat.get("lines") is not None:
        parts.append(f"{stat['lines']} linhas")
    if stat.get("flag"):
        parts.append(str(stat["flag"]))
    return " · ".join(parts)


def native_body(tool: str, payload: dict) -> str:
    """The body fields of a native answer as plain text: file text verbatim, one line per
    entry or match."""
    parts: list[str] = []
    for key in NATIVE_BODY_KEYS.get(tool, ()):
        val = payload.get(key)
        if val is None or val == "" or val == [] or val == {}:
            continue
        if tool == "list_directory":
            label = {"added": "Novos:", "removed": "Removidos:", "changed": "Alterados:"}.get(key)
            rows = "\n".join(_entry_line(e) for e in val)
            parts.append(f"{label}\n{rows}" if label else rows)
        elif key in ("content", "diff", "description", "report", "anchor"):
            parts.append(str(val))
        elif key in ("stdout", "stderr"):
            # plain output needs no label; an error stream always says what it is
            parts.append(str(val) if key == "stdout" and not payload.get("stderr") else f"--- {key} ---\n{val}")
        elif key == "excerpt":
            parts.append(str(val))
        elif isinstance(val, list):
            if key == "symbols":
                parts.append("symbols:\n" + "\n".join(symbol_rows(val)))
            elif key in ("imports", "imported_by"):
                parts.append(f"{key}: {'; '.join(str(v) for v in val)}")
            elif key == "matches":
                parts.append("matches:\n" + "\n".join(f"{m['path']}\n{m['snippet']}" for m in val))
            elif key == "stats":
                parts.append("custo de leitura: " + "; ".join(f"{v['path']} {stat_label(v)}" for v in val))
            else:
                parts.append(f"{key}:\n" + "\n".join(v if isinstance(v, str) else _compact_json(v) for v in val))
        else:
            parts.append(f"{key}: {_compact_json(val)}")
    if tool == "search_code" and payload.get("imported_by"):
        parts.append("imported_by: " + "; ".join(f"{p} ← {', '.join(by)}" for p, by in payload["imported_by"].items()))
    return "\n".join(parts)


def short_text_summary(tool: str, payload: dict, *, source: str = "native") -> str:
    """Text block paired with structuredContent. Some web clients hand the model only this
    block, so it carries the content itself: aggregated answers and native ones."""
    if not isinstance(payload, dict):
        return str(payload)[:240]
    if source == "aggregate":
        return _aggregate_text(tool, payload)
    if tool == "read_terminal_log":
        return _chunk_page_text(payload)
    head = _native_head(tool, payload)
    warn = payload.get("budget_warning")
    if isinstance(warn, dict):
        head += (f" Aviso: orçamento horário de ~{warn.get('budget_tokens_per_hour')} tokens atingido "
                 f"(~{warn.get('used_tokens_est')} usados).")
    ctx = payload.get("ctx")
    con = payload.get("conflict")
    if isinstance(con, dict):
        head += f" Aviso: {con.get('first_ai')} alterou este arquivo há menos de 1 minuto; releia antes da próxima edição."
    if payload.get("encoding"):
        head += (" Arquivo binário: só leitura." if payload["encoding"] == "binário"
                 else f" Codificação {payload['encoding']}, mantida nas edições.")
    if payload.get("fallback_reason"):
        head += f" Busca semântica indisponível: {payload['fallback_reason']}"
    if isinstance(ctx, dict) and tool == "search_code":
        head += f" [context_id={ctx['id']}]"  # a file answer needs none: its hash is the handle
    body = native_body(tool, payload)
    if not body:
        return head or "Sem resultado."
    raw = body.encode("utf-8", errors="replace")
    if len(raw) > NATIVE_TEXT_MAX_BYTES:
        body = raw[:NATIVE_TEXT_MAX_BYTES].decode("utf-8", errors="ignore") + CUT_MARKER
        head += f" Resposta cortada: {len(raw)} B no total."
        if payload.get("chunk_id"):
            head += f" Conteúdo integral: read_file(path='{payload['chunk_id']}')."
    return f"{head}\n{body}" if head else body


def _native_head(tool: str, payload: dict) -> str:
    no_undo = " Sem cópia para desfazer." if payload.get("no_undo") else ""
    if payload.get("unchanged"):
        h = payload.get("content_hash") or payload.get("etag") or ""
        p = payload.get("path") or tool
        return f"Sem mudança em {p} (hash {h})."
    if payload.get("delta"):
        p = payload.get("path") or tool
        h = payload.get("content_hash") or payload.get("etag") or ""
        # A diff is only worth something on top of its base.
        return (f"Delta de {p} (hash {h}) sobre a revisão {payload.get('base_hash') or 'anterior'}. "
                "Se o conteúdo dessa revisão não está mais no seu contexto, releia sem if_none_match.")
    if tool == "read_chunk":
        note = f" {payload['stale']}" if payload.get("stale") else ""
        return (f"{payload.get('path')} {payload.get('chunk')} linhas {payload.get('start_line')}-"
                f"{payload.get('end_line')} (revisão {payload.get('content_hash')}).{note}")
    if tool in ("context_query", "query_context"):
        return str(payload.get("stale") or "")  # every block carries its own provenance line
    if tool == "get_config":
        lbl = payload.get("label") or payload.get("identity") or "IA"
        sc = ", ".join(payload.get("scopes") or []) or "nenhum"
        rt = payload.get("root") or "não configurada"
        n_tools = len(payload.get("tools") or [])
        head = f"Gatehouse ativo para {lbl}: {n_tools} ferramentas · escopos [{sc}] · pasta {rt}."
        if payload.get("workspace_scope") == "extended":
            head += " O dono também liberou caminhos fora dela."
        if payload.get("catalog_notice"):
            head += f" {payload['catalog_notice']}"
        if n_tools:
            head += f"\nFerramentas: {', '.join(payload['tools'])}."
        lim = payload.get("limits") or {}
        if lim:
            calls = " e ".join(f"{lim[k]}/{unit}" for k, unit in (("per_minute", "min"), ("per_hour", "h")) if lim.get(k))
            head += (f"\nLimites: {calls or 'sem teto de'} chamadas, arquivo {lim.get('max_file_bytes')} B, "
                     f"comando {lim.get('terminal_timeout')} s, perfil {payload.get('session_profile')}.")
        if payload.get("skills"):
            head += f"\nSkills: {', '.join(s['name'] for s in payload['skills'])}."
        return head
    if tool == "list_directory":
        p = payload.get("path") or "."
        n = len(payload.get("entries") or [])
        et = payload.get("etag") or ""
        head = f"Pasta {p}: {n} item(ns) (etag {et})."
        if payload.get("next_offset") is not None:
            head += f" Continue com list_directory(path='{p}', offset={payload['next_offset']})."
        return head
    if tool == "read_lines" or (tool == "read_file" and "symbols" not in payload):
        p = payload.get("path") or "arquivo"
        br = payload.get("bytes_read", 0)
        h = payload.get("content_hash") or ""
        if "start_line" in payload:
            head = f"{p} linhas {payload['start_line']}-{payload.get('end_line', payload['start_line'])} de {payload.get('total_lines', '?')} (hash {h})"
            if payload.get("next_start_line"):
                head += f". Continue com read_file(path='{p}', start_line={payload['next_start_line']})."
            return head
        total = payload.get("total_bytes")
        head = f"{p} (hash {h})" if br == total else f"{p}: {br} B de {total} B (hash {h})"
        if payload.get("next_offset") is not None:
            head += f". Continue com read_file(path='{p}', offset={payload['next_offset']})."
        return head
    if tool in ("read_outline", "read_file"):
        p = payload.get("path") or "arquivo"
        tl = payload.get("total_lines", 0)
        h = payload.get("content_hash") or ""
        return f"Estrutura de {p}, {tl} linhas (hash {h})"
    if tool == "search_code":
        q = payload.get("query") or ""
        nm = len(payload.get("matches") or [])
        ns = len(payload.get("symbols") or [])
        mode = payload.get("search_mode") or "texto"
        return f"Busca ({mode}) por '{q}': {ns} símbolo(s), {nm} trecho(s)."
    if tool == "write_file":
        p = payload.get("path") or "arquivo"
        bw = payload.get("bytes_written", 0)
        h = payload.get("content_hash") or ""
        return f"{p} gravado, {bw} B (hash {h})" + no_undo
    if tool == "edit_file":
        p = payload.get("path") or "arquivo"
        h = payload.get("content_hash") or ""
        return f"{p} editado (hash {h})" + no_undo + (f"\n{payload['applied']}" if payload.get("applied") else "")
    if tool == "rename_file":
        return f"Renomeado {payload.get('from', '')} para {payload.get('to', '')}." + no_undo
    if tool == "delete_file":
        if no_undo:
            return f"Arquivo {payload.get('path', '')} removido." + no_undo
        return f"Arquivo {payload.get('path', '')} removido (snapshot {payload.get('snapshot_id', '')})."
    if tool == "tool_describe":
        return str(payload.get("name") or "Tudo que esta conexão aceita:")
    if tool == "skill_list":
        return f"Catálogo de skills: {len(payload.get('skills') or [])} disponível(is)."
    if tool == "skill_load":
        sec = f" · seção {payload['section']}" if payload.get("section") else ""
        return f"Skill {payload.get('name', '')}{sec} carregada (hash {payload.get('content_hash', '')})."
    if tool == "skill_run":
        return f"Script {payload.get('script', '')} da skill {payload.get('name', '')}: {payload.get('verdict', payload.get('status', 'ok'))}."
    if tool in ("run_terminal", "run_job", "job_status", "job_cancel", "run_terminal_elevated"):
        head = f"{tool}: {payload['status']}. " if payload.get("status") else ""
        if payload.get("job_id"):
            head += f"job_id {payload['job_id']}. "
            if payload.get("status") == "running":
                head += f"Acompanhe com run_terminal(job_id='{payload['job_id']}'). "
        if payload.get("exit_code") is not None:
            head += f"Código de saída {payload['exit_code']}."
        head = head.strip() or f"{tool}: concluído."
        if payload.get("timed_out"):
            head += " Tempo esgotado; para tarefa longa use background=true."
        if payload.get("tests_line"):
            head += f" {payload['tests_line']}"
        if payload.get("message"):
            head += f" {payload['message']}"
        return head
    return f"{tool} concluído."


class ContentCache:
    """Single content-addressed cache serving deltas, freshness checks, and reads shared between connected AIs."""

    def __init__(self, max_entries: int = 512) -> None:
        self._lock = threading.RLock()
        self._max = max_entries
        # (identity, resource_key) -> {"hash": str, "text": str | None, "entries": list | None, "ts": float}
        self._per_id: collections.OrderedDict[tuple[str, str], dict] = collections.OrderedDict()
        # resource_key -> {"hash": str, "text": str | None, "entries": list | None, "by": str, "ts": float}
        self._quorum: collections.OrderedDict[str, dict] = collections.OrderedDict()

    def remember_text(self, identity: str, resource_key: str, content_hash: str, text: str) -> None:
        now = time.time()
        with self._lock:
            k = (identity, resource_key)
            self._per_id[k] = {"hash": content_hash, "text": text, "ts": now}
            self._per_id.move_to_end(k)
            while len(self._per_id) > self._max:
                self._per_id.popitem(last=False)
            self._quorum[resource_key] = {"hash": content_hash, "text": text, "by": identity, "ts": now}
            self._quorum.move_to_end(resource_key)
            while len(self._quorum) > self._max:
                self._quorum.popitem(last=False)

    def remember_dir(self, identity: str, resource_key: str, etag: str, entries: list[dict]) -> None:
        now = time.time()
        snap = [dict(e) for e in entries]
        with self._lock:
            k = (identity, resource_key)
            self._per_id[k] = {"hash": etag, "entries": snap, "ts": now}
            self._per_id.move_to_end(k)
            while len(self._per_id) > self._max:
                self._per_id.popitem(last=False)
            self._quorum[resource_key] = {"hash": etag, "entries": snap, "by": identity, "ts": now}
            self._quorum.move_to_end(resource_key)

    def get_previous_text(self, identity: str, resource_key: str, expected_hash: str = "") -> str | None:
        with self._lock:
            rec = self._per_id.get((identity, resource_key))
            if rec and rec.get("text") is not None:
                if not expected_hash or rec["hash"] == expected_hash:
                    return rec["text"]
            q = self._quorum.get(resource_key)
            if q and q.get("text") is not None:
                if not expected_hash or q["hash"] == expected_hash:
                    return q["text"]
            return None

    def get_previous_dir(self, identity: str, resource_key: str, expected_etag: str = "") -> list[dict] | None:
        with self._lock:
            rec = self._per_id.get((identity, resource_key))
            if rec and rec.get("entries") is not None:
                if not expected_etag or rec["hash"] == expected_etag:
                    return rec["entries"]
            q = self._quorum.get(resource_key)
            if q and q.get("entries") is not None:
                if not expected_etag or q["hash"] == expected_etag:
                    return q["entries"]
            return None

    def diff_text(self, old_text: str, new_text: str, label: str) -> str:
        lines = list(difflib.unified_diff(
            old_text.splitlines(), new_text.splitlines(),
            fromfile=f"a/{label}", tofile=f"b/{label}", n=2, lineterm="",
        ))
        return "\n".join(lines[:140])

    def diff_dir(self, old_entries: list[dict], new_entries: list[dict]) -> dict:
        old_map = {e["name"]: e for e in old_entries}
        new_map = {e["name"]: e for e in new_entries}
        added = [new_map[k] for k in sorted(set(new_map) - set(old_map))]
        removed = sorted(set(old_map) - set(new_map))
        changed = [
            new_map[k] for k in sorted(set(old_map) & set(new_map))
            if (old_map[k].get("size"), old_map[k].get("mtime"), old_map[k].get("type"))
            != (new_map[k].get("size"), new_map[k].get("mtime"), new_map[k].get("type"))
        ]
        return {"added": added, "removed": removed, "changed": changed}


CUT_MARKER = "…[cortado pelo Gatehouse]"


def _jlen(v: Any) -> int:
    return len(json.dumps(v, ensure_ascii=False).encode("utf-8"))


def _path_str(path: list) -> str:
    s = "$"
    for p in path:
        s += f"[{p}]" if isinstance(p, int) else f".{p}"
    return s


def _get_at(root: Any, path: list) -> Any:
    cur = root
    for p in path:
        cur = cur[p]
    return cur


def _largest_cuttable(node: Any, path: list, best: dict) -> int:
    """Walk the tree and return the serialized size of `node`. best["lt"] keeps the biggest
    list/text (preferred cuts); best["obj"] the biggest non-root object (last resort)."""
    def _offer(slot: str, size: int, kind: str) -> None:
        if best.get(slot) is None or size > best[slot][0]:
            best[slot] = (size, path, kind)
    if isinstance(node, dict):
        size = 2 + sum(_jlen(k) + 1 + _largest_cuttable(v, path + [k], best) for k, v in node.items())
        size += max(0, len(node) - 1)
        if len(node) >= 2:
            _offer("obj" if path else "root", size, "object")
        return size
    if isinstance(node, list):
        size = 2 + sum(_largest_cuttable(v, path + [i], best) for i, v in enumerate(node))
        size += max(0, len(node) - 1)
        if len(node) >= 2:
            _offer("lt", size, "list")
        return size
    size = _jlen(node)
    if isinstance(node, str) and len(node) >= 160:
        _offer("lt", size, "text")
    return size


def structured_truncate(body: dict, budget: int, *, max_rounds: int = 96) -> tuple[dict, list[dict]]:
    """Shrink `body` until its JSON fits `budget` bytes, never breaking JSON syntax.

    Halves the biggest list (keeps the first items), the biggest string (keeps its start,
    adds CUT_MARKER) or, as a last resort, the biggest object (keeps its first keys).
    Returns (cut_copy, cuts); each cut has path, kind, kept, total and `_full` (the
    original node, for paginated continuation)."""
    work = json.loads(json.dumps(body, ensure_ascii=False))
    cuts: dict[str, dict] = {}
    for _ in range(max_rounds):
        if _jlen(work) <= budget:
            break
        best: dict = {}
        _largest_cuttable(work, [], best)
        pick = best.get("lt") or best.get("obj") or best.get("root")
        if pick is None:
            break
        _size, path, kind = pick
        key = _path_str(path)
        orig = _get_at(body, path)
        parent = _get_at(work, path[:-1]) if path else None
        node = _get_at(work, path) if path else work
        if kind == "list":
            keep = max(1, len(node) // 2)
            new_node = node[:keep]
            total = len(orig)
        elif kind == "text":
            prev = cuts.get(key, {}).get("kept", len(orig))
            keep = max(80, prev // 2)
            new_node = orig[:keep] + CUT_MARKER
            total = len(orig)
        else:  # object
            keys = list(node.keys())
            keep = max(1, len(keys) // 2)
            new_node = {k: node[k] for k in keys[:keep]}
            total = len(orig) if isinstance(orig, dict) else len(keys)
        if path:
            parent[path[-1]] = new_node
        else:
            work = new_node
        if kind != "text":
            # Cuts recorded inside dropped items/keys are gone with them.
            n = len(path)
            for ck in list(cuts):
                cp = cuts[ck]["_path"]
                if len(cp) > n and cp[:n] == list(path):
                    step = cp[n]
                    gone = (step >= keep) if isinstance(step, int) and kind == "list" else (
                        kind == "object" and step not in new_node)
                    if gone:
                        cuts.pop(ck)
        cuts[key] = {"path": key, "kind": kind, "kept": keep, "total": total,
                     "unit": "itens" if kind == "list" else ("caracteres" if kind == "text" else "chaves"),
                     "_path": list(path), "_full": orig}
    out = []
    for c in cuts.values():
        c.pop("_path", None)
        out.append(c)
    return work, out


def _page_structured(log_id: str, full: Any, offset: int, limit: int) -> dict:
    """One page of a structurally cut node: list items, text characters or object keys."""
    off = max(0, int(offset or 0))
    if isinstance(full, list):
        cap = min(200, max(1, int(limit or 50)))
        items, used = [], 0
        for it in full[off:off + cap]:
            sz = _jlen(it)
            if items and used + sz > 16384:
                break
            items.append(it)
            used += sz
        nxt = off + len(items)
        return {"log_id": log_id, "kind": "list", "items": items, "offset": off,
                "returned": len(items), "total": len(full),
                "next_offset": nxt if nxt < len(full) else None}
    if isinstance(full, dict):
        keys = list(full.keys())
        cap = min(200, max(1, int(limit or 50)))
        part = {k: full[k] for k in keys[off:off + cap]}
        nxt = off + len(part)
        return {"log_id": log_id, "kind": "object", "entries": part, "offset": off,
                "returned": len(part), "total": len(keys),
                "next_offset": nxt if nxt < len(keys) else None}
    text = str(full)
    cap = min(16384, max(256, int(limit or 8192)))
    part = text[off:off + cap]
    nxt = off + len(part)
    return {"log_id": log_id, "kind": "text", "content": part, "offset": off,
            "returned": len(part), "total": len(text),
            "next_offset": nxt if nxt < len(text) else None}


class PayloadChunkStore:
    """Stores oversized normalized aggregate/skill payloads so AIs can page them on demand."""

    def __init__(self, home: Path) -> None:
        self.dir = home / "logs" / "chunks"
        self.dir.mkdir(parents=True, exist_ok=True)

    def summarize_if_large(
        self,
        payload: Any,
        *,
        max_bytes: int = DEFAULT_AGGREGATE_MAX_BYTES,
        head_lines: int = 18,
        tail_lines: int = 12,
    ) -> tuple[dict, bool, int]:
        """If the payload JSON exceeds max_bytes, cut it STRUCTURALLY.

        The returned object is always valid, complete JSON with the original shape: long
        lists keep their first items, long strings keep their beginning, and every cut is
        listed under `cuts` with how much was kept and a paginated continuation
        (read_terminal_log with the cut's own log_id, offset and limit). Nothing is ever
        split in the middle of a JSON token. The full payload stays on disk under
        `chunk_id` for byte-by-byte reading. A cut is NOT economy: callers must not count
        the omitted bytes as savings.
        """
        raw_str = json.dumps(payload, ensure_ascii=False) if not isinstance(payload, str) else payload
        raw_bytes = raw_str.encode("utf-8", errors="replace")
        orig_len = len(raw_bytes)
        if orig_len <= max_bytes:
            return (payload if isinstance(payload, dict) else {"value": payload}), False, orig_len

        chunk_id = f"chk_{int(time.time())}_{secrets.token_hex(4)}"
        (self.dir / f"{chunk_id}.txt").write_bytes(raw_bytes)
        body = payload if isinstance(payload, dict) else {"value": payload}
        # Room for the cut report itself (≈ 200 bytes per cut, a handful of cuts).
        cut_body, cuts = structured_truncate(body, max(512, max_bytes - 1200))
        report = []
        for i, c in enumerate(cuts[:12]):
            sub_id = f"{chunk_id}_c{i}"
            (self.dir / f"{sub_id}.json").write_text(
                json.dumps(c.pop("_full"), ensure_ascii=False), encoding="utf-8")
            c["continue_with"] = {"tool": "read_file",
                                  "arguments": {"path": sub_id, "offset": c["kept"],
                                                "limit": 8192 if c["kind"] == "text" else 50}}
            report.append(c)
        out = dict(cut_body)
        out["summarized"] = True
        out["truncated"] = True
        out["truncation"] = {
            "marker": CUT_MARKER,
            "original_bytes": orig_len,
            "cuts": report,
            "cuts_total": len(cuts),
            "chunk_id": chunk_id,
            "how_to_continue": (
                "Resposta cortada por tamanho, sem partir o JSON. Cada corte em 'cuts' diz quanto veio "
                "e traz 'continue_with' para buscar o resto por páginas. O conteúdo integral, em bytes, "
                f"está em read_file(path='{chunk_id}')."
            ),
        }
        out["chunk_id"] = chunk_id
        out["returned_bytes"] = len(json.dumps(out, ensure_ascii=False).encode("utf-8"))
        return out, True, orig_len

    def store_text(self, text: str) -> str:
        """Keep a full text on disk so it can be paged with read_terminal_log."""
        chunk_id = f"chk_{int(time.time())}_{secrets.token_hex(4)}"
        (self.dir / f"{chunk_id}.txt").write_bytes(text.encode("utf-8", errors="replace"))
        return chunk_id

    def read_chunk(self, chunk_id: str,*, offset: int = 0, limit: int = 16384) -> dict | None:
        if not chunk_id or not chunk_id.startswith("chk_") or "/" in chunk_id or "\\" in chunk_id or ".." in chunk_id:
            return None
        sp = self.dir / f"{chunk_id}.json"
        if sp.is_file():
            return _page_structured(chunk_id, json.loads(sp.read_text(encoding="utf-8")), offset, limit)
        p = self.dir / f"{chunk_id}.txt"
        if not p.is_file():
            return None
        data = p.read_bytes()
        off = max(0, int(offset or 0))
        cap = min(262144, max(256, int(limit or 16384)))
        part = data[off:off + cap]
        return {
            "log_id": chunk_id,
            "content": part.decode("utf-8", errors="replace"),
            "offset": off,
            "bytes_read": len(part),
            "total_bytes": len(data),
            "truncated": (off + len(part)) < len(data),
        }


class SessionGuard:
    """Per-session byte budget + deterministic anti-loop circuit breaker (Item 37 & A7)."""

    def __init__(self, *, default_byte_budget: int = DEFAULT_SESSION_BYTE_BUDGET,
                 loop_threshold: int = LOOP_BREAKER_THRESHOLD) -> None:
        self._lock = threading.Lock()
        self.default_byte_budget = default_byte_budget
        self.loop_threshold = loop_threshold
        self._session_bytes: dict[str, int] = {}
        # session -> {token: reserved bytes} for calls that are running right now
        self._inflight: dict[str, dict[str, int]] = {}
        # identity -> (fingerprint, consecutive_count, last_ts)
        self._last_fp: dict[str, tuple[str, int, float]] = {}

    def check_session_budget(self, session_key: str, *, limit_bytes: int | None = None) -> tuple[bool, int, int]:
        cap = int(limit_bytes) if (limit_bytes and limit_bytes > 0) else self.default_byte_budget
        with self._lock:
            used = self._session_bytes.get(session_key, 0)
            return used < cap, used, cap

    def reserve(self, session_key: str, estimate: int, *,
                limit_bytes: int | None = None) -> tuple[str | None, int, int]:
        """Atomic byte reservation BEFORE execution. Counts what was
        already spent plus what concurrent calls have reserved; refuses when nothing is
        left, so N parallel calls cannot all pass a check that only one of them fits.
        Returns (token or None, committed_bytes, cap)."""
        cap = int(limit_bytes) if (limit_bytes and limit_bytes > 0) else self.default_byte_budget
        with self._lock:
            used = self._session_bytes.get(session_key, 0)
            held = self._inflight.setdefault(session_key, {})
            committed = used + sum(held.values())
            if committed >= cap:
                return None, committed, cap
            amount = max(1, min(int(estimate), cap - committed))
            token = secrets.token_hex(6)
            held[token] = amount
            return token, committed, cap

    def settle(self, session_key: str, token: str | None) -> None:
        """Drop a reservation (the real bytes are added by add_session_bytes)."""
        if not token:
            return
        with self._lock:
            held = self._inflight.get(session_key)
            if held is not None:
                held.pop(token, None)
                if not held:
                    self._inflight.pop(session_key, None)

    def add_session_bytes(self, session_key: str, byte_count: int) -> int:
        with self._lock:
            cur = self._session_bytes.get(session_key, 0) + max(0, int(byte_count))
            self._session_bytes[session_key] = cur
            return cur

    def reset_session(self, session_key: str) -> None:
        with self._lock:
            self._session_bytes.pop(session_key, None)

    def check_and_record_loop(self, identity: str, tool: str, args: dict, result_hash: str) -> tuple[bool, int]:
        """Returns (tripped, repeat_count). Resets immediately when tool/args/result changes."""
        if tool in _LOOP_EXEMPT_TOOLS or args.get("if_none_match"):
            return False, 0
        args_h = sha256_short(json.dumps(args, sort_keys=True, ensure_ascii=False))
        fp = f"{tool}:{args_h}:{result_hash}"
        now = time.monotonic()
        with self._lock:
            prev = self._last_fp.get(identity)
            if prev and prev[0] == fp and (now - prev[2]) <= 120.0:
                cnt = prev[1] + 1
            else:
                cnt = 1
            self._last_fp[identity] = (fp, cnt, now)
            return cnt >= self.loop_threshold, cnt

    def clear_loop(self, identity: str) -> None:
        with self._lock:
            self._last_fp.pop(identity, None)


class WireInspector:
    """Local wire inspector ring buffer for Configurações diagnostics (A8 & Item 38)."""

    def __init__(self, maxlen: int = 100) -> None:
        self._lock = threading.Lock()
        self._items: collections.deque[dict] = collections.deque(maxlen=maxlen)

    def record(
        self,
        *,
        identity: str,
        tool: str,
        source: str,
        status: str,
        latency_ms: float,
        req_bytes: int,
        resp_bytes: int,
        wire_bytes: int,
        baseline_bytes: int,
        bytes_saved: int,
        delta_hit: bool = False,
        redacted_count: int = 0,
    ) -> dict:
        entry = {
            "ts": round(time.time(), 3),
            "identity": identity,
            "tool": tool,
            "source": source,
            "status": status,
            "latency_ms": round(float(latency_ms), 2),
            "req_bytes": int(req_bytes),
            "resp_bytes": int(resp_bytes),
            "wire_bytes": int(wire_bytes),
            "baseline_bytes": int(baseline_bytes),
            "bytes_saved": int(bytes_saved),
            "delta_hit": bool(delta_hit),
            "redacted_count": int(redacted_count),
        }
        with self._lock:
            self._items.append(entry)
        return entry

    def recent(self, limit: int = 40) -> list[dict]:
        with self._lock:
            return list(reversed(list(self._items)[-limit:]))
