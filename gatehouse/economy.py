"""Token Economy — Phase 1 (pure Python stdlib, zero external dependencies).

Implements:
  1. Per-call telemetry (measured bytes_in/out/saved + calibrated ~tokens_saved)
     stored in SQLite with composite (identity, ts) index.
  2. Progressive disclosure: AST/regex structural outline (read_outline),
     line-sliced reading (read_lines), compact unified_diff, and smart
     terminal truncation with on-demand log inspection (read_terminal_log).
  3. Local hybrid search (search_code): disposable index.db with SQLite FTS5
     (BM25) + AST symbols table + cached outlines.
  4. Per-identity hourly token budgets (warn | soft_block).
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import envelope

# Calibrated bytes-per-token factors by model family (code + PT-BR blend).
# Always surfaced as estimated (~tokens), NEVER exact billing counts.
MODEL_BYTES_PER_TOKEN: dict[str, float] = {
    "claude": 3.6,
    "gpt": 3.8,
    "gemini": 4.0,
    "default": 3.8,
}

INDEX_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "target", "dist", "build", ".gatehouse", ".mypy_cache", ".pytest_cache",
}
INDEX_TEXT_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".c", ".h", ".cpp", ".hpp",
    ".java", ".cs", ".rb", ".php", ".sh", ".ps1", ".sql", ".json", ".toml", ".yaml",
    ".yml", ".md", ".txt", ".html", ".css", ".xml", ".ini", ".cfg",
}
MAX_INDEX_FILE_BYTES = 512 * 1024

_GENERIC_SYM_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:pub\s+)?"
    r"(?:(class|interface|struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"|(func|fn|function|def)\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*))",
)
_MD_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")


def model_family_for(identity: str, label: str = "") -> str:
    low = f"{identity} {label}".lower()
    if "claude" in low or "anthropic" in low:
        return "claude"
    if "gpt" in low or "chatgpt" in low or "openai" in low:
        return "gpt"
    if "gemini" in low or "google" in low:
        return "gemini"
    return "default"


def estimate_tokens(byte_count: int, family: str = "default") -> int:
    if byte_count <= 0:
        return 0
    factor = MODEL_BYTES_PER_TOKEN.get(family, MODEL_BYTES_PER_TOKEN["default"])
    return max(1, int(round(byte_count / factor)))


# ------------------------------------------------------------------ 1. Telemetry & Budget Ledger
class EconomyLedger:
    """SQLite-backed per-call economy telemetry with (identity, ts) index."""

    def __init__(self, home: Path) -> None:
        self.db_path = home / "audit" / "economy.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._inflight_cv = threading.Condition()
        self._inflight: dict[int, tuple[int, dict]] = {}
        self._seq = 0
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        # journal_mode=WAL is persistent in the file (set once in _init_db).
        con = sqlite3.connect(str(self.db_path), timeout=5.0)
        con.execute("PRAGMA synchronous=NORMAL")
        return con

    # -- Deferred rows: one write per call, after the HTTP layer knows
    #    the real wire size. Readers wait for rows still in flight, so nothing is missed.
    def defer(self, econ_kwargs: dict) -> int:
        with self._inflight_cv:
            self._seq += 1
            self._inflight[self._seq] = (threading.get_ident(), econ_kwargs)
            return self._seq

    def commit_deferred(self, token: int, wire_bytes: int) -> None:
        with self._inflight_cv:
            entry = self._inflight.get(token)
        kw = entry[1] if entry else None
        if kw is not None:
            try:
                kw = dict(kw)
                kw["wire_bytes"] = max(0, int(wire_bytes))
                self.record(**kw)
            finally:
                with self._inflight_cv:
                    self._inflight.pop(token, None)
                    self._inflight_cv.notify_all()

    def _settle(self, timeout: float = 2.0) -> None:
        deadline = time.monotonic() + timeout
        me = threading.get_ident()
        with self._inflight_cv:
            # Rows of this same thread (a JSON-RPC batch still being answered) never block it.
            while any(tid != me for tid, _ in self._inflight.values()):
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self._inflight_cv.wait(left)

    def _init_db(self) -> None:
        with self._lock:
            con0 = sqlite3.connect(str(self.db_path), timeout=5.0)
            try:
                con0.execute("PRAGMA journal_mode=WAL")
            finally:
                con0.close()
            con = self._connect()
            try:
                con.executescript("""
                    CREATE TABLE IF NOT EXISTS economy_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        identity TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        bytes_in INTEGER NOT NULL,
                        bytes_out INTEGER NOT NULL,
                        bytes_saved INTEGER NOT NULL,
                        tokens_in_est INTEGER NOT NULL DEFAULT 0,
                        tokens_out_est INTEGER NOT NULL,
                        tokens_saved_est INTEGER NOT NULL,
                        economy_basis TEXT NOT NULL,
                        model_family TEXT NOT NULL,
                        target_path TEXT NOT NULL DEFAULT '',
                        reuse_saved_bytes INTEGER NOT NULL DEFAULT 0,
                        wire_bytes INTEGER NOT NULL DEFAULT 0,
                        latency_ms REAL NOT NULL DEFAULT 0,
                        delta_hit INTEGER NOT NULL DEFAULT 0,
                        source TEXT NOT NULL DEFAULT 'native',
                        flow TEXT NOT NULL DEFAULT ''
                    );
                    CREATE INDEX IF NOT EXISTS idx_econ_ident_ts
                        ON economy_events(identity, ts);
                """)
                cols = {r[1] for r in con.execute("PRAGMA table_info(economy_events)").fetchall()}
                for cname, ddl in (
                    ("tokens_in_est", "INTEGER NOT NULL DEFAULT 0"),
                    ("target_path", "TEXT NOT NULL DEFAULT ''"),
                    ("reuse_saved_bytes", "INTEGER NOT NULL DEFAULT 0"),
                    ("wire_bytes", "INTEGER NOT NULL DEFAULT 0"),
                    ("latency_ms", "REAL NOT NULL DEFAULT 0"),
                    ("delta_hit", "INTEGER NOT NULL DEFAULT 0"),
                    ("source", "TEXT NOT NULL DEFAULT 'native'"),
                    ("flow", "TEXT NOT NULL DEFAULT ''"),
                ):
                    if cname not in cols:
                        con.execute(f"ALTER TABLE economy_events ADD COLUMN {cname} {ddl}")
                con.commit()
            finally:
                con.close()

    @staticmethod
    def compute(identity: str, tool: str, *, bytes_in: int, bytes_out: int,
                bytes_saved: int = 0, economy_basis: str = "measured_io",
                label: str = "", reuse_saved_bytes: int = 0,
                latency_ms: float = 0.0, delta_hit: bool = False,
                source: str = "native", **_ignored) -> dict:
        """Pure computation of the economy block (no I/O). Token counts are an ESTIMATE
        (bytes ÷ bytes-per-token of the model family); the panel shows that base."""
        fam = model_family_for(identity, label)
        b_in = max(0, int(bytes_in))
        b_out = max(0, int(bytes_out))
        b_sav = max(0, int(bytes_saved))
        return {
            "bytes_in": b_in,
            "bytes_out": b_out,
            "bytes_saved": b_sav,
            "reuse_saved_bytes": max(0, int(reuse_saved_bytes)),
            "tokens_in_est": estimate_tokens(b_in, fam),
            "tokens_out_est": estimate_tokens(b_out, fam),
            "tokens_saved_est": estimate_tokens(b_sav, fam),
            "economy_basis": economy_basis,
            "model_family": fam,
            "delta_hit": bool(delta_hit),
            "source": str(source or "native")[:40],
            "latency_ms": round(max(0.0, float(latency_ms or 0.0)), 2),
        }

    def record(self, identity: str, tool: str, *, bytes_in: int, bytes_out: int,
               bytes_saved: int = 0, economy_basis: str = "measured_io",
               label: str = "", target_path: str = "", reuse_saved_bytes: int = 0,
               wire_bytes: int = 0, latency_ms: float = 0.0, delta_hit: bool = False,
               source: str = "native", flow: str = "") -> dict:
        """Persist one call. `wire_bytes` = request + response as they crossed the socket
        (status line, headers, body as sent); 0 = call made without the HTTP layer."""
        econ = self.compute(identity, tool, bytes_in=bytes_in, bytes_out=bytes_out,
                            bytes_saved=bytes_saved, economy_basis=economy_basis, label=label,
                            reuse_saved_bytes=reuse_saved_bytes, latency_ms=latency_ms,
                            delta_hit=delta_hit, source=source)
        w_bytes = max(0, int(wire_bytes or 0))
        flw = str(flow or tool)[:60]
        ts = round(time.time(), 3)
        tpath = str(target_path or "")[:260]
        with self._lock:
            con = self._connect()
            try:
                cur = con.execute(
                    """INSERT INTO economy_events
                       (ts, identity, tool, bytes_in, bytes_out, bytes_saved,
                        tokens_in_est, tokens_out_est, tokens_saved_est,
                        economy_basis, model_family, target_path, reuse_saved_bytes,
                        wire_bytes, latency_ms, delta_hit, source, flow)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (ts, identity, tool, econ["bytes_in"], econ["bytes_out"], econ["bytes_saved"],
                     econ["tokens_in_est"], econ["tokens_out_est"], econ["tokens_saved_est"],
                     economy_basis, econ["model_family"], tpath, econ["reuse_saved_bytes"], w_bytes,
                     econ["latency_ms"], 1 if delta_hit else 0, econ["source"], flw),
                )
                event_id = int(cur.lastrowid or 0)
                con.commit()
            finally:
                con.close()
        econ["event_id"] = event_id
        econ["wire_bytes"] = w_bytes or None
        return econ

    def hourly_tokens_used(self, identity: str, *, now: float | None = None) -> int:
        self._settle()
        cutoff = (now if now is not None else time.time()) - 3600.0
        with self._lock:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT COALESCE(SUM(tokens_in_est + tokens_out_est), 0) FROM economy_events WHERE identity = ? AND ts >= ?",
                    (identity, cutoff),
                ).fetchone()
                return int(row[0] or 0)
            finally:
                con.close()

    def summary(self, *, hours: float = 24.0) -> dict:
        self._settle()
        cutoff = time.time() - hours * 3600.0
        with self._lock:
            con = self._connect()
            try:
                tot = con.execute(
                    """SELECT COUNT(*), COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0),
                              COALESCE(SUM(bytes_saved),0), COALESCE(SUM(tokens_in_est),0),
                              COALESCE(SUM(tokens_out_est),0), COALESCE(SUM(tokens_saved_est),0)
                       FROM economy_events WHERE ts >= ?""",
                    (cutoff,),
                ).fetchone()
                wire_row = con.execute(
                    """SELECT COALESCE(SUM(wire_bytes),0),
                              COALESCE(SUM(CASE WHEN wire_bytes > 0 THEN 1 ELSE 0 END),0),
                              COALESCE(SUM(CASE WHEN economy_basis LIKE '%truncated' THEN 1 ELSE 0 END),0)
                       FROM economy_events WHERE ts >= ?""",
                    (cutoff,),
                ).fetchone()
                by_id_rows = con.execute(
                    """SELECT identity, model_family, COUNT(*), SUM(bytes_in), SUM(bytes_out),
                              SUM(bytes_saved), SUM(tokens_in_est), SUM(tokens_out_est), SUM(tokens_saved_est)
                       FROM economy_events WHERE ts >= ?
                       GROUP BY identity ORDER BY SUM(bytes_saved) DESC""",
                    (cutoff,),
                ).fetchall()
                recent_rows = con.execute(
                    """SELECT ts, identity, tool, bytes_out, bytes_saved, tokens_saved_est, economy_basis
                       FROM economy_events WHERE ts >= ? AND bytes_saved > 0
                       ORDER BY ts DESC LIMIT 15""",
                    (cutoff,),
                ).fetchall()
                dedup_rows = con.execute(
                    """SELECT identity, model_family, target_path, bytes_out, bytes_saved
                       FROM economy_events WHERE ts >= ? AND bytes_saved > 0
                       ORDER BY ts ASC""",
                    (cutoff,),
                ).fetchall()
            finally:
                con.close()

        # Honest session aggregation without double-counting per file:
        # First partial read of (identity, target_path) establishes the file baseline (bytes_out + bytes_saved);
        # subsequent partial reads of the same file only subtract their new bytes_out from net savings.
        per_file: dict[tuple[str, str], dict] = {}
        non_file_saved = 0
        non_file_tok = 0
        for ident, fam, tpath, bout, bsav in dedup_rows:
            bout, bsav = int(bout), int(bsav)
            if not tpath:
                non_file_saved += bsav
                non_file_tok += estimate_tokens(bsav, fam)
                continue
            key = (ident, tpath)
            st = per_file.get(key)
            if st is None:
                per_file[key] = {"baseline": bout + bsav, "read": bout, "family": fam}
            else:
                st["baseline"] = max(st["baseline"], bout + bsav)
                st["read"] += bout
        sess_bytes_saved = non_file_saved
        sess_tok_saved = non_file_tok
        for st in per_file.values():
            net = max(0, st["baseline"] - st["read"])
            sess_bytes_saved += net
            sess_tok_saved += estimate_tokens(net, st["family"])

        calls, b_in, b_out, b_sav, t_in, t_out, t_sav = [int(x or 0) for x in tot]
        gross = b_out + b_sav
        pct = round((b_sav / gross) * 100.0, 1) if gross > 0 else 0.0
        return {
            "window_hours": hours,
            "calls": calls,
            "bytes_in": b_in,
            "bytes_out": b_out,
            "bytes_saved": b_sav,
            "tokens_in_est": t_in,
            "tokens_out_est": t_out,
            "tokens_saved_est": t_sav,
            "savings_pct": pct,
            "savings_basis_label": "vs leitura integral a cada chamada",
            "tokens_estimate_basis": "estimativa: bytes ÷ " + " · ".join(
                f"{v:g} B/token ({k if k != 'default' else 'outros'})"
                for k, v in MODEL_BYTES_PER_TOKEN.items()).replace(".", ","),
            "wire_bytes": int(wire_row[0] or 0),
            "wire_calls_measured": int(wire_row[1] or 0),
            "truncated_calls": int(wire_row[2] or 0),
            "session_bytes_saved": sess_bytes_saved,
            "session_tokens_saved_est": sess_tok_saved,
            "by_identity": [
                {
                    "identity": r[0], "model_family": r[1], "calls": int(r[2]),
                    "bytes_in": int(r[3]), "bytes_out": int(r[4]),
                    "bytes_saved": int(r[5]), "tokens_in_est": int(r[6]),
                    "tokens_out_est": int(r[7]), "tokens_saved_est": int(r[8]),
                }
                for r in by_id_rows
            ],
            "recent_savings": [
                {
                    "ts": r[0], "identity": r[1], "tool": r[2],
                    "bytes_out": int(r[3]), "bytes_saved": int(r[4]),
                    "tokens_saved_est": int(r[5]), "economy_basis": r[6],
                }
                for r in recent_rows
            ],
        }

    def trends(self, *, days: int = 7, now: float | None = None) -> dict:
        """Measured bytes saved per AI across day (24h) and week (N days), with declared basis."""
        self._settle()
        n_days = max(1, min(30, int(days or 7)))
        ts_now = float(now) if now is not None else time.time()
        day_cutoff = ts_now - 86400.0
        week_cutoff = ts_now - (n_days * 86400.0)
        # Build chronological list of local YYYY-MM-DD labels ending today
        day_labels = [
            time.strftime("%Y-%m-%d", time.localtime(ts_now - (offset * 86400.0)))
            for offset in range(n_days - 1, -1, -1)
        ]
        day_set = set(day_labels)
        with self._lock:
            con = self._connect()
            try:
                rows = con.execute(
                    """SELECT ts, identity, model_family, bytes_saved, bytes_out, tokens_saved_est
                       FROM economy_events WHERE ts >= ? ORDER BY ts ASC""",
                    (week_cutoff,),
                ).fetchall()
            finally:
                con.close()

        per_id: dict[str, dict] = {}
        day_total = 0
        week_total = 0
        for ts, ident, fam, bsav, bout, tsav in rows:
            bsav, bout, tsav = int(bsav or 0), int(bout or 0), int(tsav or 0)
            rec = per_id.setdefault(ident, {
                "identity": ident,
                "model_family": fam,
                "day_bytes_saved": 0,
                "day_tokens_saved_est": 0,
                "day_calls": 0,
                "week_bytes_saved": 0,
                "week_tokens_saved_est": 0,
                "week_calls": 0,
                "week_bytes_out": 0,
                "_daily": {d: {"date": d, "bytes_saved": 0, "calls": 0} for d in day_labels},
            })
            rec["week_bytes_saved"] += bsav
            rec["week_tokens_saved_est"] += tsav
            rec["week_bytes_out"] += bout
            rec["week_calls"] += 1
            week_total += bsav
            if float(ts) >= day_cutoff:
                rec["day_bytes_saved"] += bsav
                rec["day_tokens_saved_est"] += tsav
                rec["day_calls"] += 1
                day_total += bsav
            dkey = time.strftime("%Y-%m-%d", time.localtime(float(ts)))
            if dkey in day_set:
                rec["_daily"][dkey]["bytes_saved"] += bsav
                rec["_daily"][dkey]["calls"] += 1

        by_identity = []
        for rec in sorted(per_id.values(), key=lambda x: (-x["week_bytes_saved"], -x["week_calls"], x["identity"])):
            daily_map = rec.pop("_daily")
            rec["daily"] = [daily_map[d] for d in day_labels]
            by_identity.append(rec)

        return {
            "days": n_days,
            "basis_label": "bytes poupados medidos vs leitura integral a cada chamada",
            "day_total_bytes_saved": day_total,
            "week_total_bytes_saved": week_total,
            "day_labels": day_labels,
            "by_identity": by_identity,
            "by_flow": self.by_flow(hours=n_days * 24.0),
        }

    def by_flow(self, *, hours: float = 168.0) -> list[dict]:
        """Per-flow measured economy & wire stats (Item 15 & Item 38)."""
        self._settle()
        cutoff = time.time() - hours * 3600.0
        with self._lock:
            con = self._connect()
            try:
                rows = con.execute(
                    """SELECT COALESCE(NULLIF(flow, ''), tool) AS fl, source,
                              COUNT(*), SUM(bytes_in), SUM(bytes_out), SUM(wire_bytes),
                              SUM(bytes_saved), SUM(delta_hit), AVG(latency_ms)
                       FROM economy_events WHERE ts >= ?
                       GROUP BY fl, source
                       ORDER BY SUM(bytes_saved) DESC, COUNT(*) DESC LIMIT 30""",
                    (cutoff,),
                ).fetchall()
            finally:
                con.close()
        out = []
        for fl, src, cnt, bin_, bout, wb, bsav, dhits, avg_lat in rows:
            bout_i, bsav_i = int(bout or 0), int(bsav or 0)
            base_i = bout_i + bsav_i
            red = round((bsav_i / base_i) * 100.0, 1) if base_i > 0 else 0.0
            out.append({
                "flow": str(fl),
                "source": str(src or "native"),
                "calls": int(cnt or 0),
                "req_bytes": int(bin_ or 0),
                "resp_bytes": bout_i,
                # Real bytes on the wire (request + response bodies, as sent), only for
                # calls the HTTP layer measured; never a copy of resp_bytes.
                "wire_bytes": int(wb or 0),
                "baseline_bytes": base_i,
                "bytes_saved": bsav_i,
                "reduction_pct": red,
                "delta_hits": int(dhits or 0),
                "avg_latency_ms": round(float(avg_lat or 0.0), 1),
            })
        return out


# ------------------------------------------------------------------ 2. Progressive Disclosure
def extract_outline_text(path: Path, text: str) -> dict:
    """Deterministic structural outline via Python AST or fast regex."""
    lines = text.splitlines()
    total_lines = len(lines)
    total_bytes = len(text.encode("utf-8"))
    ext = path.suffix.lower()
    imports: list[str] = []
    symbols: list[dict] = []

    if ext == ".py":
        try:
            tree = ast.parse(text)
            for node in tree.body:
                if isinstance(node, ast.Import):
                    imports.extend(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    imports.append(f"from {mod} import {', '.join(a.name for a in node.names[:6])}")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = [a.arg for a in node.args.args]
                    sig = f"{'async ' if isinstance(node, ast.AsyncFunctionDef) else ''}def {node.name}({', '.join(args)})"
                    symbols.append({
                        "kind": "function", "name": node.name, "signature": sig,
                        "line": node.lineno, "end_line": getattr(node, "end_lineno", node.lineno),
                    })
                elif isinstance(node, ast.ClassDef):
                    methods = []
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            margs = [a.arg for a in item.args.args]
                            methods.append({
                                "kind": "method", "name": item.name,
                                "signature": f"def {item.name}({', '.join(margs)})",
                                "line": item.lineno, "end_line": getattr(item, "end_lineno", item.lineno),
                            })
                    symbols.append({
                        "kind": "class", "name": node.name, "signature": f"class {node.name}",
                        "line": node.lineno, "end_line": getattr(node, "end_lineno", node.lineno),
                        "methods": methods,
                    })
        except SyntaxError:
            pass

    if not symbols:
        if ext == ".md":
            for idx, ln in enumerate(lines, 1):
                m = _MD_HEADING_RE.match(ln)
                if m:
                    symbols.append({"kind": f"h{len(m.group(1))}", "name": m.group(2), "signature": ln.strip()[:120],
                                    "line": idx, "end_line": idx})
        else:
            for idx, ln in enumerate(lines, 1):
                m = _GENERIC_SYM_RE.match(ln)
                if m:
                    kind = m.group(1) or m.group(3) or "symbol"
                    name = m.group(2) or m.group(4) or ""
                    symbols.append({"kind": kind, "name": name, "signature": ln.strip()[:120],
                                    "line": idx, "end_line": idx})

    return {
        "total_lines": total_lines,
        "total_bytes": total_bytes,
        "imports": imports[:40],
        "symbols": symbols[:200],
    }


def slice_lines(text: str, start_line: int = 1, end_line: int | None = None,
                max_lines: int = 400) -> dict:
    lines = text.splitlines(keepends=True)
    total_lines = len(lines)
    total_bytes = len(text.encode("utf-8"))
    s = max(1, int(start_line or 1))
    e = min(total_lines, int(end_line) if end_line else (s + max_lines - 1))
    if e < s:
        e = min(total_lines, s)
    if (e - s + 1) > max_lines:
        e = s + max_lines - 1
    chunk = "".join(lines[s - 1:e])
    chunk_bytes = len(chunk.encode("utf-8"))
    return {
        "content": chunk,
        "start_line": s,
        "end_line": e,
        "total_lines": total_lines,
        "total_bytes": total_bytes,
        "bytes_read": chunk_bytes,
        "bytes_saved": max(0, total_bytes - chunk_bytes),
    }


def compact_diff(old_text: str, new_text: str, filename: str, *, context: int = 2) -> str:
    diff_lines = list(difflib.unified_diff(
        old_text.splitlines(), new_text.splitlines(),
        fromfile=f"a/{filename}", tofile=f"b/{filename}", n=context, lineterm="",
    ))
    return "\n".join(diff_lines[:120])


# ------------------------------------------------------------------ Terminal smart truncation + log store
class TerminalLogStore:
    """Stores full terminal outputs so smart-truncated results can be inspected on demand."""

    def __init__(self, home: Path) -> None:
        self.dir = home / "logs" / "terminal"
        self.dir.mkdir(parents=True, exist_ok=True)

    def smart_truncate(self, text: str, *, max_bytes: int = 6144) -> tuple[str, dict]:
        """Long output: repeated lines grouped, error lines literal, full text kept for paging."""
        raw_bytes = text.encode("utf-8", errors="replace")
        total_bytes = len(raw_bytes)
        if total_bytes <= max_bytes:
            return text, {"truncated": False, "total_bytes": total_bytes, "bytes_saved": 0, "log_id": None}
        log_id = f"chk_{int(time.time())}_{secrets.token_hex(4)}"
        (self.dir / f"{log_id}.log").write_bytes(raw_bytes)
        total_lines = len(text.splitlines())
        body, errors_out = envelope.condense_output(text, limit=max_bytes)
        omitted = max(0, total_lines - len(body.splitlines()))
        head = (f"[{total_lines} linhas, {total_bytes} B no original; {omitted} linhas omitidas do texto abaixo "
                f"(agrupadas ×N ou cortadas). Saída completa: read_file(path='{log_id}')]")
        if errors_out:
            head += f" [ATENÇÃO: {errors_out} linhas de erro não couberam aqui; leia a saída completa]"
        compact = f"{head}\n{body}"
        return compact, {
            "truncated": True,
            "log_id": log_id,
            "total_bytes": total_bytes,
            "total_lines": total_lines,
            "bytes_saved": max(0, total_bytes - len(compact.encode("utf-8"))),
        }

    def read_log(self, log_id: str, *, offset: int = 0, limit: int = 16384) -> dict:
        if not log_id or "/" in log_id or "\\" in log_id or ".." in log_id:
            raise ValueError("log_id inválido.")
        p = self.dir / f"{log_id}.log"
        if not p.is_file():
            raise FileNotFoundError(f"Log de terminal '{log_id}' não encontrado.")
        data = p.read_bytes()
        off = max(0, int(offset or 0))
        cap = min(262144, max(256, int(limit or 16384)))
        chunk = data[off:off + cap]
        return {
            "log_id": log_id,
            "content": chunk.decode("utf-8", errors="replace"),
            "offset": off,
            "bytes_read": len(chunk),
            "total_bytes": len(data),
            "truncated": (off + len(chunk)) < len(data),
        }


# ------------------------------------------------------------------ 3. Hybrid Local Search (FTS5 + AST symbols)
class CodeIndex:
    """Disposable SQLite FTS5 + AST symbol index in <home>/cache/index.db."""

    def __init__(self, home: Path) -> None:
        self.db_path = home / "cache" / "index.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._last_sync: dict[str, float] = {}
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=5.0)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        return con

    def _init_db(self) -> None:
        with self._lock:
            con = self._connect()
            try:
                con.executescript("""
                    CREATE TABLE IF NOT EXISTS files (
                        path TEXT PRIMARY KEY,
                        mtime REAL NOT NULL,
                        size INTEGER NOT NULL,
                        sha256 TEXT NOT NULL
                    );
                    CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
                        path, content, tokenize='unicode61'
                    );
                    CREATE TABLE IF NOT EXISTS symbols (
                        path TEXT NOT NULL,
                        name TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        line INTEGER NOT NULL,
                        end_line INTEGER NOT NULL,
                        signature TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_sym_name ON symbols(name);
                    CREATE INDEX IF NOT EXISTS idx_sym_path ON symbols(path);
                    CREATE TABLE IF NOT EXISTS outlines (
                        path TEXT PRIMARY KEY,
                        mtime REAL NOT NULL,
                        content_hash TEXT NOT NULL DEFAULT '',
                        mapped_by TEXT NOT NULL DEFAULT '',
                        imports_json TEXT NOT NULL DEFAULT '[]',
                        outline_json TEXT NOT NULL
                    );
                """)
                o_cols = {r[1] for r in con.execute("PRAGMA table_info(outlines)").fetchall()}
                for col, ddl in [
                    ("content_hash", "TEXT NOT NULL DEFAULT ''"),
                    ("mapped_by", "TEXT NOT NULL DEFAULT ''"),
                    ("imports_json", "TEXT NOT NULL DEFAULT '[]'"),
                ]:
                    if col not in o_cols:
                        con.execute(f"ALTER TABLE outlines ADD COLUMN {col} {ddl}")
                con.commit()
            finally:
                con.close()

    def sync(self, root: Path, *, force: bool = False) -> dict:
        root = root.resolve()
        rk = str(root).lower()
        now = time.monotonic()
        if not force and (now - self._last_sync.get(rk, 0.0)) < 5.0:
            return {"indexed": 0, "skipped": True}
        indexed = 0
        removed = 0
        with self._lock:
            con = self._connect()
            try:
                existing = {r[0]: (r[1], r[2]) for r in con.execute("SELECT path, mtime, size FROM files")}
                seen: set[str] = set()
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = [d for d in dirnames if d not in INDEX_SKIP_DIRS]
                    for fn in filenames:
                        p = Path(dirpath) / fn
                        if p.suffix.lower() not in INDEX_TEXT_EXTS:
                            continue
                        try:
                            st = p.stat()
                        except OSError:
                            continue
                        if st.st_size > MAX_INDEX_FILE_BYTES:
                            continue
                        rel = str(p.relative_to(root)).replace("\\", "/")
                        seen.add(rel)
                        prev = existing.get(rel)
                        if prev and abs(prev[0] - st.st_mtime) < 0.001 and prev[1] == st.st_size:
                            continue
                        try:
                            raw = p.read_bytes()
                        except OSError:
                            continue
                        if b"\x00" in raw[:1024]:
                            continue
                        text = raw.decode("utf-8", errors="replace")
                        sha = hashlib.sha256(raw).hexdigest()[:16]
                        out = extract_outline_text(p, text)

                        con.execute("DELETE FROM files_fts WHERE path = ?", (rel,))
                        con.execute("INSERT INTO files_fts (path, content) VALUES (?, ?)", (rel, text))
                        con.execute("DELETE FROM symbols WHERE path = ?", (rel,))
                        sym_rows = []
                        for s in out["symbols"]:
                            sym_rows.append((rel, s["name"], s["kind"], s["line"], s["end_line"], s["signature"]))
                            for m in s.get("methods") or []:
                                sym_rows.append((rel, f"{s['name']}.{m['name']}", m["kind"], m["line"], m["end_line"], m["signature"]))
                        if sym_rows:
                            con.executemany(
                                "INSERT INTO symbols (path, name, kind, line, end_line, signature) VALUES (?,?,?,?,?,?)",
                                sym_rows,
                            )
                        con.execute(
                            """INSERT OR REPLACE INTO outlines
                               (path, mtime, content_hash, mapped_by, imports_json, outline_json)
                               VALUES (?, ?, ?, ?, ?, ?)""",
                            (rel, st.st_mtime, sha, "", json.dumps(out.get("imports") or [], ensure_ascii=False),
                             json.dumps(out, ensure_ascii=False)),
                        )
                        con.execute(
                            "INSERT OR REPLACE INTO files (path, mtime, size, sha256) VALUES (?, ?, ?, ?)",
                            (rel, st.st_mtime, st.st_size, sha),
                        )
                        indexed += 1

                stale = set(existing) - seen
                for rel in stale:
                    con.execute("DELETE FROM files WHERE path = ?", (rel,))
                    con.execute("DELETE FROM files_fts WHERE path = ?", (rel,))
                    con.execute("DELETE FROM symbols WHERE path = ?", (rel,))
                    con.execute("DELETE FROM outlines WHERE path = ?", (rel,))
                    removed += 1
                con.commit()
                self._last_sync[rk] = time.monotonic()
            finally:
                con.close()
        return {"indexed": indexed, "removed": removed, "skipped": False}

    def imported_by(self, rel_path: str, *, limit: int = 12) -> list[str]:
        """Return files in the index that import the module represented by rel_path."""
        stem = Path(rel_path).stem
        if not stem or stem == "__init__":
            return []
        dependents: list[str] = []
        with self._lock:
            con = self._connect()
            try:
                rows = con.execute(
                    "SELECT path, imports_json FROM outlines WHERE path != ? AND imports_json LIKE ? LIMIT 64",
                    (rel_path, f"%{stem}%"),
                ).fetchall()
            finally:
                con.close()
        pat = re.compile(rf"\b{re.escape(stem)}\b")
        for p, imp_j in rows:
            try:
                imps = json.loads(imp_j or "[]")
            except Exception:
                continue
            if any(pat.search(str(im)) for im in imps):
                dependents.append(p)
                if len(dependents) >= limit:
                    break
        return dependents

    def get_outline(self, root: Path, target: Path, *, identity: str = "") -> dict:
        raw = target.read_bytes()
        c_hash = hashlib.sha256(raw).hexdigest()[:16]
        rel = ""
        try:
            rel = str(target.resolve().relative_to(root.resolve())).replace("\\", "/")
            st = target.stat()
            with self._lock:
                con = self._connect()
                try:
                    row = con.execute(
                        "SELECT content_hash, mapped_by, outline_json FROM outlines WHERE path = ?",
                        (rel,),
                    ).fetchone()
                    if row and row[0] == c_hash:
                        cached = json.loads(row[2])
                        mapped_by = row[1] or ""
                        dep_by = self.imported_by(rel)
                        if mapped_by and identity and mapped_by != identity:
                            compact_syms = [
                                {"name": s["name"], "line": s["line"], "end_line": s.get("end_line", s["line"])}
                                for s in (cached.get("symbols") or [])[:40]
                            ]
                            return {
                                "total_lines": cached.get("total_lines", 0),
                                "total_bytes": cached.get("total_bytes", len(raw)),
                                "imports": (cached.get("imports") or [])[:20],
                                "imported_by": dep_by,
                                "symbols": compact_syms,
                                "cached_reuse": True,
                                "mapped_by": mapped_by,
                                "content_hash": c_hash,
                            }
                        if not mapped_by and identity:
                            con.execute("UPDATE outlines SET mapped_by = ? WHERE path = ?", (identity, rel))
                            con.commit()
                        cached["imported_by"] = dep_by
                        cached["cached_reuse"] = False
                        cached["content_hash"] = c_hash
                        return cached
                finally:
                    con.close()
        except Exception:
            pass

        text = raw.decode("utf-8", errors="replace")
        out = extract_outline_text(target, text)
        out["content_hash"] = c_hash
        out["cached_reuse"] = False
        if rel:
            try:
                st = target.stat()
                with self._lock:
                    con = self._connect()
                    try:
                        con.execute(
                            """INSERT OR REPLACE INTO outlines
                               (path, mtime, content_hash, mapped_by, imports_json, outline_json)
                               VALUES (?, ?, ?, ?, ?, ?)""",
                            (rel, st.st_mtime, c_hash, identity,
                             json.dumps(out.get("imports") or [], ensure_ascii=False),
                             json.dumps(out, ensure_ascii=False)),
                        )
                        con.commit()
                    finally:
                        con.close()
                out["imported_by"] = self.imported_by(rel)
            except Exception:
                out["imported_by"] = []
        else:
            out["imported_by"] = []
        return out

    def _ov_semantic_search(self, query: str, limit: int, ov_hook=None) -> tuple[bool, list[dict], str]:
        if ov_hook is not None:
            try:
                res = ov_hook(query, limit)
                if isinstance(res, list) and res:
                    return True, res[:limit], "ok"
                return False, [], "ov_empty"
            except Exception as exc:
                return False, [], f"ov_hook_error:{type(exc).__name__}"
        try:
            payload = json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "search", "arguments": {"query": query, "limit": limit}},
            }).encode("utf-8")
            req = urllib.request.Request(
                "http://127.0.0.1:1933/mcp", data=payload,
                headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=1.2) as r:
                if r.status != 200:
                    return False, [], f"http_{r.status}"
                raw = r.read(16384).decode("utf-8", errors="replace")
                data = json.loads(raw)
                txt = (((data.get("result") or {}).get("content") or [{}])[0]).get("text", "")
                parsed = json.loads(txt) if txt.strip().startswith(("{", "[")) else {}
                items = parsed if isinstance(parsed, list) else (parsed.get("results") or parsed.get("items") or [])
                if items:
                    return True, [
                        {"path": str(it.get("uri") or it.get("path") or ""), "snippet": str(it.get("abstract") or it.get("snippet") or "")[:240], "score": it.get("score", 0)}
                        for it in items[:limit]
                    ], "ok"
                return False, [], "ov_empty"
        except Exception as exc:
            return False, [], f"ov_offline:{type(exc).__name__}"

    def search(self, root: Path, query: str, *, limit: int = 15, sync_first: bool = True,
               mode: str = "text", ov_hook=None) -> dict:
        if sync_first:
            self.sync(root)
        q = (query or "").strip()
        req_mode = str(mode or "text").strip().lower()
        if not q:
            return {"query": "", "search_mode": "texto", "fallback_used": False, "symbols": [], "matches": [], "total_indexed_bytes": 0}
        lim = max(1, min(50, int(limit or 15)))

        if req_mode in ("semantic", "semantica", "auto"):
            ok, sem_hits, reason = self._ov_semantic_search(q, lim, ov_hook=ov_hook)
            if ok:
                with self._lock:
                    con = self._connect()
                    try:
                        tot_bytes = int(con.execute("SELECT COALESCE(SUM(size), 0) FROM files").fetchone()[0] or 0)
                    finally:
                        con.close()
                return {
                    "query": q,
                    "search_mode": "semântica",
                    "fallback_used": False,
                    "symbols": [],
                    "matches": sem_hits,
                    "total_indexed_bytes": tot_bytes,
                }
            fallback_used = True
            fallback_reason = reason
        else:
            fallback_used = False
            fallback_reason = ""

        # Build safe FTS5 query from tokens
        tokens = re.findall(r"[A-Za-z0-9_]+", q)
        fts_q = " ".join(f'"{t}"*' for t in tokens[:8]) if tokens else f'"{q}"'

        with self._lock:
            con = self._connect()
            try:
                tot_bytes = int(con.execute("SELECT COALESCE(SUM(size), 0) FROM files").fetchone()[0] or 0)
                sym_rows = con.execute(
                    """SELECT path, name, kind, line, end_line, signature
                       FROM symbols WHERE name LIKE ? ORDER BY length(name) ASC LIMIT ?""",
                    (f"%{q}%", lim),
                ).fetchall()
                fts_rows = []
                try:
                    fts_rows = con.execute(
                        """SELECT path, snippet(files_fts, 1, '', '', '…', 20), bm25(files_fts), content
                           FROM files_fts WHERE files_fts MATCH ?
                           ORDER BY bm25(files_fts) LIMIT ?""",
                        (fts_q, lim),
                    ).fetchall()
                except sqlite3.OperationalError:
                    fts_rows = []
            finally:
                con.close()

        dep_map: dict[str, list[str]] = {}
        for r in fts_rows[:5]:
            deps = self.imported_by(r[0], limit=5)
            if deps:
                dep_map[r[0]] = deps

        out = {
            "query": q,
            "search_mode": "texto",
            "fallback_used": fallback_used,
            "symbols": [
                {"path": r[0], "name": r[1], "kind": r[2], "line": r[3], "end_line": r[4], "signature": r[5]}
                for r in sym_rows
            ],
            "matches": [
                {"path": r[0], "snippet": number_snippet(r[1], r[3]), "score": round(float(r[2]), 3)}
                for r in fts_rows
            ],
            "imported_by": dep_map,
            "total_indexed_bytes": tot_bytes,
        }
        if fallback_used:
            out["fallback_reason"] = fallback_reason
        return out


def number_snippet(snippet: str, content: str) -> str:
    """`7: def f(v):` for every line of a search passage, as it is in the file: the
    answer says where, and a line copied from it into edit_file is the real text."""
    at = content.find(snippet.removeprefix("…").removesuffix("…"))
    if at < 0:
        return snippet
    first = content.count("\n", 0, at) + 1
    return "\n".join(f"{n}: {ln.rstrip()}" for n, ln in enumerate(snippet.split("\n"), first) if ln.strip())


def definition_tax_report(tools: list[dict], family: str = "default") -> dict:
    """Measure real tools/list definition bytes and estimated tokens per group."""
    groups = {"arquivos": [], "economia": [], "terminal": [], "tela_controle": [], "ov__": [], "outros": []}
    for t in tools:
        n = str(t.get("name") or "")
        if n in ("read_outline", "read_lines", "search_code", "read_terminal_log"):
            groups["economia"].append(t)
        elif n in ("list_directory", "read_file", "write_file", "edit_file", "rename_file", "delete_file", "get_config"):
            groups["arquivos"].append(t)
        elif n in ("run_terminal", "run_job", "job_status", "job_cancel", "run_terminal_elevated"):
            groups["terminal"].append(t)
        elif n in ("screenshot", "mouse_move", "mouse_click", "key_press", "type_text"):
            groups["tela_controle"].append(t)
        elif n.startswith("ov__"):
            groups["ov__"].append(t)
        else:
            groups["outros"].append(t)

    per_group: dict[str, dict] = {}
    for g, items in groups.items():
        if not items:
            continue
        b = len(json.dumps(items, ensure_ascii=False).encode("utf-8"))
        per_group[g] = {"count": len(items), "bytes": b, "tokens_est": estimate_tokens(b, family)}
    total_bytes = len(json.dumps({"tools": tools}, ensure_ascii=False).encode("utf-8"))
    return {
        "total_tools": len(tools),
        "total_bytes": total_bytes,
        "total_tokens_est": estimate_tokens(total_bytes, family),
        "groups": per_group,
    }
