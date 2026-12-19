"""Stateless context engine.

The gateway knows what it sent, never what is still in the model's context. So nothing
here answers "you already have it" on its own: it keeps immutable snapshots the model
can address by handle, runs a closed set of read-only operations close to the data, and
caches only results that are a pure function of (source revision, operation, params,
engine version, authorization scope).
"""
from __future__ import annotations

import ast
import collections
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import economy, envelope, files_tools

ENGINE_VERSION = "1"
CHUNK_BYTES = 8192
MAX_CONTEXTS = 256
SNAPSHOT_MAX_BYTES = files_tools.MAX_READ_BYTES

MAX_STEPS = 6
MAX_FILES = 3000
MAX_SCAN_BYTES = 16 << 20
DEADLINE_SECONDS = 5.0
MAX_REPORT_BYTES = 24 * 1024
MAX_REFS = 10

# Conditional reread (owner flag "conditional_reread", off by default).
REREAD_MAX_TURNS = 10
REREAD_MAX_BYTES = 128 * 1024

# Closed list: operation -> {parameter: (type, required)}
OPS: dict[str, dict[str, tuple[type, bool]]] = {
    "find": {"text": (str, True), "path": (str, False), "context": (int, False), "max": (int, False)},
    "symbol": {"name": (str, True), "path": (str, False)},
    "lines": {"path": (str, True), "start": (int, True), "end": (int, False)},
    "slice": {"path": (str, True), "symbol": (str, True)},
    "filter": {"path": (str, True), "contains": (str, False), "exclude": (str, False), "max": (int, False)},
    "group": {"path": (str, True), "contains": (str, False)},
    "json": {"path": (str, True), "select": (str, False), "where": (dict, False), "fields": (list, False),
             "count_by": (str, False), "sum": (str, False), "max": (int, False)},
}


def _err(code: str, message: str, next_step: str) -> files_tools.FileToolError:
    return files_tools.FileToolError(code, message, next_step=next_step)


def chunk_ranges(text: str) -> list[tuple[int, int]]:
    """Line ranges (1-based, inclusive) of about CHUNK_BYTES each."""
    lines = text.splitlines(keepends=True)
    out: list[tuple[int, int]] = []
    start, used = 1, 0
    for i, line in enumerate(lines, 1):
        size = len(line.encode("utf-8"))
        if used and used + size > CHUNK_BYTES:
            out.append((start, i - 1))
            start, used = i, 0
        used += size
    if lines:
        out.append((start, len(lines)))
    return out


class SnapshotStore:
    """Immutable, redacted snapshots addressable by context_id, bound to one identity."""

    def __init__(self, home: Path) -> None:
        self.dir = home / "cache" / "context"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def save(self, identity: str, kind: str, path: str, revision: str, text: str,
             *, scope: str, paths: list[str] | None = None) -> dict:
        cid = envelope.sha256_full(json.dumps([identity, kind, path, revision, scope]))[:12]
        meta = self.dir / f"{cid}.json"
        with self._lock:
            # Same identity, source, revision and scope: the snapshot on disk is already this one.
            try:
                rec = json.loads(meta.read_text(encoding="utf-8"))
                if (self.dir / f"{cid}.txt").is_file():
                    os.utime(meta)
                    return rec
            except (OSError, ValueError):
                pass
        safe = envelope.redact_keep_lines(text)
        rec = {"context_id": cid, "identity": identity, "kind": kind, "path": path,
               "revision": revision, "scope": scope, "paths": paths or [],
               "chunks": chunk_ranges(safe)}
        with self._lock:
            (self.dir / f"{cid}.txt").write_bytes(safe.encode("utf-8", errors="replace"))
            (self.dir / f"{cid}.json").write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
            self._prune()
        return rec

    def _prune(self) -> None:
        records = sorted(self.dir.glob("*.json"), key=lambda p: p.stat().st_mtime)
        for old in records[:max(0, len(records) - MAX_CONTEXTS)]:
            old.unlink(missing_ok=True)
            old.with_suffix(".txt").unlink(missing_ok=True)

    def _by_revision(self, identity: str, revision: str) -> str:
        """The content hash of any file read is a handle too: its newest snapshot."""
        for meta in sorted(self.dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                rec = json.loads(meta.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if rec.get("revision") == revision and rec.get("identity") == identity and rec.get("kind") == "file":
                return str(rec["context_id"])
        return ""

    def get(self, identity: str, context_id: str) -> tuple[dict, str]:
        cid = str(context_id or "")
        if len(cid) == 16 and cid.isalnum():
            cid = self._by_revision(identity, cid)
        if cid.isalnum():
            try:
                rec = json.loads((self.dir / f"{cid}.json").read_text(encoding="utf-8"))
                text = (self.dir / f"{cid}.txt").read_bytes().decode("utf-8", errors="replace")
                if rec.get("identity") == identity:
                    return rec, text
            except (OSError, ValueError):
                pass
        raise _err("GH-CTX-03", "Este context_id não existe para esta IA ou já saiu do armazenamento.",
                   "Leia o arquivo de novo: o hash da resposta serve de context_id.")


class RereadLedger:
    """What was delivered IN FULL to each AI, and how much has gone by since.

    It only ever narrows what a model-initiated if_none_match may skip: a hash is honoured
    when the same process delivered that exact content in full, recently. A diff or an
    "unchanged" answer is never recorded, so a patch can never be applied on top of a patch."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._spent: dict[str, list[int]] = {}
        self._full: collections.OrderedDict[tuple, tuple[str, int, int]] = collections.OrderedDict()

    def spend(self, identity: str, size: int) -> None:
        with self._lock:
            used = self._spent.setdefault(identity, [0, 0])
            used[0] += 1
            used[1] += max(0, int(size))

    def delivered(self, identity: str, key: str, revision: str) -> None:
        with self._lock:
            turns, size = self._spent.get(identity, [0, 0])
            self._full[(identity, key)] = (revision, turns, size)
            self._full.move_to_end((identity, key))
            while len(self._full) > 512:
                self._full.popitem(last=False)

    def allows(self, identity: str, key: str, revision: str) -> bool:
        with self._lock:
            entry = self._full.get((identity, key))
            if not entry or entry[0] != revision:
                return False
            turns, size = self._spent.get(identity, [0, 0])
            # The delivery itself is the first turn after it was recorded.
            return turns - entry[1] <= REREAD_MAX_TURNS and size - entry[2] <= REREAD_MAX_BYTES


def anchor(path: str, text: str, revision: str) -> str:
    """What "unchanged" refers to, in words: a bare hash survives a context compaction, the
    content it stands for does not."""
    outline = economy.extract_outline_text(Path(path), text)
    names = [f"{s['name']} L{s['line']}-{s['end_line']}" for s in outline["symbols"][:12]]
    more = len(outline["symbols"]) - len(names)
    shape = "; ".join(names) + (f"; +{more}" if more > 0 else "")
    if not shape:
        first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        shape = f"começa com: {envelope.redact_keep_lines(first)[:80]}"
    return (f"{path} · {outline['total_lines']} linhas · revisão {revision}\n{shape}\n"
            "Se o conteúdo não está mais no seu contexto, releia sem if_none_match.")


class _Budget:
    def __init__(self) -> None:
        self.t0 = time.monotonic()
        self.files = 0
        self.bytes = 0

    def check(self) -> None:
        over = ""
        if time.monotonic() - self.t0 > DEADLINE_SECONDS:
            over = f"tempo ({DEADLINE_SECONDS:g} s)"
        elif self.files > MAX_FILES:
            over = f"arquivos ({MAX_FILES})"
        elif self.bytes > MAX_SCAN_BYTES:
            over = f"bytes lidos ({MAX_SCAN_BYTES})"
        if over:
            raise _err("GH-CTX-02", f"O plano estourou o limite de {over}.",
                       "Restrinja o campo 'path' a uma pasta ou arquivo e rode de novo.")


def validate_plan(steps: Any, *, on_snapshot: bool = False) -> list[dict]:
    """Every step is checked before any runs. The plan is data: no expression, no code."""
    allowed = ", ".join(OPS)
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        raise _err("GH-CTX-01", f"'steps' deve ser uma lista de 1 a {MAX_STEPS} operações.",
                   f"Operações aceitas: {allowed}.")
    for step in steps:
        if not isinstance(step, dict) or step.get("op") not in OPS:
            name = step.get("op") if isinstance(step, dict) else step
            raise _err("GH-CTX-01", f"Operação fora da lista fechada: {str(name)[:40]}.",
                       f"Operações aceitas: {allowed}.")
        params = OPS[step["op"]]
        for key, val in step.items():
            if key == "op":
                continue
            if key not in params or not isinstance(val, params[key][0]) or (params[key][0] is int and isinstance(val, bool)):
                raise _err("GH-CTX-01", f"Parâmetro inválido em '{step['op']}': {key}.",
                           f"Parâmetros de '{step['op']}': {', '.join(params)}.")
        for key, (_typ, required) in params.items():
            if required and key not in step and not (on_snapshot and key == "path"):
                raise _err("GH-CTX-01", f"Falta '{key}' na operação '{step['op']}'.",
                           f"Parâmetros de '{step['op']}': {', '.join(params)}.")
    return steps


def _numbered(lines: list[str], start: int, end: int) -> str:
    return "\n".join(f"{n}: {lines[n - 1]}" for n in range(start, end + 1))


def _python_slice(text: str, symbol: str) -> list[tuple[str, str, int, int]] | None:
    """[(role, name, first_line, last_line)]: the target, then what it calls, what calls it
    and the classes it names, all in the same file, one level deep."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    defs: dict[str, ast.AST] = {}
    classes: dict[str, ast.ClassDef] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs[node.name] = node
        elif isinstance(node, ast.ClassDef):
            classes[node.name] = node
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    defs[f"{node.name}.{item.name}"] = item
    everything: dict[str, ast.AST] = {**classes, **defs}
    key = symbol if symbol in everything else next((k for k in everything if k.split(".")[-1] == symbol), "")
    if not key:
        return []
    target = everything[key]
    short = key.split(".")[-1]

    def called(node: ast.AST) -> set[str]:
        out = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                fn = sub.func
                out.add(fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", ""))
        return out

    def span(node: ast.AST) -> tuple[int, int]:
        first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
        return first, getattr(node, "end_lineno", node.lineno)

    blocks = [("alvo", key, *span(target))]
    calls = called(target)
    for name, node in defs.items():
        if name != key and name.split(".")[-1] in calls:
            blocks.append(("chamado", name, *span(node)))
    for name, node in defs.items():
        if name != key and short in called(node):
            blocks.append(("chamador", name, *span(node)))
    named = {sub.id for sub in ast.walk(target) if isinstance(sub, ast.Name)}
    for name, node in classes.items():
        if name != key and name in named:
            blocks.append(("tipo", name, *span(node)))
    return blocks


def _op_on_text(step: dict, path: str, text: str) -> dict:
    """One single-file operation. Pure function of (text, step): safe to cache."""
    op = step["op"]
    lines = text.splitlines()
    total = len(lines)
    truncated = False
    if op == "lines":
        start = max(1, step["start"])
        end = min(total, step.get("end") or start + 199)
        body = _numbered(lines, start, end) if start <= total else ""
        return {"cobertura": f"{max(0, end - start + 1)} de {total} linhas",
                "body": body, "truncated": False}
    if op == "find":
        needle = step["text"].lower()
        ctx = max(0, min(20, step.get("context") or 0))
        cap = max(1, min(200, step.get("max") or 50))
        hits = [i for i, line in enumerate(lines, 1) if needle in line.lower()]
        shown = hits[:cap]
        rows: list[str] = []
        last = 0
        for n in shown:
            for k in range(max(last + 1, n - ctx), min(total, n + ctx) + 1):
                rows.append(f"{k}: {lines[k - 1]}")
                last = k
        return {"cobertura": f"{len(shown)} de {len(hits)} ocorrências em {total} linhas",
                "body": "\n".join(rows), "truncated": len(hits) > cap}
    if op == "filter":
        has, lacks = step.get("contains", "").lower(), step.get("exclude", "").lower()
        cap = max(1, min(400, step.get("max") or 100))
        hits = [(i, line) for i, line in enumerate(lines, 1)
                if (not has or has in line.lower()) and (not lacks or lacks not in line.lower())]
        return {"cobertura": f"{min(cap, len(hits))} de {len(hits)} linhas filtradas ({total} no total)",
                "body": "\n".join(f"{i}: {line}" for i, line in hits[:cap]), "truncated": len(hits) > cap}
    if op == "group":
        has = step.get("contains", "").lower()
        picked = [line for line in lines if not has or has in line.lower()]
        rows, info = envelope.group_lines(picked)
        return {"cobertura": f"{len(picked)} de {total} linhas em {len(rows)} grupos · {info['errors']} linhas de erro literais",
                "body": "\n".join(rows), "truncated": False}
    if op == "slice":
        blocks = _python_slice(text, step["symbol"]) if path.lower().endswith(".py") else None
        if blocks is None:
            found = [s for s in economy.extract_outline_text(Path(path), text)["symbols"] if s["name"] == step["symbol"]]
            blocks = [("alvo (recorte de linhas, sem AST)", s["name"], s["line"], min(total, s["line"] + 39))
                      for s in found[:1]]
            truncated = bool(found)
        body = "\n".join(f"-- {role}: {name} (linhas {a}-{b})\n{_numbered(lines, a, b)}" for role, name, a, b in blocks)
        return {"cobertura": f"{len(blocks)} bloco(s), só este arquivo", "body": body, "truncated": truncated}
    # json
    try:
        data = json.loads(text)
        for part in [p for p in step.get("select", "").split(".") if p]:
            data = data[int(part)] if isinstance(data, list) else data[part]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise _err("GH-CTX-04", f"Não foi possível aplicar 'select' ao JSON de {path}: {type(exc).__name__}.",
                   "Confira se o arquivo é JSON válido e se o caminho em 'select' existe.") from exc
    coverage = "valor único"
    if isinstance(data, list):
        total_items = len(data)
        for key, want in (step.get("where") or {}).items():
            data = [r for r in data if isinstance(r, dict) and r.get(key) == want]
        coverage = f"{len(data)} de {total_items} itens"
        if step.get("sum"):
            vals = [r.get(step["sum"]) for r in data if isinstance(r, dict)]
            nums = [v for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
            data = {"soma": sum(nums), "campo": step["sum"], "itens_somados": len(nums), "sem_numero": len(vals) - len(nums)}
        elif step.get("count_by"):
            counts = collections.Counter(json.dumps(r.get(step["count_by"]), ensure_ascii=False)
                                         for r in data if isinstance(r, dict))
            data = [{step["count_by"]: json.loads(k), "n": n} for k, n in counts.most_common()]
        else:
            if step.get("fields"):
                keep = [str(f) for f in step["fields"]]
                data = [{k: r[k] for k in keep if k in r} if isinstance(r, dict) else r for r in data]
            cap = max(1, min(500, step.get("max") or 100))
            truncated = len(data) > cap
            data = data[:cap]
    return {"cobertura": coverage, "body": envelope.render_value(data), "truncated": truncated}


class ContextEngine:
    def __init__(self, home: Path) -> None:
        self.snapshots = SnapshotStore(home)
        self.reread = RereadLedger()
        self._lock = threading.RLock()
        self._cache: collections.OrderedDict[str, dict] = collections.OrderedDict()

    # ---------------------------------------------------------------- cache
    def cached_op(self, step: dict, path: str, text: str, revision: str, scope: str) -> tuple[dict, bool]:
        params = {k: v for k, v in step.items() if k != "path"}
        key = envelope.sha256_full(json.dumps([revision, path, params, ENGINE_VERSION, scope],
                                              sort_keys=True, ensure_ascii=False))
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                return dict(hit), True
        res = _op_on_text(step, path, text)
        with self._lock:
            self._cache[key] = dict(res)
            while len(self._cache) > 128:
                self._cache.popitem(last=False)
        return res, False

    # ---------------------------------------------------------------- plans
    @staticmethod
    def _load(resolve: Callable, path: str, budget: _Budget) -> tuple[str, str, str] | None:
        """(relative path, revision, text) of one file, or None when it is not readable text."""
        base, target = resolve(path)
        try:
            if not target.is_file() or target.stat().st_size > SNAPSHOT_MAX_BYTES:
                return None
            raw = target.read_bytes()
        except OSError:
            return None
        budget.files += 1
        budget.bytes += len(raw)
        budget.check()
        if files_tools.detect_text_encoding(raw) is None and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            return None
        rel, _outside = files_tools._display_path(target, base)
        return rel, envelope.sha256_short(raw), files_tools.decode_for_reading(raw)[0]

    @staticmethod
    def _walk(resolve: Callable, start: str) -> Any:
        base, target = resolve(start)
        if target.is_file():
            yield str(target)
            return
        if not target.is_dir():
            raise _err("GH-CTX-04", f"Caminho não encontrado: {start}.",
                       "Confirme o caminho com list_directory.")
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = sorted(d for d in dirnames if d not in economy.INDEX_SKIP_DIRS
                                 and not files_tools._is_reparse_point(Path(dirpath) / d))
            for name in sorted(filenames):
                full = Path(dirpath) / name
                if full.suffix.lower() in economy.INDEX_TEXT_EXTS | {".log"} and not files_tools._is_reparse_point(full):
                    yield str(full)

    def _search_tree(self, step: dict, resolve: Callable, budget: _Budget) -> tuple[dict, list]:
        is_symbol = step["op"] == "symbol"
        needle = (step["name"] if is_symbol else step["text"]).lower()
        cap = max(1, min(200, step.get("max") or 50))
        ctx = max(0, min(20, step.get("context") or 0))
        rows: list[str] = []
        used: list[tuple[str, str, str]] = []
        scanned = hits = shown = 0
        for full in self._walk(resolve, step.get("path") or ""):
            budget.check()
            try:
                loaded = self._load(resolve, full, budget)
            except files_tools.FileToolError as exc:
                if str(exc.code).startswith("GH-CTX"):
                    raise
                continue  # protected or escaping entry: not part of the search
            if loaded is None:
                continue
            rel, revision, text = loaded
            scanned += 1
            if needle not in text.lower():
                continue
            text = envelope.redact_keep_lines(text)
            lines = text.splitlines()
            before = len(rows)
            last = 0
            if is_symbol:
                for sym in economy.extract_outline_text(Path(rel), text)["symbols"]:
                    for s in [sym] + list(sym.get("methods") or []):
                        if needle in s["name"].lower():
                            hits += 1
                            if shown < cap:
                                shown += 1
                                rows.append(f"{s['line']}-{s['end_line']}: {s['signature']}")
            else:
                for n, line in enumerate(lines, 1):
                    if needle in line.lower():
                        hits += 1
                        if shown < cap:
                            shown += 1
                            for k in range(max(last + 1, n - ctx), min(len(lines), n + ctx) + 1):
                                rows.append(f"{k}: {lines[k - 1][:300]}")
                                last = k
            if len(rows) > before:
                rows.insert(before, f"{rel} (hash {revision})")  # enough to edit without reading it again
                if len(used) < MAX_REFS:
                    used.append((rel, revision, text))
        return ({"cobertura": f"{shown} de {hits} ocorrências, {scanned} arquivos lidos",
                 "body": "\n".join(rows), "truncated": hits > shown}, used)

    def run_plan(self, steps: list[dict], *, resolve: Callable, identity: str, scope: str) -> dict:
        validate_plan(steps)
        budget = _Budget()
        blocks: list[str] = []
        refs: list[dict] = []
        truncated_any = False
        cache_hits = 0
        for i, step in enumerate(steps, 1):
            budget.check()
            if step["op"] == "symbol" or (step["op"] == "find"):
                res, used = self._search_tree(step, resolve, budget)
                source = ""
            else:
                loaded = self._load(resolve, step["path"], budget)
                if loaded is None:
                    raise _err("GH-CTX-04", f"'{step['path']}' não é um arquivo de texto de até {SNAPSHOT_MAX_BYTES} B.",
                               "Confirme o caminho com list_directory ou search_code.")
                rel, revision, text = loaded
                text = envelope.redact_keep_lines(text)
                res, hit = self.cached_op(step, rel, text, revision, scope)
                cache_hits += int(hit)
                used = [(rel, revision, text)]
                source = f"{rel} (hash {revision})"
            for rel, revision, text in used:
                rec = self.snapshots.save(identity, "file", rel, revision, text, scope=scope)
                refs.append({"context_id": rec["context_id"], "path": rel, "revision": revision,
                             "chunks": len(rec["chunks"])})
            block, cut = self._block(i, step["op"], source, res)
            truncated_any = truncated_any or cut
            blocks.append(block)
        return {"report": "\n\n".join(blocks), "steps": len(steps), "truncated": truncated_any,
                "cache_hits": cache_hits, "refs": refs}

    @staticmethod
    def _block(index: int, op: str, source: str, res: dict) -> tuple[str, bool]:
        body = res["body"]
        cut = res["truncated"]
        limit = MAX_REPORT_BYTES // MAX_STEPS * 2
        raw = body.encode("utf-8")
        if len(raw) > limit:
            body = raw[:limit].decode("utf-8", errors="ignore")
            body = body[:body.rfind("\n") + 1] or body
            body = body.rstrip("\n") + "\n" + envelope.CUT_MARKER
            cut = True
        head = " · ".join(p for p in (f"## {index} {op}", source, res["cobertura"],
                                      f"truncado: {'sim' if cut else 'não'}") if p)
        return (f"{head}\n{body}" if body else head), cut

    def query(self, steps: list[dict], *, rec: dict, text: str, scope: str) -> dict:
        """The same operations, applied to one immutable snapshot."""
        validate_plan(steps, on_snapshot=True)
        blocks: list[str] = []
        truncated_any = False
        for i, step in enumerate(steps, 1):
            if step["op"] == "symbol":
                step = {"op": "slice", "symbol": step["name"]}
            res, _hit = self.cached_op(step, rec["path"], text, rec["revision"], scope)
            block, cut = self._block(i, step["op"], f"snapshot {rec['path']} (hash {rec['revision']})", res)
            truncated_any = truncated_any or cut
            blocks.append(block)
        return {"report": "\n\n".join(blocks), "steps": len(steps), "truncated": truncated_any}
