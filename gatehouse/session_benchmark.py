"""Session benchmark: whole work sessions, not isolated calls.

    python -m gatehouse.session_benchmark              # sessions, ablation, listing stat
    python -m gatehouse.session_benchmark --json       # full report
    python -m gatehouse.session_benchmark --seeds 3    # quicker, fewer repetitions

Each session is a scripted agent with a goal and an oracle. The agent only acts on text it
received (it parses the answer to find the next file, the line to edit, the number to
report), so a server that hides something needed makes the session fail, and a session
that fails is out of the economy figures.

Compared, over real HTTP on loopback, with the same seed (same files, same goal):
- `ingenuo`    plain reference server: whole-file reads, search that returns paths;
- `competente` stateless server with line reads, grep with context, symbol search, outline;
- `gh_base`, `gh_pushdown`, `gh_zoom`, `gh_inm`: Gatehouse adding one layer at a time.
  `gh_zoom` is the product as it ships; `gh_inm` also turns conditional_reread on.

What is measured: the JSON-RPC bodies (request + response) of every call, the tool catalog
and the server instructions (the price of teaching the engine), all through one fixed
tokenizer. What is only ESTIMATED, and labelled so: the tokens a model would process in the
whole session, with and without prefix cache. The script always navigates well; a real
model guesses wrong ranges and reads again. Only real sessions measure that (PROVA.md).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import random
import re
import shutil
import statistics
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import aggregator, benchmark, envelope, files_tools, mcp_server, policy, procs, store

HARNESS_VERSION = "2"  # v2: reads both text formats; same sessions, seeds and baselines
TOKENIZER = "gh-lextok-1"
CONFIGS = ("ingenuo", "competente", "gh_base", "gh_pushdown", "gh_zoom", "gh_inm")
PRODUCT, COMPETENT, NAIVE = "gh_zoom", "competente", "ingenuo"
DEFAULT_SEEDS = 10
TEST_CMD = "python -m unittest -q test_app"

_PIECE = re.compile(r"[^\W\d_]+|\d+|\s+|[^\w\s]|_")


def tokens(text: str) -> int:
    """gh-lextok-1: words in pieces of 6 letters, numbers in pieces of 3 digits, one token
    per symbol and per line break/indentation. Fixed and dependency-free, so anyone gets the
    same figures; it is not any provider's tokenizer (see `tokenizer_check`)."""
    n = 0
    for m in _PIECE.finditer(text):
        p = m.group()
        if p.isspace():
            n += p != " "
        elif p.isdigit():
            n += math.ceil(len(p) / 3)
        else:
            n += math.ceil(len(p) / 6)
    return n


_VOLATILE = [
    (re.compile(r'("latency_ms": )[\d.]+'), r"\g<1>10.0"),
    (re.compile(r'("duration_ms": )\d+'), r"\g<1>300"),
    (re.compile(r'("(?:bytes_out|baseline_bytes|bytes_saved|tokens_out_est|tokens_saved_est)": )[1-9]\d*'), r"\g<1>1000"),
    (re.compile(r"\b(snap|chk|tlog)_\d+_[0-9a-f]{8}"), r"\1_1700000000_0a1b2c3d"),
    (re.compile(r"(Ran \d+ tests? in )[\d.]+s"), r"\g<1>0.001s"),
    (re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d"), "2026-01-01 00:00"),
]
_HEX = re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{12,64}\b")


def normalize(text: str, root: str) -> str:
    """Same input, same numbers: folder names, clocks and random ids do not count."""
    for form in (root.replace("\\", "\\\\\\\\"), root.replace("\\", "\\\\"), root):
        text = text.replace(form, "C:/ws")
    for pat, repl in _VOLATILE:
        text = pat.sub(repl, text)
    return _HEX.sub(lambda m: ("0a1b2c3d4e5f6789" * 4)[:len(m.group())], text)


# ------------------------------------------------------------------------- corpus
def _filler(rng: random.Random, name: str) -> str:
    rows = "\n".join(f"    acc += (x * {rng.randint(2, 99)} - {rng.randint(2, 999)}) % {rng.randint(3, 97)}"
                     for _ in range(rng.randint(4, 9)))
    return f"def {name}(x):\n    \"\"\"Calculo auxiliar {name}.\"\"\"\n    acc = {rng.randint(1, 99)}\n{rows}\n    return acc\n\n\n"


def _module(rng: random.Random, tag: str, fillers: int, middle: str = "", head: str = "") -> str:
    parts = [_filler(rng, f"aux_{tag}_{i:02d}") for i in range(fillers)]
    parts.insert(rng.randint(0, len(parts)), middle)
    return f'"""Modulo {tag}."""\n{head}\n\n' + "".join(parts)


def _put(ws: Path, name: str, text: str) -> None:
    p = ws / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))


def make_debug(rng: random.Random, ws: Path) -> dict:
    """14 modules; the failing value goes through 4 to 6 of them, one has the bug."""
    depth = rng.randint(4, 6)
    mods = rng.sample(range(14), depth)
    bug = rng.randrange(1, depth)
    for m in range(14):
        middle = head = ""
        if m in mods:
            k = mods.index(m)
            nxt = k + 1 < depth
            head = f"from m{mods[k + 1]:02d} import etapa_{k + 1}\n" if nxt else ""
            op = "-" if k == bug else "+"
            middle = (f"def etapa_{k}(base, taxa):\n    \"\"\"Soma taxa a base e passa adiante.\"\"\"\n"
                      f"    valor = base {op} taxa\n    return {f'etapa_{k + 1}(valor, taxa)' if nxt else 'valor'}\n\n\n")
        _put(ws, f"m{m:02d}.py", _module(rng, f"m{m:02d}", rng.randint(8, 22), middle, head))
    base, taxa = rng.randint(50, 500), rng.randint(3, 40)
    _put(ws, "test_app.py", f"import unittest\n\nfrom m{mods[0]:02d} import etapa_0\n\n\nclass T(unittest.TestCase):\n"
                            f"    def test_fechamento(self):\n        self.assertEqual(etapa_0({base}, {taxa}), {base + depth * taxa})\n")
    return {"file": f"m{mods[bug]:02d}.py"}


def make_long(rng: random.Random, ws: Path) -> dict:
    """One module of about 25-40 KB and 15 to 25 turns of reading, re-reading and editing."""
    n = rng.randint(45, 70)
    factor = {f"regra_{i:02d}": rng.randint(2, 90) for i in range(n)}
    body = "".join(_filler(rng, f).replace("    acc = ", f"    fator = {v}\n    acc = fator + ", 1) for f, v in factor.items())
    _put(ws, "regras.py", '"""Regras."""\n\n\n' + body)
    turns, seen = [], []
    for _ in range(rng.randint(15, 25)):
        roll = rng.random()
        if not seen or roll < 0.35:
            f = rng.choice([x for x in factor if x not in seen])
            seen.append(f)
            turns.append(("read", f))
        elif roll < 0.65:
            turns.append(("again", rng.choice(seen)))
        else:
            f = rng.choice(seen)
            factor[f] += 1
            turns.append(("edit", f))
    checks = "\n".join(f"        self.assertIn('fator = {v}\\n', bloco(src, '{f}'))" for f, v in factor.items() if f in seen)
    _put(ws, "test_app.py", "import pathlib\nimport unittest\n\n\ndef bloco(src, f):\n    return src.split(f'def {f}(')[1].split('def ')[0]\n\n\n"
                            f"class T(unittest.TestCase):\n    def test_regras(self):\n        src = pathlib.Path('regras.py').read_text(encoding='utf-8')\n{checks}\n")
    return {"turns": turns, "factor": factor, "seen": seen}


def make_refactor(rng: random.Random, ws: Path) -> dict:
    """Rename a function used once or twice in 8 to 11 files that are touched only once."""
    users = rng.randint(8, 11)
    _put(ws, "nucleo.py", _module(rng, "nucleo", 12, "def calc_antigo(x):\n    return x + 1\n\n\n"))
    for u in range(users):
        calls = "".join(f"    parcial_{u}_{k} = calc_antigo(x + {rng.randint(1, 99)}{u}{k})\n" for k in range(rng.randint(1, 2)))
        mid = f"def usa_{u}(x):\n{calls}    return parcial_{u}_0\n\n\n"
        _put(ws, f"u{u:02d}.py", _module(rng, f"u{u:02d}", rng.randint(8, 20), mid, "import nucleo\nfrom nucleo import *\n"))
    for k in range(4):
        _put(ws, f"extra{k}.py", _module(rng, f"x{k}", rng.randint(8, 20)))
    imports = "\n".join(f"import u{u:02d}" for u in range(users))
    tests = "\n".join(f"        self.assertIsInstance(u{u:02d}.usa_{u}(2), int)" for u in range(users))
    _put(ws, "test_app.py", f"import unittest\n\nimport nucleo\n{imports}\n\n\nclass T(unittest.TestCase):\n"
                            f"    def test_nome(self):\n        self.assertFalse(hasattr(nucleo, 'calc_antigo'))\n{tests}\n")
    return {}


def make_logs(rng: random.Random, ws: Path) -> dict:
    """A CI log and a JSON report, both far larger than what matters in them."""
    failing = sorted(rng.sample(range(900), rng.randint(3, 9)))
    log = []
    for i in range(900):
        log.append(f"[{i % 60:02d}:{i % 59:02d}] build worker-{i % 8} compilando modulo_{i:03d}.py ... ok")
        log.append(f"[{i % 60:02d}:{i % 59:02d}] cache hit 0x{rng.getrandbits(32):08x} em {rng.randint(1, 900)} ms")
        if i in failing:
            log += [f"FAILED tests/test_mod_{i:03d}.py::test_total - AssertionError: {i} != {i + 1}",
                    f"    esperado {i + 1}, veio {i}"]
        elif rng.random() < 0.6:
            log.append(f"[{i % 60:02d}:{i % 59:02d}] PASSED tests/test_mod_{i:03d}.py::test_total")
    _put(ws, "ci.log", "\n".join(log) + "\n")
    cats = ["rede", "disco", "memoria", "interface", "banco"]
    rows = [{"id": i, "categoria": rng.choice(cats), "duracao_ms": rng.randint(5, 4000),
             "modulo": f"modulo_{i:03d}", "mensagem": f"operacao {rng.randint(100, 999)} concluida em lote"}
            for i in range(rng.randint(350, 700))]
    _put(ws, "relatorio.json", json.dumps(rows, indent=1))
    count = {c: sum(r["categoria"] == c for r in rows) for c in cats}
    return {"failing": [f"test_mod_{i:03d}" for i in failing], "count": count, "cat": cats[0],
            "sum": sum(r["duracao_ms"] for r in rows if r["categoria"] == cats[0])}


_WORDS = ("acordo prazo entrega cliente contrato revisao equipe projeto decisao risco custo escopo proposta reuniao "
          "fornecedor etapa registro controle qualidade resultado").split()


def make_worst(rng: random.Random, ws: Path) -> dict:
    """What no engine can shrink: tiny files, new prose, data of an aggregated MCP."""
    small = {}
    for k in range(5):
        small[f"conf_{k}.ini"] = rng.randint(100, 999)
        _put(ws, f"conf_{k}.ini", f"[secao_{k}]\nlimite = {small[f'conf_{k}.ini']}\nmodo = {rng.choice(_WORDS)}\n"
             + "".join(f"opcao_{j} = {rng.choice(_WORDS)}\n" for j in range(rng.randint(5, 60))))
    key = rng.randint(10_000, 99_999)
    prose = [" ".join(rng.choice(_WORDS) for _ in range(rng.randint(12, 22))).capitalize() + "." for _ in range(rng.randint(70, 160))]
    prose.insert(rng.randrange(len(prose)), f"O codigo do contrato e {key}.")
    _put(ws, "ata.txt", "\n".join(prose) + "\n")
    return {"small": small, "key": key, "queries": [f"q{rng.randint(100, 999)}" for _ in range(3)]}


# ------------------------------------------------------------------------- servers
_STDIO = benchmark._BENCH_STDIO_MCP.replace(
    '        res = {"content": [{"type": "text", "text": json.dumps(BIG)}], "structuredContent": BIG}',
    '        q = (msg.get("params") or {}).get("arguments", {}).get("filter", "")\n'
    '        data = {"records": [{"id": i, "ref": f"{q}-{i}", "title": f"Registro {q} numero {i}", '
    '"body": f"detalhe {q} " * 8} for i in range(8)]}\n'
    '        res = {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data}')


def _tool(name: str, description: str, required: list[str], /, **props: str) -> dict:
    return {"name": name, "description": description, "inputSchema": {
        "type": "object", "properties": {k: {"type": v} for k, v in props.items()}, "required": required}}


class ReferenceServer:
    """The two baselines. Stateless, no extras, short honest descriptions."""

    def __init__(self, root: Path, competent: bool, stdio: benchmark._RawStdio | None) -> None:
        self.root = root
        raw = [{**t, "name": f"benchmcp__{t['name']}"} for t in (stdio.call("tools/list", {})["tools"] if stdio else [])]
        self.catalog = [
            _tool("list_directory", "List a folder.", [], path="string"),
            _tool("read_file", "Read a whole file.", ["path"], path="string"),
            _tool("edit_file", "Replace exact text. edits: [{oldText, newText}].", ["path", "edits"], path="string", edits="array"),
            _tool("write_file", "Create or overwrite a file.", ["path", "content"], path="string", content="string"),
            _tool("run_command", "Run a shell command in the project folder.", ["command"], command="string"),
        ] + ([
            _tool("stat", "File size, line count and modification time.", ["path"], path="string"),
            _tool("read_lines", "Read a line range of a file.", ["path", "start", "end"], path="string", start="integer", end="integer"),
            _tool("grep", "Search a regex. Returns path:line: text. after = lines after each match.", ["pattern"],
                  pattern="string", path="string", after="integer", max="integer"),
            _tool("find_symbol", "Find where a function or class is defined.", ["name"], name="string"),
            _tool("outline", "Functions and classes of a file with line ranges.", ["path"], path="string"),
        ] if competent else [_tool("search_files", "List files that contain a text.", ["text"], text="string")]) + raw

        def files():
            return [p for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts]

        def symbols(p: Path) -> list[tuple[int, int, str]]:
            from . import economy
            return [(s["line"], s["end_line"], s["signature"])
                    for s in economy.extract_outline_text(p, p.read_text(encoding="utf-8"))["symbols"]]

        def run(name: str, a: dict) -> str | dict:
            if name == "list_directory":
                return "\n".join(f"[DIR] {p.name}" if p.is_dir() else
                                 (f"{p.name} {p.stat().st_size} B" if competent else f"[FILE] {p.name}")
                                 for p in sorted((root / a.get("path", "")).iterdir()) if p.name != "__pycache__")
            if name == "read_file":
                return (root / a["path"]).read_text(encoding="utf-8")
            if name == "read_lines":
                lines = (root / a["path"]).read_text(encoding="utf-8").splitlines()
                return "\n".join(lines[a["start"] - 1:a["end"]])
            if name == "stat":
                p = root / a["path"]
                return f"{a['path']} {p.stat().st_size} B {p.read_bytes().count(10)} lines"
            if name == "search_files":
                return "\n".join(p.relative_to(root).as_posix() for p in files() if a["text"] in p.read_text(encoding="utf-8"))
            if name == "find_symbol":
                return "\n".join(f"{p.relative_to(root).as_posix()}:{s}-{e}: {sig}" for p in files() if p.suffix == ".py"
                                 for s, e, sig in symbols(p) if re.search(rf"\b{re.escape(a['name'])}\b", sig))
            if name == "outline":
                return "\n".join(f"{s}-{e} {sig}" for s, e, sig in symbols(root / a["path"]))
            if name == "grep":
                pat, out, hits = re.compile(a["pattern"]), [], 0
                for p in ([root / a["path"]] if a.get("path") else files()):
                    lines = p.read_text(encoding="utf-8").splitlines()
                    rel, last = p.relative_to(root).as_posix(), 0
                    for n, line in enumerate(lines, 1):
                        if hits < a.get("max", 200) and pat.search(line):
                            hits += 1
                            for k in range(max(n, last + 1), min(len(lines), n + a.get("after", 0)) + 1):
                                out.append(f"{rel}:{k}: {lines[k - 1]}")
                                last = k
                return "\n".join(out)
            if name == "edit_file":
                p = root / a["path"]
                text = p.read_text(encoding="utf-8")
                for e in a["edits"]:
                    if text.count(e["oldText"]) != 1:
                        return f"error: oldText found {text.count(e['oldText'])} times"
                    text = text.replace(e["oldText"], e["newText"])
                p.write_bytes(text.encode("utf-8"))
                return f"Edited {a['path']}"
            if name == "write_file":
                _put(root, a["path"], a["content"])
                return f"Wrote {a['path']}"
            if name == "run_command":
                code, out, err, _late = procs.run_hidden(
                    ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", a["command"]], timeout=60, cwd=str(root))
                return f"exit {code}\n" + out.decode("utf-8", "replace") + err.decode("utf-8", "replace")
            return stdio.call("tools/call", {"name": name.split("__", 1)[1], "arguments": a})

        catalog = self.catalog

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_a):
                pass

            def do_POST(self):
                msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8"))
                method, p = msg.get("method"), msg.get("params") or {}
                if method == "tools/list":
                    res: dict = {"tools": catalog}
                elif method == "tools/call":
                    got = run(str(p.get("name")), p.get("arguments") or {})
                    res = got if isinstance(got, dict) else {"content": [{"type": "text", "text": got}]}
                else:
                    res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "ref", "version": "1"}}
                out, hdrs = benchmark._gzip_body(self, json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res},
                                                                  ensure_ascii=False).encode("utf-8"))
                self.send_response(200)
                for k, v in {"Content-Type": "application/json", "Content-Length": str(len(out)), **hdrs}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(out)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.port, self.key = self.httpd.server_address[1], ""

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class GatehouseServer:
    """The real server of this repository with a disposable home."""

    def __init__(self, root: Path, home: Path, config: str, stdio: bool) -> None:
        st = store.Store(home)
        st.set_root(str(root))
        st.config["conditional_reread"] = config == "gh_inm"
        _, self.key = st.create_identity("web-claude", preset="dev", kind="key", label="Claude")
        st.update_identity("web-claude", approval="none", limits={"per_minute": 0, "per_hour": 0}, memory={"mode": "none"})
        agg = aggregator.Aggregator(st)
        if stdio:
            agg.register_stdio("benchmcp", "MCP Teste Stdio", [sys.executable, "-u", "-c", _STDIO])
            agg.test_connection("benchmcp")
        self.disp = mcp_server.MCPDispatcher(st)
        if config == "gh_base":  # layer off: terminal output whole, JSON never as a table
            self.disp.term_logs.smart_truncate = lambda text, **_k: (
                text, {"truncated": False, "total_bytes": len(text.encode()), "bytes_saved": 0, "log_id": None})
        self.srv = mcp_server.GatehouseHTTPServer(self.disp, port=0, aggregator=agg)
        self.port = self.srv.start()

    def stop(self) -> None:
        self.srv.stop()


class Meter:
    """The client side: sends, measures and keeps the only text the agent may use."""

    def __init__(self, server, root: Path) -> None:
        self.client = benchmark._Client(server.port, server.key)
        self.root = str(root)
        self.calls: list[dict] = []
        init = self.client.rpc("initialize", {"protocolVersion": "2025-06-18"})["data"]["result"]
        listed = self.client.rpc("tools/list", {})["data"]["result"]
        self.instruction_tokens = tokens(init.get("instructions") or "") + tokens(json.dumps(listed["tools"], ensure_ascii=False))
        self.params = {t["name"]: set(t["inputSchema"].get("properties") or {}) for t in listed["tools"]}

    def call(self, name: str, **args) -> dict:
        r = self.client.call(name, args)
        res = r["data"]["result"]
        req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}, ensure_ascii=False)
        out = res["content"][0]["text"]
        meta = None
        if "structuredContent" in res and "__" not in name:
            lines = out.splitlines()
            head = lines[:1] + [ln for ln in lines[1:] if ln.startswith(("## ", "filtro: ", "originais: "))]
            meta = tokens(normalize("\n".join(head), self.root)) + tokens(normalize(
                json.dumps(res["structuredContent"], ensure_ascii=False), self.root))
        self.calls.append({
            "tool": name, "meta": meta, "bytes": r["req"] + r["resp_raw"], "ms": r["ms"],
            "payload_tokens": tokens(normalize(req, self.root)) + tokens(normalize(json.dumps(r["data"], ensure_ascii=False), self.root)),
            "args_tokens": tokens(normalize(json.dumps(args, ensure_ascii=False), self.root)),
            "seen_tokens": tokens(normalize(out, self.root)),
        })
        return {"text": out, "error": bool(res.get("isError")) or out.startswith("error:")}

    def report(self, ok: bool) -> dict:
        history = self.instruction_tokens
        total = cached = 0.0
        for c in self.calls:
            total += history + c["args_tokens"]
            cached += history * 0.1 + c["args_tokens"]
            cached += (c["args_tokens"] + c["seen_tokens"]) * 0.9  # new text pays full price once
            history += c["args_tokens"] + c["seen_tokens"]
        return {
            "ok": ok, "calls": len(self.calls), "bytes": sum(c["bytes"] for c in self.calls),
            "payload_tokens": self.instruction_tokens + sum(c["payload_tokens"] for c in self.calls),
            "instruction_tokens": self.instruction_tokens,
            # clients that hand only content.text to the model: catalog + arguments + text
            "model_tokens": history,
            "metadata": [[c["tool"], c["meta"]] for c in self.calls if c["meta"] is not None],
            "latency_ms": round(sum(c["ms"] for c in self.calls), 1),
            "session_tokens_est": round(total + history), "session_tokens_cached_est": round(cached + history * 0.1),
        }


# ------------------------------------------------------------------------- agents
class Naive:
    def __init__(self, m: Meter) -> None:
        self.m = m
        self.have: dict[str, str] = {}

    def ls(self, path: str = "") -> str:
        return self.m.call("list_directory", path=path)["text"]

    def whole(self, path: str) -> str:
        self.have[path] = self.m.call("read_file", path=path)["text"]
        return self.have[path]

    def open_symbol(self, name: str) -> tuple[str, str]:
        """(path, source) of a function whose place is unknown."""
        for path in self.m.call("search_files", text=f"def {name}(")["text"].splitlines():
            src = self.have.get(path) or self.whole(path)
            if f"def {name}(" in src:
                return path, _body(src, name)
        raise LookupError(name)

    def map(self, path: str) -> None:
        self.whole(path)

    def function(self, path: str, name: str, *, again: bool = False) -> str:
        return _body(self.whole(path) if again or path not in self.have else self.have[path], name)

    def usages(self, text: str) -> dict[str, list[str]]:
        paths = self.m.call("search_files", text=text)["text"].splitlines()
        return {p: [ln for ln in self.whole(p).splitlines() if text in ln] for p in paths}

    def edit(self, path: str, pairs: list[tuple[str, str]]) -> bool:
        r = self.m.call("edit_file", path=path, edits=[{"oldText": o, "newText": n} for o, n in pairs])
        for o, n in pairs:
            if path in self.have:
                self.have[path] = self.have[path].replace(o, n, 1)
        return not r["error"]

    def create(self, path: str, content: str) -> bool:
        return not self.m.call("write_file", path=path, content=content)["error"]

    def test(self) -> str:
        return self.m.call("run_command", command=TEST_CMD)["text"]

    def remote(self, query: str) -> str:
        return self.m.call("benchmcp__query_items", filter=query)["text"]

    def logs(self, cat: str) -> tuple[list[str], dict, int]:
        return _answer_logs(self.whole("ci.log").splitlines(), self.whole("relatorio.json"), cat)


class Competent(Naive):
    def open_symbol(self, name):
        rows = _rows(self.m.call("grep", pattern=rf"def {name}\(", after=16, max=1)["text"])
        return rows[0][0], _body("\n".join(r[2] for r in rows), name)

    def map(self, path):
        self.where = {m[3]: (int(m[1]), int(m[2])) for m in re.finditer(
            r"^(\d+)-(\d+) def (\w+)", self.m.call("outline", path=path)["text"], re.M)}

    def function(self, path, name, *, again=False):
        start, end = self.where[name]
        return self.m.call("read_lines", path=path, start=start, end=end)["text"]

    def usages(self, text):
        out: dict[str, list[str]] = {}
        for path, _n, src in _rows(self.m.call("grep", pattern=re.escape(text))["text"]):
            out.setdefault(path, []).append(src)
        return out

    def logs(self, cat):
        failed = [r[2] for r in _rows(self.m.call("grep", pattern="^FAILED ", path="ci.log")["text"])]
        self.m.call("grep", pattern="^FAILED ", path="ci.log", after=2, max=1)
        pairs = "\n".join(r[2] for r in _rows(self.m.call(
            "grep", pattern='"categoria"|"duracao_ms"', path="relatorio.json", max=5000)["text"]))
        rows = re.findall(r'"categoria": "(\w+)",\s*"duracao_ms": (\d+)', pairs)
        return _tests(failed), _count(r[0] for r in rows), sum(int(d) for c, d in rows if c == cat)


class Gatehouse(Naive):
    """Native tools; each layer replaces the step it improves and nothing else."""

    def __init__(self, m: Meter, config: str) -> None:
        super().__init__(m)
        layer = CONFIGS.index(config)
        self.push, self.zoom, self.inm = layer >= 3, layer >= 4, layer >= 5
        self.rev: dict[str, str] = {}
        self.range_rev: dict[tuple, tuple[str, str]] = {}

    def _note(self, path: str, text: str) -> str:
        m = re.search(r"hash ([0-9a-f]{16})", text.split("\n", 1)[0])
        if m:
            self.rev[path] = m[1]
        return text.split("\n", 1)[1] if "\n" in text else ""

    def _plan(self, *steps: dict) -> str:
        return self.m.call("context_query", steps=list(steps))["text"]

    def whole(self, path):
        body, offset = "", 0
        while True:
            text = self.m.call("read_file", path=path, **({"offset": offset} if offset else {}))["text"]
            body += self._note(path, text)
            more = re.search(r"offset=(\d+)", text.split("\n", 1)[0])
            if not more:
                self.have[path] = body
                return body
            offset = int(more[1])

    def lines(self, path: str, start: int, end: int, *, again: bool = False) -> str:
        args = {"path": path, "start_line": start, "end_line": end}
        kept = self.range_rev.get((path, start, end))
        if again and self.inm and kept:
            args["if_none_match"] = kept[0]
        r = self._slice(**args)
        text = r["text"]
        if kept and (text.startswith("Sem mudança") or (r["error"] and "loop_circuit_breaker" in text)):
            return kept[1]
        body = self._note(path, text)
        self.range_rev[(path, start, end)] = (self.rev[path], body)
        return body

    def open_symbol(self, name):
        if self.zoom:
            rows = self._found(self._plan({"op": "find", "text": f"def {name}(", "context": 12, "max": 1}))
            return rows[0][0], _body("\n".join(r[2] for r in rows), name)
        for s in _symbols(self.m.call("search_code", query=name)["text"]):
            if s["name"].split(".")[-1] == name:
                return s["path"], self.lines(s["path"], s["line"], s["end_line"])
        raise LookupError(name)

    def _found(self, text: str) -> list[tuple[str, int, str]]:
        for path, rev in re.findall(r"\(([^()\s]+) revisão ([0-9a-f]{16})\)", text):  # older text format
            self.rev[path] = rev
        rows, path = _rows(text), ""
        for line in text.splitlines():
            file = re.fullmatch(r"(\S+) \(hash ([0-9a-f]{16})\)", line)
            row = re.match(r"(\d+): ?(.*)$", line)
            if file:
                path = file[1]
                self.rev[path] = file[2]
            elif row and path:
                rows.append((path, int(row[1]), row[2]))
        return rows

    def map(self, path):
        text = self.m.call("read_outline", path=path)["text"]
        self._note(path, text)
        self.where = {s["name"]: (s["line"], s["end_line"]) for s in _symbols(text)}

    def function(self, path, name, *, again=False):
        return self.lines(path, *self.where[name], again=again)

    def usages(self, text):
        if not self.zoom:
            found = _match_paths(self.m.call("search_code", query=text.rstrip("("), limit=40)["text"])
            return {p: [ln for ln in self.whole(p).splitlines() if text in ln] for p in found}
        out: dict[str, list[str]] = {}
        for path, _n, src in self._found(self._plan({"op": "find", "text": text, "max": 100})):
            out.setdefault(path, []).append(src)
        return out

    def edit(self, path, pairs):
        if path not in self.rev:
            self.whole(path)
        if pairs and "edits" in self.m.params.get("edit_file", ()):  # offered by the catalog
            r = self.m.call("edit_file", path=path, edits=[{"old_text": o, "new_text": n} for o, n in pairs],
                            expected_hash=self.rev[path])
            self._note(path, r["text"])
            return not r["error"]
        for old, new in pairs:
            r = self.m.call("edit_file", path=path, old_text=old, new_text=new, expected_hash=self.rev[path])
            if r["error"]:
                return False
            self._note(path, r["text"])
        return True

    def test(self):
        return self.m.call("run_terminal", command=TEST_CMD)["text"]

    def logs(self, cat):
        if not self.push:
            return _answer_logs(self._paged("ci.log").splitlines(), self._paged("relatorio.json"), cat)
        text = self._plan({"op": "filter", "path": "ci.log", "contains": "FAILED"},
                          {"op": "find", "path": "ci.log", "text": "FAILED", "context": 2, "max": 1},
                          {"op": "json", "path": "relatorio.json", "count_by": "categoria"},
                          {"op": "json", "path": "relatorio.json", "where": {"categoria": cat}, "sum": "duracao_ms"})
        parts = re.split(r"^## \d+ ", text, flags=re.M)
        count = {r["categoria"]: r["n"] for r in envelope.parse_dense(_after_head(parts[3]))}
        return _tests(parts[1].splitlines()), count, json.loads(_after_head(parts[4]))["soma"]

    def _slice(self, **args) -> dict:
        """A range of lines, through the tool the catalog offers for it."""
        return self.m.call("read_lines" if "read_lines" in self.m.params else "read_file", **args)

    def _paged(self, path: str) -> str:
        body, start = "", 1
        while True:
            text = self._slice(path=path, start_line=start, end_line=start + 399)["text"]
            part = self._note(path, text)
            body += part
            n = part.count("\n")
            if not n or (n < 399 and "Continue com" not in text.split("\n", 1)[0]):
                return body
            start += n


def _after_head(block: str) -> str:
    lines = block.split("\n")
    return "\n".join(lines[3 if lines[1].startswith("filtro: ") else 1:]).strip()


def _symbols(text: str) -> list[dict]:
    """Symbol rows of an outline or a search: `[path:]3-9 def name(...)`, or JSON."""
    out = _json_rows(text, "symbols")
    for m in re.finditer(r"^ *(?:(\S+?):)?(\d+)(?:-(\d+))? (?:[\w.]+: )?(?:async )?(?:def|class) (\w+)", text, re.M):
        out.append({"path": m[1], "name": m[4], "line": int(m[2]), "end_line": int(m[3] or m[2])})
    return out


def _rows(text: str) -> list[tuple[str, int, str]]:
    return [(m[1], int(m[2]), m[3]) for m in re.finditer(r"^([\w./-]+\.\w+):(\d+): ?(.*)$", text, re.M)]


def _match_paths(text: str) -> list[str]:
    """The files under `matches:` in a search answer: a path line, then its numbered lines."""
    block = re.search(r"^matches:\n(.*?)(?=^(?:symbols:|custo de leitura:|imported_by:)|\Z)", text, re.M | re.S)
    return [ln for ln in (block[1] if block else "").splitlines() if not re.match(r"\d+: ", ln)]


def _json_rows(text: str, key: str) -> list[dict]:
    out, on = [], False
    for line in text.splitlines():
        if not line.startswith(("{", '"')):
            on = line.startswith(f"{key}:")
        elif on and line.startswith("{"):
            out.append(json.loads(line))
    return out


def _body(src: str, name: str) -> str:
    m = re.search(rf"^def {name}\(.*?(?=^\S|\Z)", src.replace("\r\n", "\n"), re.M | re.S)
    if not m:
        raise LookupError(name)
    return m[0].rstrip()


def _tests(lines) -> list[str]:
    return sorted({m[1] for ln in lines for m in [re.search(r"FAILED tests/(test_mod_\d+)\.py", ln)] if m})


def _count(values) -> dict:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def _answer_logs(log: list[str], report: str, cat: str) -> tuple[list[str], dict, int]:
    rows = json.loads(report)
    return (_tests(log), _count(r["categoria"] for r in rows), sum(r["duracao_ms"] for r in rows if r["categoria"] == cat))


# ------------------------------------------------------------------------- sessions
def run_debug(a: Naive, _goal: dict) -> bool:
    a.ls()
    failed = re.search(r"FAIL: (\w+)", a.test())
    if not failed:
        return False
    _path, src = _try_method(a, failed[1])
    name = re.search(r"(etapa_\d)\(", src)[1]
    while True:
        path, src = a.open_symbol(name)
        if "Soma" in src and "base - taxa" in src:
            break
        name = re.search(r"return (etapa_\d)\(", src)[1]
    return a.edit(path, [("valor = base - taxa", "valor = base + taxa")]) and "FAIL" not in a.test()


def _try_method(a: Naive, name: str) -> tuple[str, str]:
    """The failing test is a method: every agent simply opens the small test file."""
    return "test_app.py", a.whole("test_app.py")


def run_long(a: Naive, goal: dict) -> bool:
    a.map("regras.py")
    for op, f in goal["turns"]:
        src = a.function("regras.py", f, again=op != "read")
        value = int(re.search(r"fator = (\d+)", src)[1])
        if op == "edit":
            head = f'def {f}(x):\n    """Calculo auxiliar {f}."""\n    fator = '
            if not a.edit("regras.py", [(f"{head}{value}\n", f"{head}{value + 1}\n")]):
                return False
            if f"fator = {value + 1}" not in a.function("regras.py", f, again=True):
                return False
    return "FAIL" not in a.test()


def run_refactor(a: Naive, _goal: dict) -> bool:
    a.ls()
    for path, lines in a.usages("calc_antigo(").items():
        if not a.edit(path, [(ln, ln.replace("calc_antigo(", "calc_novo(")) for ln in lines]):
            return False
    return "FAIL" not in a.test()


def run_logs(a: Naive, goal: dict) -> bool:
    return a.logs(goal["cat"]) == (goal["failing"], goal["count"], goal["sum"])


def run_worst(a: Naive, goal: dict) -> bool:
    got = {p: int(re.search(r"limite = (\d+)", a.whole(p))[1]) for p in goal["small"]}
    first = next(iter(got))
    ok = a.edit(first, [(f"limite = {got[first]}", f"limite = {got[first] + 1}")])
    ok = a.create("nota.txt", f"limites: {sum(got.values())}\n") and ok
    key = int(re.search(r"contrato e (\d+)", a.whole("ata.txt"))[1])
    refs = [re.search(rf"{q}-7", a.remote(q)) for q in goal["queries"]]
    return bool(ok and got == goal["small"] and key == goal["key"] and all(refs))


SESSIONS = {
    "debug": ("Achar e corrigir um bug entre 4 a 6 arquivos", make_debug, run_debug),
    "longa": ("Sessão longa no mesmo módulo, com releituras e edições", make_long, run_long),
    "refatoracao": ("Renomear função em 8 a 11 arquivos, pouco reuso", make_refactor, run_refactor),
    "logs": ("Responder sobre log de CI e relatório JSON volumosos", make_logs, run_logs),
    "pior_caso": ("MCP agregado, arquivos < 5 KB e texto único", make_worst, run_worst),
}


def _verify(kind: str, goal: dict, ws: Path) -> bool:
    """The oracle does not trust the agent: it looks at the folder itself."""
    if kind in ("debug", "longa", "refatoracao"):
        p = procs.run_hidden([sys.executable, "-m", "unittest", "-q", "test_app"], timeout=60, cwd=str(ws))
        return p[0] == 0
    if kind == "pior_caso":
        first = next(iter(goal["small"]))
        return (f"limite = {goal['small'][first] + 1}\n" in (ws / first).read_text(encoding="utf-8")
                and (ws / "nota.txt").read_text(encoding="utf-8") == f"limites: {sum(goal['small'].values())}\n")
    return True


def run_one(kind: str, config: str, seed: int, *, repeat: int = 1) -> list[dict]:
    """One paired session; `repeat` > 1 runs it again on the same, now warm, server."""
    _label, make, play = SESSIONS[kind]
    td = Path(tempfile.mkdtemp(prefix="gh-sess-")).resolve()  # the long form: error traces never show RUNNER~1
    stdio = server = None
    # An edit that keeps the size, in the same second, would run the old cached bytecode.
    bytecode = os.environ.get("PYTHONDONTWRITEBYTECODE")
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        ws = td / "ws"
        ws.mkdir()
        needs_mcp = kind == "pior_caso"
        if config.startswith("gh_"):
            server = GatehouseServer(ws, td / "home", config, needs_mcp)
        else:
            stdio = benchmark._RawStdio(_STDIO) if needs_mcp else None
            server = ReferenceServer(ws, config == COMPETENT, stdio)
        out = []
        for _ in range(repeat):
            for old in list(ws.iterdir()):
                shutil.rmtree(old) if old.is_dir() else old.unlink()
            goal = make(random.Random(f"{kind}:{seed}"), ws)
            m = Meter(server, ws)
            agent = {NAIVE: Naive, COMPETENT: Competent}.get(config, lambda x: Gatehouse(x, config))(m)
            why = ""
            try:
                ok = play(agent, goal) and _verify(kind, goal, ws)
            except (LookupError, TypeError, ValueError, KeyError) as exc:
                ok, why = False, f"{type(exc).__name__}: {exc}"
            m.client.close()
            out.append({"kind": kind, "config": config, "seed": seed, **m.report(ok), "why": why})
        return out
    finally:
        if bytecode is None:
            os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
        else:
            os.environ["PYTHONDONTWRITEBYTECODE"] = bytecode
        if server:
            server.stop()
        if stdio:
            stdio.stop()
        shutil.rmtree(td, ignore_errors=True)


def _pair_job(job: tuple[str, int, tuple[str, ...]]) -> list[dict]:
    kind, seed, configs = job
    order = configs if seed % 2 == 0 else configs[::-1]  # alternate who goes first
    return [r for c in order for r in run_one(kind, c, seed)]


# ------------------------------------------------------------------------- listing stat
def run_listing_stat(seeds: int) -> dict:
    """Does the rich stat pay for itself? An agent must find a setting in a folder it does
    not know. It opens candidates from the smallest up and skips what it can tell is
    generated, minified, lock or huge. Lean listing = name, size and date."""
    rows = []
    for seed in range(seeds):
        rng = random.Random(f"stat:{seed}")
        td = Path(tempfile.mkdtemp(prefix="gh-stat-")).resolve()  # the long form: error traces never show RUNNER~1
        try:
            ws = td / "ws"
            ws.mkdir()
            names = [f"mod_{i:02d}.py" for i in range(rng.randint(20, 40))]
            for n in names:
                _put(ws, n, _module(rng, n[4:6], rng.randint(1, 16)))
            for k in range(rng.randint(1, 4)):  # small generated/minified files: size alone does not tell
                _put(ws, f"esquema_{k}.py", "# @generated\n" + _module(rng, f"g{k}", rng.randint(2, 10)))
            _put(ws, "painel.js", "var a=1;" * rng.randint(400, 3000))
            _put(ws, "package-lock.json", json.dumps({f"p{i}": rng.getrandbits(64) for i in range(rng.randint(80, 2000))}, indent=1))
            target = rng.choice(names)
            (ws / target).write_bytes((ws / target).read_bytes() + b"\nLIMITE_GLOBAL = 42\n")
            srv = GatehouseServer(ws, td / "home", PRODUCT, False)
            try:
                m = Meter(srv, ws)
                rich = m.call("list_directory")["text"]
                entries = []
                for line in rich.splitlines()[1:]:
                    parts = line.split(" · ")
                    entries.append((int(parts[1].split()[0]), parts[0], parts[-1] if parts[-1] in ("gerado", "minificado", "lock") else ""))
                lean = "\n".join([rich.splitlines()[0]] + [" · ".join(ln.split(" · ")[:3]) for ln in rich.splitlines()[1:]])
                mid = "\n".join([rich.splitlines()[0]] + [
                    " · ".join([p for p in ln.split(" · ")[:3]] + [p for p in ln.split(" · ")[3:] if "linhas" in p])
                    for ln in rich.splitlines()[1:]])
                cost = {}
                for size, name, _flag in sorted(entries):
                    if size <= 32768:
                        cost[name] = tokens(normalize(m.call("read_file", path=name)["text"], str(ws)))

                def spent(skip_flagged: bool) -> int:
                    used = 0
                    for size, name, flag in sorted(entries):
                        if size > 32768 or (skip_flagged and flag):
                            continue
                        used += cost[name]
                        if name == target:
                            break
                    return used

                t_rich, t_lean, t_mid = (tokens(normalize(x, str(ws))) for x in (rich, lean, mid))
                rows.append({"seed": seed, "files": len(entries), "extra_listing": t_rich - t_lean,
                             "extra_lines_only": t_mid - t_lean, "avoided_reads": spent(False) - spent(True)})
            finally:
                srv.stop()
        finally:
            shutil.rmtree(td, ignore_errors=True)
    extra, avoided = sum(r["extra_listing"] for r in rows), sum(r["avoided_reads"] for r in rows)
    return {"rows": rows, "extra_listing_tokens": extra, "avoided_read_tokens": avoided,
            "extra_lines_only_tokens": sum(r["extra_lines_only"] for r in rows),
            "sessions_that_paid": sum(r["avoided_reads"] > r["extra_listing"] for r in rows), "pays": avoided > extra}


# ------------------------------------------------------------------------- statistics
def _q(values: list[float], q: float) -> float:
    s = sorted(values)
    if not s:
        return 0.0
    pos = (len(s) - 1) * q
    lo = int(pos)
    return s[lo] + (s[min(lo + 1, len(s) - 1)] - s[lo]) * (pos - lo)


def spread(values: list[float], nd: int = 1) -> dict:
    return {"p10": round(_q(values, 0.1), nd), "median": round(_q(values, 0.5), nd), "p90": round(_q(values, 0.9), nd)}


def reductions(rows: list[dict], config: str, baseline: str, field: str = "payload_tokens") -> dict[str, list[float]]:
    """Per session type, one reduction per seed. A pair counts only when both succeeded."""
    by = {(r["kind"], r["config"], r["seed"]): r for r in rows}
    out: dict[str, list[float]] = {}
    for (kind, cfg, seed), r in sorted(by.items()):
        base = by.get((kind, baseline, seed))
        if cfg == config and base and r["ok"] and base["ok"]:
            out.setdefault(kind, []).append((1 - r[field] / base[field]) * 100)
    return out


def tokenizer_check() -> dict | None:
    """How far gh-lextok-1 is from a public tokenizer, when tiktoken happens to be installed."""
    try:
        import tiktoken
        enc = tiktoken.get_encoding("o200k_base")
    except Exception:
        return None
    with tempfile.TemporaryDirectory(prefix="gh-tok-") as td:
        ws = Path(td)
        out = {}
        for kind, (_l, make, _p) in SESSIONS.items():
            d = ws / kind
            d.mkdir()
            make(random.Random(f"{kind}:0"), d)
            text = "\n".join(p.read_text(encoding="utf-8") for p in sorted(d.iterdir()))
            out[kind] = round(tokens(text) / len(enc.encode(text)), 2)
    return {"against": "tiktoken o200k_base", "ratio": out}


def run(seeds: int = DEFAULT_SEEDS, *, configs: tuple[str, ...] = CONFIGS, kinds: tuple[str, ...] = tuple(SESSIONS),
        workers: int = 4, latency_seeds: int = 3, stat_seeds: int | None = None) -> dict:
    jobs = [(k, s, configs) for s in range(seeds) for k in kinds]
    if workers > 1:
        with concurrent.futures.ProcessPoolExecutor(workers) as pool:
            rows = [r for part in pool.map(_pair_job, jobs) for r in part]
    else:
        rows = [r for j in jobs for r in _pair_job(j)]
    rows.sort(key=lambda r: (r["kind"], r["config"], r["seed"]))
    report: dict = {
        "harness": HARNESS_VERSION, "tokenizer": TOKENIZER, "seeds": seeds, "rows": rows,
        "tokenizer_check": tokenizer_check(),
        "success": {c: f"{sum(r['ok'] for r in rows if r['config'] == c)}/{sum(r['config'] == c for r in rows)}" for c in configs},
    }
    for base in (b for b in (COMPETENT, NAIVE) if b in configs):
        table = {}
        for c in configs:
            if c in (NAIVE, COMPETENT):
                continue
            red = reductions(rows, c, base)
            flat = [v for vs in red.values() for v in vs]
            table[c] = {"per_session": {k: spread(v) for k, v in red.items()}, "all_sessions": spread(flat) if flat else None}
            seen = [v for vs in reductions(rows, c, base, "model_tokens").values() for v in vs]
            table[c]["model_text"] = {"per_session": {k: spread(v) for k, v in reductions(rows, c, base, "model_tokens").items()},
                                      "all_sessions": spread(seen) if seen else None}
        report[f"vs_{base}"] = table
    report["medians"] = {k: {c: {f: round(statistics.median(r[f] for r in rows if r["kind"] == k and r["config"] == c), 1)
                                 for f in ("payload_tokens", "model_tokens", "calls", "bytes", "instruction_tokens",
                                           "session_tokens_est", "session_tokens_cached_est")} for c in configs} for k in kinds}
    by_tool: dict[str, list[int]] = {}
    for r in rows:
        if r["config"] == PRODUCT:
            for tool, n in r["metadata"]:
                by_tool.setdefault(tool, []).append(n)
    report["metadata"] = {t: {"median": round(statistics.median(v)), "max": max(v), "calls": len(v)} for t, v in sorted(by_tool.items())}
    if latency_seeds:  # alone, one at a time: numbers from a busy machine are not latency
        lat: dict = {}
        for k in kinds:
            for c in (COMPETENT, PRODUCT):
                runs = [run_one(k, c, s, repeat=2) for s in range(latency_seeds)]
                lat.setdefault(k, {})[c] = {"cold_ms": round(statistics.median(r[0]["latency_ms"] for r in runs)),
                                            "warm_ms": round(statistics.median(r[1]["latency_ms"] for r in runs))}
        report["latency"] = lat
    if stat_seeds is None or stat_seeds:
        report["listing_stat"] = run_listing_stat(stat_seeds or max(10, seeds))
    return report


def _print(rep: dict) -> None:
    print(f"Gatehouse — benchmark de sessão v{rep['harness']} · tokenizador {rep['tokenizer']} · {rep['seeds']} sementes por sessão-tipo")
    print("Medido: corpos JSON-RPC + catálogo + instruções. Sucesso por oráculo:", rep["success"])
    for base in (COMPETENT, NAIVE):
        print(f"\nRedução de tokens de payload contra o baseline {base} (P10 / mediana / P90, %)")
        print(f"{'sessão-tipo':<14}" + "".join(f"{c:>26}" for c in rep[f"vs_{base}"]))
        for k in list(rep["medians"]) + ["TODAS"]:
            cells = []
            for c, t in rep[f"vs_{base}"].items():
                s = t["all_sessions"] if k == "TODAS" else t["per_session"].get(k)
                cells.append(f"{s['p10']:.1f} / {s['median']:.1f} / {s['p90']:.1f}" if s else "—")
            print(f"{k:<14}" + "".join(f"{x:>26}" for x in cells))
        m = rep[f"vs_{base}"][PRODUCT]["model_text"]
        print(f"Só o texto que chega ao modelo ({PRODUCT}): " + "; ".join(
            f"{k} {v['median']:.1f}" for k, v in {**m["per_session"], "TODAS": m["all_sessions"]}.items() if v))
    print("\nMedianas por sessão: tokens de payload | texto visto pelo modelo | chamadas | ESTIMATIVA da sessão | ESTIMATIVA com cache de prefixo")
    for k, cs in rep["medians"].items():
        for c, v in cs.items():
            print(f"{k:<12}{c:<13}{v['payload_tokens']:>10,.0f}{v['model_tokens']:>10,.0f}{v['calls']:>6.0f}{v['session_tokens_est']:>12,.0f}{v['session_tokens_cached_est']:>12,.0f}")
    if rep.get("metadata"):
        print("Metadados por resposta (mediana de tokens): " + "; ".join(f"{t} {v['median']}" for t, v in rep["metadata"].items()))
    for k, cs in (rep.get("latency") or {}).items():
        print(f"latência {k:<12}" + "  ".join(f"{c}: frio {v['cold_ms']} ms, aquecido {v['warm_ms']} ms" for c, v in cs.items()))
    st = rep.get("listing_stat")
    if st:
        print(f"\nStat rico na listagem: custa {st['extra_listing_tokens']} tokens a mais, evita {st['avoided_read_tokens']} "
              f"em leituras; pagou em {st['sessions_that_paid']} de {len(st['rows'])} sessões -> {'fica' if st['pays'] else 'não se paga'}")
    if rep.get("tokenizer_check"):
        print("Tokenizador contra", rep["tokenizer_check"]["against"], rep["tokenizer_check"]["ratio"])


def main() -> int:
    ap = argparse.ArgumentParser(prog="gatehouse.session_benchmark")
    ap.add_argument("--seeds", type=int, default=DEFAULT_SEEDS)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    rep = run(args.seeds, workers=args.workers)
    if args.out:
        Path(args.out).write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(rep, ensure_ascii=False, indent=1)) if args.json else _print(rep)
    failed = [f"{r['kind']}/{r['config']}/{r['seed']} {r['why']}" for r in rep["rows"] if not r["ok"]]
    if failed:
        print("Sessões que falharam no oráculo (fora da conta de economia):", *failed[:20], sep="\n  ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
