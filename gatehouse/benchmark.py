"""Reproducible economy benchmark — like with like.

Run it yourself:

    python -m gatehouse.benchmark            # readable table
    python -m gatehouse.benchmark --json     # full report as JSON

What is compared
----------------
Every flow runs twice, over real HTTP/1.1 keep-alive on loopback, against two servers
started by this script:

* **Gatehouse** — the real MCP server of this repository (outline, slices, hash delta,
  slim catalog, normalized aggregates).
* **Direct** — a plain reference MCP server written below (`_DirectServer`) that does
  what a typical filesystem MCP does: read_file returns the whole file (one copy only),
  list_directory returns "[FILE] name" lines, edit_file returns a unified diff,
  write_file returns one line, tools/list returns the SAME tool set with full
  descriptions and the aggregated servers' raw schemas, and aggregated calls are
  forwarded raw (as the AI would get them connecting to those servers directly).

Both servers follow the same compression rule (gzip level 5 when the client accepts it
and the body has ≥ 256 B), and both sides are measured the same way:

* request body + response body, always (bytes of the JSON-RPC bodies; HTTP headers are
  not counted on either side);
* two published bases: **uncompressed** (what the model reads; tokens follow this) and
  **gzip** (what crosses the network);
* latencies measured on both sides, one by one (nothing is multiplied).

Nothing here is a constant disguised as a measurement. Cut responses (aggregate
payloads above the cut limit) are not part of any flow: a cut is not economy.
Floors (`FLOORS`) are the minimum reductions this repository publishes; the gate fails
if any gated flow measures below its floor on either base.
"""
from __future__ import annotations

import argparse
import difflib
import gzip
import http.client
import json
import re
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import aggregator, mcp_server, procs, store

GZIP_MIN_BYTES = 256
GZIP_LEVEL = 5

# Published floors: minimum reduction %, (uncompressed base, gzip base). Measured values
# sit above them with margin; see PROVA.md. None = no claim on that base (Gatehouse does
# not win there, and the report says so). Flows not listed are reported, not gated.
FLOORS: dict[str, tuple[float, float | None]] = {
    "catalogo_ferramentas": (30.0, 25.0),
    "ler_arquivo_25kb": (75.0, 5.0),
    "ler_arquivo_100kb": (80.0, 45.0),
    # The conditional reread is an owner flag, off by default. This floor holds only
    # with it on; the default reread (releitura_25kb) returns everything and is not gated.
    "releitura_condicional_25kb": (92.0, 50.0),
    "buscar_codigo": (95.0, 85.0),
    # Aggregated answers go in content.text AND structuredContent, so only the
    # re-query (unchanged) saves; the old 55% floors no longer hold.
    "agregado_stdio_normalizado": (35.0, None),
    "ler_memoria_ov": (35.0, None),
    "fluxo_composto_sessao": (75.0, 45.0),
}

_BENCH_STDIO_MCP = """
import json, sys
BIG = {"records": [{"id": i, "title": f"Registro tecnico numero {i}", "body": "detalhe operacional " * 14} for i in range(8)]}
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}
    elif m == "tools/list":
        res = {"tools": [{
            "name": "query_items",
            "annotations": {"readOnlyHint": True},
            "description": "Consulta detalhada de itens estruturados no servidor remoto com filtros completos e ordenacao.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": {"type": "string", "description": "Expressao de filtro completo"},
                    "page": {"type": "integer", "description": "Numero da pagina"},
                    "page_size": {"type": "integer", "description": "Quantidade de itens por pagina"},
                    "sort": {"type": "string", "description": "Campo de ordenacao"},
                },
            },
        }]}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": json.dumps(BIG)}], "structuredContent": BIG}
    else:
        res = {}
    if msg.get("id") is None:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}) + "\\n")
    sys.stdout.flush()
"""


def _gzip_body(handler: BaseHTTPRequestHandler, body: bytes) -> tuple[bytes, dict]:
    """The one compression rule both servers follow."""
    ae = (handler.headers.get("Accept-Encoding") or "").lower()
    if "gzip" in ae and len(body) >= GZIP_MIN_BYTES:
        gz = gzip.compress(body, compresslevel=GZIP_LEVEL)
        if len(gz) < len(body):
            return gz, {"Content-Encoding": "gzip"}
    return body, {}


class _BenchOVServer:
    """Fake OpenViking memory server (raw MCP over HTTP)."""

    def __init__(self) -> None:
        mem = {
            "results": [
                {"uri": f"viking://user/dono/projetos/nota_{i}.md",
                 "abstract": f"Decisao de arquitetura {i}: " + ("contexto detalhado do projeto " * 8),
                 "score": round(0.99 - i * 0.01, 2)}
                for i in range(8)
            ]
        }
        raw = {"content": [{"type": "text", "text": json.dumps(mem)}], "structuredContent": mem}

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                m = msg.get("method")
                if m == "tools/list":
                    res = {"tools": [
                        {"name": "search", "annotations": {"readOnlyHint": True},
                         "description": "Busca semantica na memoria persistente do usuario com filtros de namespace e limite configuravel.",
                         "inputSchema": {"type": "object", "properties": {
                             "query": {"type": "string", "description": "Texto da consulta"},
                             "limit": {"type": "integer", "description": "Maximo de resultados"}}}},
                    ]}
                elif m == "tools/call":
                    res = raw
                else:
                    res = {}
                body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def call_raw(self, method: str, params: dict) -> dict:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:  # loopback only
            return json.loads(r.read().decode("utf-8")).get("result") or {}

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class _RawStdio:
    """Talks to the raw stdio MCP the same way a client connected directly would."""

    def __init__(self, script: str) -> None:
        self._lock = threading.Lock()
        self._id = 0
        self._p = procs.spawn_hidden([sys.executable, "-u", "-c", script], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.call("initialize", {"protocolVersion": "2025-06-18"})

    def call(self, method: str, params: dict) -> dict:
        with self._lock:
            self._id += 1
            line = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}) + "\n"
            self._p.stdin.write(line.encode("utf-8"))
            self._p.stdin.flush()
            return json.loads(self._p.stdout.readline().decode("utf-8")).get("result") or {}

    def stop(self) -> None:
        try:
            self._p.kill()
            self._p.wait(timeout=5)
        except Exception:
            pass


class _DirectServer:
    """Plain reference MCP server: no outline, no slices, no delta, no slim catalog."""

    def __init__(self, root: Path, catalog: list[dict], stdio: _RawStdio, ov: _BenchOVServer) -> None:
        self.root = root
        self.catalog = catalog

        def tool(name: str, args: dict) -> dict:
            if name == "read_file":
                txt = (root / args["path"]).read_text(encoding="utf-8")
                return {"content": [{"type": "text", "text": txt}]}
            if name == "list_directory":
                d = root / args["path"]
                lines = [f"[{'DIR' if p.is_dir() else 'FILE'}] {p.name}" for p in sorted(d.iterdir())]
                return {"content": [{"type": "text", "text": "\n".join(lines)}]}
            if name == "write_file":
                (root / args["path"]).write_text(args["content"], encoding="utf-8")
                return {"content": [{"type": "text", "text": f"Successfully wrote to {args['path']}"}]}
            if name == "edit_file":
                p = root / args["path"]
                old = p.read_text(encoding="utf-8")
                new = old
                for e in args["edits"]:
                    new = new.replace(e["oldText"], e["newText"], 1)
                p.write_text(new, encoding="utf-8")
                diff = "\n".join(difflib.unified_diff(old.splitlines(), new.splitlines(),
                                                      fromfile=args["path"], tofile=args["path"], lineterm=""))
                return {"content": [{"type": "text", "text": f"```diff\n{diff}\n```\n\n"}]}
            if name == "benchmcp__query_items":
                return stdio.call("tools/call", {"name": "query_items", "arguments": args})
            if name == "ov__search":
                return ov.call_raw("tools/call", {"name": "search", "arguments": args})
            return {"content": [{"type": "text", "text": f"unknown tool {name}"}], "isError": True}

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                m = msg.get("method")
                if m == "initialize":
                    res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                           "serverInfo": {"name": "direct-reference", "version": "1.0"}}
                elif m == "tools/list":
                    res = {"tools": catalog}
                elif m == "tools/call":
                    p = msg.get("params") or {}
                    res = tool(str(p.get("name")), p.get("arguments") or {})
                else:
                    res = {}
                body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res},
                                  ensure_ascii=False).encode("utf-8")
                out, hdrs = _gzip_body(self, body)
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(out)))
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(out)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _make_py_file(target_bytes: int, tag: str) -> str:
    head = f'"""Modulo {tag} do corpus congelado do Gatehouse."""\nimport json\nimport os\n\n'
    tail = f'\ndef target_{tag}(valor: int) -> int:\n    """Funcao alvo para leitura por fatia e edicao."""\n    return valor * 2 + 7\n'
    blocks = []
    i = 0
    while len((head + "".join(blocks) + tail).encode("utf-8")) < target_bytes:
        if target_bytes >= 20000:
            body_lines = "\n".join(
                f"    acc += (x + {j}) * {i + 1}  # passo de processamento deterministico {tag}_{i}_{j}"
                for j in range(14)
            )
            blocks.append(f"def helper_{tag}_{i}(x: int) -> int:\n    acc = 0\n{body_lines}\n    return acc\n\n")
        else:
            blocks.append(f"def helper_{tag}_{i}(x: int) -> int:\n    # comentario deterministico do corpus {tag} bloco {i}\n    return x + {i}\n\n")
        i += 1
    return head + "".join(blocks) + tail


CORPUS = [
    ("tiny_500b.py", 500, "tiny"),
    ("small_5kb.py", 5120, "small"),
    ("medium_25kb.py", 25600, "med"),
    ("large_100kb.py", 102400, "large"),
]


def _build_frozen_corpus(ws: Path) -> dict[str, int]:
    """Deterministic frozen corpus (500 B, 5 KB, 25 KB, 100 KB + 40-file folder)."""
    sizes: dict[str, int] = {}
    for fname, tgt, tag in CORPUS:
        p = ws / fname
        p.write_bytes(_make_py_file(tgt, tag).encode("utf-8"))
        sizes[fname] = p.stat().st_size
    sub = ws / "pasta_grande"
    sub.mkdir(exist_ok=True)
    for i in range(40):
        (sub / f"documento_{i:02d}.txt").write_bytes(f"conteudo item {i}\n".encode("utf-8"))
    sizes["pasta_grande_items"] = 40
    return sizes


class _Client:
    """One keep-alive connection; every call returns measured bytes and latency."""

    def __init__(self, port: int, key: str = "") -> None:
        self.port = port
        self.key = key
        self.sid = ""
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        self._id = 0

    def rpc(self, method: str, params: dict, *, close_after: bool = False,
            conn: http.client.HTTPConnection | None = None) -> dict:
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params},
                             ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "Accept-Encoding": "gzip",
                "Connection": "close" if close_after else "keep-alive"}
        if self.key:
            hdrs["Authorization"] = f"Bearer {self.key}"
        if self.sid:
            hdrs["Mcp-Session-Id"] = self.sid
        c = conn or self.conn
        t0 = time.perf_counter()
        c.request("POST", "/mcp", body=payload, headers=hdrs)
        resp = c.getresponse()
        wire = resp.read()
        lat = (time.perf_counter() - t0) * 1000.0
        self.sid = resp.getheader("Mcp-Session-Id") or self.sid
        raw = gzip.decompress(wire) if (resp.getheader("Content-Encoding") or "").lower() == "gzip" else wire
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return {"data": data, "req": len(payload), "resp_raw": len(raw), "resp_wire": len(wire), "ms": lat}

    def call(self, name: str, args: dict) -> dict:
        return self.rpc("tools/call", {"name": name, "arguments": args})

    def close(self) -> None:
        self.conn.close()


def _sum(calls: list[dict]) -> dict:
    return {
        "calls": len(calls),
        "req_bytes": sum(c["req"] for c in calls),
        "resp_bytes": sum(c["resp_raw"] for c in calls),
        "resp_gzip_bytes": sum(c["resp_wire"] for c in calls),
        "raw_total": sum(c["req"] + c["resp_raw"] for c in calls),
        "gzip_total": sum(c["req"] + c["resp_wire"] for c in calls),
        "latency_ms": round(sum(c["ms"] for c in calls), 2),
    }


def _pct(baseline: int, actual: int) -> float:
    if baseline <= 0:
        return 0.0
    return round((1.0 - (actual / baseline)) * 100.0, 1)


def _pctl(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(len(s) * q))], 2)


def _flow(name: str, label: str, source: str, gh: list[dict], direct: list[dict], *,
          gh_steps: str, direct_steps: str, cause: str = "") -> dict:
    g, d = _sum(gh), _sum(direct)
    floor = FLOORS.get(name)
    f = {
        "flow": name,
        "label": label,
        "source": source,
        "gate_required": floor is not None,
        "floor_raw_pct": floor[0] if floor else None,
        "floor_gzip_pct": floor[1] if floor else None,
        "gatehouse_steps": gh_steps,
        "direct_steps": direct_steps,
        "gatehouse": g,
        "direct": d,
        "reduction_raw_pct": _pct(d["raw_total"], g["raw_total"]),
        "reduction_gzip_pct": _pct(d["gzip_total"], g["gzip_total"]),
        # Flat columns kept for the panel (gzip base: what crosses the network).
        "req_bytes": g["req_bytes"],
        "resp_bytes": g["resp_bytes"],
        "wire_bytes": g["gzip_total"],
        "baseline_bytes": d["gzip_total"],
        "raw_bytes": g["raw_total"],
        "baseline_raw_bytes": d["raw_total"],
        "round_trips": g["calls"],
        "baseline_round_trips": d["calls"],
        "latency_ms": g["latency_ms"],
        "baseline_latency_ms": d["latency_ms"],
        "cause": cause,
    }
    f["reduction_pct"] = f["reduction_gzip_pct"]
    if floor:
        f["floor_pct"] = floor[1] if floor[1] is not None else floor[0]
        f["passed"] = f["reduction_raw_pct"] >= floor[0] and (
            floor[1] is None or f["reduction_gzip_pct"] >= floor[1])
    return f


def _direct_catalog(disp: mcp_server.MCPDispatcher, agg: aggregator.Aggregator, gh_tools: list[dict]) -> list[dict]:
    """The same tools the AI sees in Gatehouse, described in full (what tool_describe
    returns for native tools; each aggregated server's raw schema as it publishes it)."""
    native = {schema["name"]: schema for _, schema in mcp_server.BUILTIN_TOOLS}
    raw_agg: dict[str, dict] = {}
    for rec in list(agg._servers.values()):
        for t in agg._fetch_tools(rec):
            raw_agg[f"{rec['prefix']}__{t.get('name', '')}"] = t
    out = []
    for t in gh_tools:
        n = t["name"]
        if n in native:
            out.append(mcp_server.full_schema(n))
        elif n in raw_agg:
            full = dict(raw_agg[n])
            full["name"] = n
            out.append(full)
        else:
            out.append(t)
    return out


def run_benchmark(*, save_to_home: Path | None = None) -> dict:
    """Run every flow against Gatehouse and the direct reference server; return the report."""
    tmp_parent = None
    if save_to_home is not None:
        tmp_parent = Path(save_to_home) / "tmp"
        tmp_parent.mkdir(parents=True, exist_ok=True)
    td = Path(tempfile.mkdtemp(prefix="gh-bench-", dir=tmp_parent))
    ov = _BenchOVServer()
    stdio = None
    srv = None
    direct_srv = None
    try:
        ws = td / "workspace"
        ws.mkdir(parents=True, exist_ok=True)
        corpus_sizes = _build_frozen_corpus(ws)
        ws_direct = td / "workspace_direct"
        shutil.copytree(ws, ws_direct)

        st = store.Store(td)
        st.set_root(str(ws))
        _, key = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        agg = aggregator.Aggregator(st)
        agg.register_http("ov", "Memória (OpenViking)", ov.url, is_memory=True)
        agg.register_stdio("benchmcp", "MCP Teste Stdio", [sys.executable, "-u", "-c", _BENCH_STDIO_MCP])
        agg.test_connection("ov")
        agg.test_connection("benchmcp")

        disp = mcp_server.MCPDispatcher(st)
        disp.code_index.sync(ws, force=True)
        heavy = "\n\n".join(
            f"## Referencia {i}\n" + (f"Regra detalhada {i}: conferir invariantes de protocolo, latencia e seguranca em cada modulo. " * 25)
            for i in range(1, 7)
        )
        disp.skills.create_skill("skill-monolitica-bench", "Playbook monolitico completo para comparativo.", heavy)
        disp.skills.create_skill(
            "skill-progressiva-bench",
            "Playbook progressivo enxuto com referencias sob demanda.",
            "# Guia Curto\n1. Use read_outline e read_lines.\n2. Carregue refs/ref_1.md apenas se precisar de detalhes.",
            refs={f"ref_{i}.md": f"# Referencia {i}\n" + (f"Regra detalhada {i}: conferir invariantes de protocolo, latencia e seguranca em cada modulo. " * 25) for i in range(1, 7)},
        )
        srv = mcp_server.GatehouseHTTPServer(disp, port=0, aggregator=agg)
        port = srv.start()

        gh = _Client(port, key)
        gh.rpc("initialize", {"protocolVersion": "2025-06-18"})
        tl = gh.rpc("tools/list", {})
        gh_tools = tl["data"]["result"]["tools"]

        stdio = _RawStdio(_BENCH_STDIO_MCP)
        direct_srv = _DirectServer(ws_direct, _direct_catalog(disp, agg, gh_tools), stdio, ov)
        dr = _Client(direct_srv.port)
        dr.rpc("initialize", {"protocolVersion": "2025-06-18"})

        flows: list[dict] = []
        try:
            # Catalog: one tools/list each, as every client does on connect.
            g_cat = gh.rpc("tools/list", {})
            d_cat = dr.rpc("tools/list", {})
            flows.append(_flow("catalogo_ferramentas", "Catálogo de ferramentas (1 listagem)", "native",
                               [g_cat], [d_cat], gh_steps="tools/list enxuto",
                               direct_steps="tools/list com descrições completas e esquemas crus",
                               cause="mesmo conjunto de ferramentas; diferença = descrições curtas + esquema completo sob demanda"))
            etag = g_cat["data"]["result"]["etag"]
            g_rel = [gh.rpc("tools/list", {"known_etag": etag}) for _ in range(4)]
            d_rel = [dr.rpc("tools/list", {}) for _ in range(4)]
            flows.append(_flow("catalogo_relistagem_etag", "Catálogo relistado 4× com etag", "native",
                               g_rel, d_rel, gh_steps="4× tools/list com known_etag",
                               direct_steps="4× tools/list completo",
                               cause="só vale para clientes que reenviam o etag; clientes comuns listam uma vez"))

            def read_target(fname: str, tag: str) -> tuple[list[dict], list[dict]]:
                o = gh.call("read_outline", {"path": fname})
                # The symbols travel in the text block, one `3-9 def name(...)` per line.
                line = int(re.search(rf"^(\d+)(?:-\d+)? def target_{tag}\b",
                                     o["data"]["result"]["content"][0]["text"], re.M)[1])
                s = gh.call("read_lines", {"path": fname, "start_line": line, "end_line": line + 3})
                return [o, s], [dr.call("read_file", {"path": fname})]

            g25, d25 = read_target("medium_25kb.py", "med")
            flows.append(_flow("ler_arquivo_25kb", "Achar e ler uma função num arquivo de 25 KB", "native",
                               g25, d25, gh_steps="read_outline + read_lines",
                               direct_steps="read_file inteiro"))
            g100, d100 = read_target("large_100kb.py", "large")
            flows.append(_flow("ler_arquivo_100kb", "Achar e ler uma função num arquivo de 100 KB", "native",
                               g100, d100, gh_steps="read_outline + read_lines",
                               direct_steps="read_file inteiro"))

            first = gh.call("read_file", {"path": "medium_25kb.py"})
            dr.call("read_file", {"path": "medium_25kb.py"})
            h25 = first["data"]["result"]["structuredContent"]["content_hash"]
            again = {"path": "medium_25kb.py", "if_none_match": h25}
            g_dl = gh.call("read_file", again)
            d_dl = dr.call("read_file", {"path": "medium_25kb.py"})
            flows.append(_flow("releitura_25kb", "Reler arquivo de 25 KB que não mudou (padrão)", "native",
                               [g_dl], [d_dl], gh_steps="read_file (releitura condicional desligada)",
                               direct_steps="read_file inteiro de novo",
                               cause="Releitura condicional desligada por padrão: o conteúdo vem inteiro."))
            st.config["conditional_reread"] = True
            gh.call("read_file", {"path": "medium_25kb.py"})
            g_on = gh.call("read_file", again)
            flows.append(_flow("releitura_condicional_25kb", "Reler o mesmo arquivo com a releitura condicional ligada",
                               "native", [g_on], [d_dl], gh_steps="read_file com if_none_match (flag ligada)",
                               direct_steps="read_file inteiro de novo"))
            st.config["conditional_reread"] = False

            g_sc = gh.call("search_code", {"query": "target_large", "mode": "text"})
            d_sc = [dr.call("read_file", {"path": f}) for f, _, _ in CORPUS]
            flows.append(_flow("buscar_codigo", "Achar onde um símbolo está no projeto", "native",
                               [g_sc], d_sc, gh_steps="search_code",
                               direct_steps="read_file dos 4 arquivos (servidor direto não busca conteúdo)"))

            g_ls = gh.call("list_directory", {"path": "pasta_grande"})
            d_ls = dr.call("list_directory", {"path": "pasta_grande"})
            flows.append(_flow("listar_pasta", "Listar pasta de 40 itens (primeira vez)", "native",
                               [g_ls], [d_ls], gh_steps="list_directory (com tamanho, data e etag)",
                               direct_steps="list_directory ([FILE] nome)",
                               cause="piso físico: a primeira listagem do Gatehouse traz mais dados por item"))
            d_etag = g_ls["data"]["result"]["structuredContent"]["etag"]
            g_ls2 = gh.call("list_directory", {"path": "pasta_grande", "if_none_match": d_etag})
            d_ls2 = dr.call("list_directory", {"path": "pasta_grande"})
            flows.append(_flow("listar_pasta_delta", "Relistar a mesma pasta sem mudança", "native",
                               [g_ls2], [d_ls2], gh_steps="list_directory com if_none_match",
                               direct_steps="list_directory de novo"))

            g_rd5 = gh.call("read_file", {"path": "small_5kb.py"})
            h5 = g_rd5["data"]["result"]["structuredContent"]["content_hash"]
            g_ed = gh.call("edit_file", {"path": "small_5kb.py", "old_text": "return valor * 2 + 7",
                                         "new_text": "return valor * 3 + 7", "expected_hash": h5})
            d_rd5 = dr.call("read_file", {"path": "small_5kb.py"})
            d_ed = dr.call("edit_file", {"path": "small_5kb.py", "edits": [
                {"oldText": "return valor * 2 + 7", "newText": "return valor * 3 + 7"}]})
            flows.append(_flow("editar_arquivo_5kb", "Ler e editar um arquivo de 5 KB", "native",
                               [g_rd5, g_ed], [d_rd5, d_ed], gh_steps="read_file + edit_file (hash conferido)",
                               direct_steps="read_file + edit_file (diff)",
                               cause="piso físico: os dois lados leem o arquivo inteiro antes de editar"))

            new_content = _make_py_file(500, "novo")
            g_cr = gh.call("write_file", {"path": "criado_500b.py", "content": new_content, "mode": "create"})
            d_cr = dr.call("write_file", {"path": "criado_500b.py", "content": new_content})
            flows.append(_flow("criar_arquivo_500b", "Criar arquivo de 500 B", "native",
                               [g_cr], [d_cr], gh_steps="write_file", direct_steps="write_file",
                               cause="piso físico: o conteúdo novo atravessa inteiro na requisição; "
                                     "a resposta do Gatehouse traz hash e o bloco de economia"))

            g_ag1 = gh.call("benchmcp__query_items", {"filter": "ativo"})
            ag_hash = g_ag1["data"]["result"]["structuredContent"]["content_hash"]
            g_ag2 = gh.call("benchmcp__query_items", {"filter": "ativo", "if_none_match": ag_hash})
            d_ag = [dr.call("benchmcp__query_items", {"filter": "ativo"}) for _ in range(2)]
            flows.append(_flow("agregado_stdio_normalizado", "MCP agregado (stdio): consultar e reconsultar",
                               "aggregate:benchmcp", [g_ag1, g_ag2], d_ag,
                               gh_steps="chamada normalizada + reconsulta com if_none_match",
                               direct_steps="2× resposta crua (texto + structuredContent)"))

            g_ov1 = gh.call("ov__search", {"query": "arquitetura"})
            ov_h = g_ov1["data"]["result"]["structuredContent"]["content_hash"]
            g_ov2 = gh.call("ov__search", {"query": "arquitetura", "if_none_match": ov_h})
            d_ov = [dr.call("ov__search", {"query": "arquitetura"}) for _ in range(2)]
            flows.append(_flow("ler_memoria_ov", "Memória OpenViking: consultar e reconsultar", "aggregate:ov",
                               [g_ov1, g_ov2], d_ov,
                               gh_steps="chamada normalizada + reconsulta com if_none_match",
                               direct_steps="2× resposta crua (texto + structuredContent)"))

            g_sm = gh.call("skill_load", {"name": "skill-monolitica-bench"})
            g_sp1 = gh.call("skill_load", {"name": "skill-progressiva-bench"})
            g_sp2 = gh.call("skill_load", {"name": "skill-progressiva-bench", "ref": "ref_1.md"})
            sk = _flow("skill_progressiva_vs_monolitica", "Skill progressiva (núcleo + 1 ref) vs monolítica",
                       "skill", [g_sp1, g_sp2], [g_sm], gh_steps="skill_load núcleo + 1 ref",
                       direct_steps="skill_load da mesma skill inteira (comparativo interno)",
                       cause="comparativo interno: as duas pontas passam pelo Gatehouse")
            sk["monolithic_bytes"] = g_sm["resp_raw"]
            sk["progressive_core_bytes"] = g_sp1["resp_raw"]
            sk["progressive_ref_bytes"] = g_sp2["resp_raw"]
            flows.append(sk)

            flows.append(_flow("fluxo_composto_sessao",
                               "Sessão composta: achar função, reler, buscar, editar",
                               "native", g100 + [g_dl, g_sc, g_rd5, g_ed], d100 + [d_dl] + d_sc + [d_rd5, d_ed],
                               gh_steps="soma dos passos do Gatehouse acima",
                               direct_steps="soma dos passos do servidor direto acima"))

            # Latency: keep-alive vs a new connection per call, same request (Gatehouse).
            persist, fresh, direct_lat = [], [], []
            for _ in range(20):
                persist.append(gh.call("read_file", again)["ms"])
                c_tmp = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                try:
                    fresh.append(gh.rpc("tools/call", {"name": "read_file", "arguments": again},
                                        close_after=True, conn=c_tmp)["ms"])
                finally:
                    c_tmp.close()
                direct_lat.append(dr.call("read_file", {"path": "medium_25kb.py"})["ms"])
        finally:
            gh.close()
            dr.close()

        gated = [f for f in flows if f["gate_required"]]
        report = {
            "version": 2,
            "measured_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "measured_ts": round(time.time(), 3),
            "environment": {"python": platform.python_version(), "platform": platform.platform(),
                            "machine": platform.machine()},
            "method": ("Gatehouse e um servidor MCP direto de referência, os dois em HTTP/1.1 keep-alive local, "
                       "mesma regra de gzip (nível 5, ≥256 B). Conta requisição + resposta (corpos JSON-RPC) "
                       "dos dois lados, em duas bases: sem compressão e com gzip. Latências medidas uma a uma."),
            "compression": {"algorithm": "gzip", "level": GZIP_LEVEL, "min_bytes": GZIP_MIN_BYTES},
            "counted": "corpo da requisição + corpo da resposta (cabeçalhos HTTP fora, dos dois lados)",
            "not_counted": "respostas cortadas por tamanho: corte não é economia",
            "corpus_sizes": corpus_sizes,
            "floors": {k: {"raw_pct": v[0], "gzip_pct": v[1]} for k, v in FLOORS.items()},
            "gate_passed": all(f.get("passed") for f in gated),
            "flows": flows,
            "fast_bridge": {
                "loopback_persistent_p50_ms": _pctl(persist, 0.50),
                "loopback_persistent_p95_ms": _pctl(persist, 0.95),
                "loopback_new_conn_p50_ms": _pctl(fresh, 0.50),
                "loopback_new_conn_p95_ms": _pctl(fresh, 0.95),
                "direct_full_read_p50_ms": _pctl(direct_lat, 0.50),
                "samples": len(persist),
                "note": "Laço local (127.0.0.1). Pela internet a latência depende da rota e não é medida aqui.",
            },
        }
        if save_to_home is not None:
            cache_dir = Path(save_to_home) / "cache"
            cache_dir.mkdir(parents=True, exist_ok=True)
            (cache_dir / "benchmark_report.json").write_text(
                json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        return report
    finally:
        if srv is not None:
            srv.stop()
        if direct_srv is not None:
            direct_srv.stop()
        if stdio is not None:
            stdio.stop()
        ov.stop()
        shutil.rmtree(td, ignore_errors=True)


def load_cached_benchmark(home: Path) -> dict | None:
    p = Path(home) / "cache" / "benchmark_report.json"
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def format_report(rep: dict) -> str:
    """Plain-text table an auditor can compare against PROVA.md."""
    lines = [
        f"Gatehouse — benchmark de economia (medido em {rep['measured_at']})",
        f"Python {rep['environment']['python']} · {rep['environment']['platform']}",
        rep["method"],
        "",
        f"{'fluxo':<34}{'sem compressão (GH / direto)':>32}{'red.':>8}{'gzip (GH / direto)':>24}{'red.':>8}"
        f"{'ms (GH / direto)':>20}{'piso':>14}",
    ]
    for f in rep["flows"]:
        if f["gate_required"]:
            gz = "—" if f["floor_gzip_pct"] is None else f"{f['floor_gzip_pct']:.0f}"
            floor = f"{f['floor_raw_pct']:.0f}/{gz}%"
        else:
            floor = "—"
        mark = "" if not f["gate_required"] else ("  ok" if f.get("passed") else "  ABAIXO")
        lines.append(
            f"{f['flow']:<34}"
            f"{f['raw_bytes']:>14,} / {f['baseline_raw_bytes']:>12,} B"
            f"{f['reduction_raw_pct']:>7.1f}%"
            f"{f['wire_bytes']:>10,} / {f['baseline_bytes']:>9,} B"
            f"{f['reduction_gzip_pct']:>7.1f}%"
            f"{f['latency_ms']:>10.1f} / {f['baseline_latency_ms']:>7.1f}"
            f"{floor:>14}{mark}"
        )
    fb = rep["fast_bridge"]
    lines += [
        "",
        f"Latência local (p50): conexão mantida {fb['loopback_persistent_p50_ms']} ms · "
        f"conexão nova {fb['loopback_new_conn_p50_ms']} ms · leitura inteira no direto {fb['direct_full_read_p50_ms']} ms",
        f"Pisos: {'todos atingidos' if rep['gate_passed'] else 'ALGUM FLUXO FICOU ABAIXO DO PISO'}",
        f"Contado: {rep['counted']}. Fora da conta: {rep['not_counted']}.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m gatehouse.benchmark",
                                 description="Mede a economia do Gatehouse contra um servidor MCP direto.")
    ap.add_argument("--json", action="store_true", help="imprime o relatório completo em JSON")
    args = ap.parse_args(argv)
    rep = run_benchmark()
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(format_report(rep))
    return 0 if rep["gate_passed"] else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    raise SystemExit(main())
