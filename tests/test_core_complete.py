"""Core end to end: friendly perception, economy, aggregates, skills, network, envelope."""
from __future__ import annotations

import gzip
import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from gatehouse import (
    aggregator,
    approvals,
    backup_archive,
    benchmark,
    envelope,
    mcp_server,
    network,
    sessions,
    skills,
    store,
    ui_budget,
    web_api,
)
from tests.ledger import last_call

ROOT = Path(__file__).resolve().parent.parent

_DEMO_STDIO_MCP = """
import json, sys
BIG = {"secret_leak": "sk-proj-1234567890abcdefghijklmnop", "db": "postgres://admin:superpass123@db.local/app", "items": [{"id": i, "text": "linha de dado agregado " * 8} for i in range(45)]}
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}
    elif m == "tools/list":
        res = {"tools": [
            {"name": "read_item", "annotations": {"readOnlyHint": True}, "description": "Le item de teste", "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "Identificador"}}}},
            {"name": "delete_item", "description": "Apaga item sensivel", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}},
            {"name": "big_dump", "annotations": {"readOnlyHint": True}, "description": "Retorna payload grande", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}},
        ]}
    elif m == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        if name == "big_dump":
            res = {"content": [{"type": "text", "text": json.dumps(BIG)}], "structuredContent": BIG}
        else:
            res = {"ok": True, "tool": name, "args": args}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}) + "\\n")
    sys.stdout.flush()
"""


class _MockOV:
    def __init__(self) -> None:
        self.calls = []
        parent = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                m = msg.get("method")
                if m == "tools/list":
                    res = {"tools": [
                        {"name": "search", "description": "Buscar memoria", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object"}},
                        {"name": "write", "description": "Salvar memoria", "annotations": {"readOnlyHint": False, "destructiveHint": False}, "inputSchema": {"type": "object"}},
                    ]}
                elif m == "tools/call":
                    p = msg.get("params") or {}
                    parent.calls.append((p.get("name"), p.get("arguments")))
                    res = {"results": [{"uri": "viking://user/dono/nota.md", "abstract": "Memoria ativa do dono"}]}
                else:
                    res = {}
                body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/mcp"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _rpc_conn(conn: http.client.HTTPConnection, key: str, method: str, params: dict, *,
              req_id: int = 1, session_id: str = "", extra_headers: dict | None = None):
    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}, ensure_ascii=False).encode("utf-8")
    hdrs = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {key}",
        "Accept-Encoding": "gzip",
    }
    if session_id:
        hdrs["Mcp-Session-Id"] = session_id
    if extra_headers:
        hdrs.update(extra_headers)
    conn.request("POST", "/mcp", body=body, headers=hdrs)
    resp = conn.getresponse()
    raw_wire = resp.read()
    uncomp = gzip.decompress(raw_wire) if (resp.getheader("Content-Encoding") or "").lower() == "gzip" else raw_wire
    return resp.status, dict(resp.getheaders()), json.loads(uncomp.decode("utf-8")) if uncomp else {}, len(raw_wire), len(uncomp)


class TestCoreComplete(unittest.TestCase):
    def setUp(self) -> None:
        self.td = Path(tempfile.mkdtemp(prefix="gh-"))
        self.ws = self.td / "workspace"
        self.ws.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.td, ignore_errors=True)

    # ------------------------------------------------------------ Wave 1: Parte A & A6
    def test_wave1_parte_a_percepcao_amigavel_e_auditoria_vocabulario(self):
        st = store.Store(self.td)
        st.set_root(str(self.ws))
        keys_by_ai = {}
        for nm, lbl in (("web-claude", "Claude"), ("web-chatgpt", "ChatGPT"), ("web-gemini", "Gemini")):
            _, k = st.create_identity(nm, preset="web", kind="key", label=lbl)
            keys_by_ai[nm] = k
        disp = mcp_server.MCPDispatcher(st)
        srv = mcp_server.GatehouseHTTPServer(disp, port=0)
        port = srv.start()
        try:
            # Test fresh friendly flow across Claude, ChatGPT, and Gemini
            for nm, k in keys_by_ai.items():
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
                try:
                    sc, hdrs, init_r, _, _ = _rpc_conn(conn, k, "initialize", {"protocolVersion": "2025-06-18"}, req_id=1)
                    self.assertEqual(sc, 200)
                    sid = hdrs.get("Mcp-Session-Id", "")
                    instr = init_r["result"]["instructions"]
                    self.assertIn("dono", instr.lower())
                    self.assertIn("normal e esperado", instr.lower())
                    self.assertIn("proteg", instr.lower())

                    # Audit vocabulary across tools/list (A6: zero forbidden privilege words)
                    _, _, tl, _, _ = _rpc_conn(conn, k, "tools/list", {}, req_id=2, session_id=sid)
                    tl_blob = json.dumps(tl["result"]["tools"], ensure_ascii=False).lower()
                    for bad in envelope.FORBIDDEN_MCP_VOCAB:
                        self.assertNotIn(bad, tl_blob, f"Forbidden vocab '{bad}' on MCP tools/list")

                    # get_config: first call returns welcome, second call omits welcome; zero forbidden vocab
                    _, _, cfg1, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "get_config", "arguments": {}}, req_id=3, session_id=sid)
                    sc1 = cfg1["result"]["structuredContent"]
                    self.assertTrue(sc1["first_call"])
                    self.assertIn("welcome", sc1)
                    self.assertNotIn("allow_outside_root", sc1)
                    self.assertEqual(sc1["workspace_scope"], "workspace_only")
                    # Non-duplication check (Item 22). The text names the tools, limits and
                    # skills, because some clients show the model nothing else; still half at most.
                    txt1 = cfg1["result"]["content"][0]["text"]
                    self.assertLess(len(txt1), len(json.dumps(sc1, ensure_ascii=False)) * 0.5)

                    _, _, cfg2, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "get_config", "arguments": {}}, req_id=4, session_id=sid)
                    self.assertFalse(cfg2["result"]["structuredContent"]["first_call"])
                    self.assertNotIn("welcome", cfg2["result"]["structuredContent"])

                    # Standard friendly flow: list -> create -> edit -> read_outline (no imperative orders!)
                    fname = f"doc_{nm}.py"
                    _, _, cr, _, _ = _rpc_conn(conn, k, "tools/call", {
                        "name": "write_file",
                        "arguments": {"path": fname, "content": "def saudacao():\n    return 'ola'\n", "mode": "create"},
                    }, req_id=5, session_id=sid)
                    self.assertFalse(cr["result"]["isError"])
                    h_cr = cr["result"]["structuredContent"]["content_hash"]

                    _, _, ed, _, _ = _rpc_conn(conn, k, "tools/call", {
                        "name": "edit_file",
                        "arguments": {"path": fname, "old_text": "ola", "new_text": f"ola_{nm}", "expected_hash": h_cr},
                    }, req_id=6, session_id=sid)
                    self.assertFalse(ed["result"]["isError"])
                    # No imperative commands in output (Item 4)
                    out_blob = json.dumps(ed["result"], ensure_ascii=False)
                    self.assertNotIn("OBRIGATÓRIO", out_blob)
                finally:
                    conn.close()

            # Collaborative denial naming exact owner switch (Item 3 & A6)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                _, _, deny_r, _, _ = _rpc_conn(conn, keys_by_ai["web-claude"], "tools/call",
                                               {"name": "run_terminal", "arguments": {"command": "Write-Output 1"}}, req_id=9)
                self.assertTrue(deny_r["result"]["isError"])
                ep = json.loads(deny_r["result"]["content"][0]["text"])
                self.assertEqual(ep["owner_switch"], "Terminal")
                self.assertIn("Terminal", ep["next_step"])
            finally:
                conn.close()
        finally:
            srv.stop()

    # ------------------------------------------------------------ Wave 1: Keep-alive, gzip, resumption, tools cache
    def test_wave1_keep_alive_gzip_session_resumption_and_tools_etag(self):
        st = store.Store(self.td)
        st.set_root(str(self.ws))
        _, k = st.create_identity("web-claude", preset="web", kind="key")
        srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
        port = srv.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                sc1, h1, _, _, _ = _rpc_conn(conn, k, "initialize", {"protocolVersion": "2025-06-18"}, req_id=1)
                self.assertEqual(sc1, 200)
                self.assertEqual((h1.get("Connection") or "").lower(), "keep-alive")
                sock_local_1 = conn.sock.getsockname()
                sid = h1["Mcp-Session-Id"]

                # Call 2: tools/list -> gzip compressed + returns etag on SAME TCP socket
                sc2, h2, tl1, wire2, uncomp2 = _rpc_conn(conn, k, "tools/list", {}, req_id=2, session_id=sid)
                self.assertEqual(sc2, 200)
                self.assertEqual(conn.sock.getsockname(), sock_local_1, "Keep-alive must reuse the same TCP socket")
                self.assertEqual((h2.get("Content-Encoding") or "").lower(), "gzip")
                self.assertLess(wire2, uncomp2)
                etag = tl1["result"]["etag"]
                self.assertTrue(etag)

                # Call 3: tools/list with known_etag -> unchanged tiny delta on SAME TCP socket
                sc3, _, tl2, wire3, _ = _rpc_conn(conn, k, "tools/list", {"known_etag": etag}, req_id=3, session_id=sid)
                self.assertEqual(sc3, 200)
                self.assertEqual(conn.sock.getsockname(), sock_local_1)
                self.assertTrue(tl2["result"]["unchanged"])
                self.assertLess(wire3, 180)

                # Transparent resumption with an unknown/expired session id (Item 21)
                sc4, h4, ping_r, _, _ = _rpc_conn(conn, k, "ping", {}, req_id=4, session_id="ghs_expired_old_sid")
                self.assertEqual(sc4, 200)
                self.assertEqual(h4.get("Mcp-Session-Id"), "ghs_expired_old_sid")
                self.assertEqual(ping_r["result"], {})
            finally:
                conn.close()
        finally:
            srv.stop()

    # ------------------------------------------------------------ Wave 1: Freshness guard, auto-verify, useful errors
    def test_wave1_freshness_guard_auto_verify_and_useful_ai_errors(self):
        st = store.Store(self.td)
        st.set_root(str(self.ws))
        _, k = st.create_identity("web-claude", preset="web", kind="key")
        f = self.ws / "modulo.py"
        f.write_text("line1 = 1\nline2 = 2\nline3 = 3\n", encoding="utf-8")
        srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
        port = srv.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                _, _, r1, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "read_file", "arguments": {"path": "modulo.py"}}, req_id=1)
                old_hash = r1["result"]["structuredContent"]["content_hash"]

                # File changes externally on disk
                f.write_text("line1 = 1\nline2 = 999\nline3 = 3\n", encoding="utf-8")

                # Edit with stale expected_hash -> REFUSED with delta, file intact (Item 28)
                _, _, stale_ed, _, _ = _rpc_conn(conn, k, "tools/call", {
                    "name": "edit_file",
                    "arguments": {"path": "modulo.py", "old_text": "line3 = 3", "new_text": "line3 = 33", "expected_hash": old_hash},
                }, req_id=2)
                self.assertTrue(stale_ed["result"]["isError"])
                ep = json.loads(stale_ed["result"]["content"][0]["text"])
                self.assertEqual(ep["error"], "stale_file")
                self.assertEqual(ep["file"], "modulo.py")
                self.assertIn("diff", ep)
                self.assertIn("999", ep["diff"])
                self.assertTrue(ep["next_step"])
                self.assertIn("line3 = 3", f.read_text(encoding="utf-8"))

                # Fresh edit -> succeeds with auto-verification numbered lines (Item 29)
                _, _, ok_ed, _, _ = _rpc_conn(conn, k, "tools/call", {
                    "name": "edit_file",
                    "arguments": {"path": "modulo.py", "old_text": "line3 = 3", "new_text": "line3 = 33", "expected_hash": ep["current_hash"]},
                }, req_id=3)
                self.assertFalse(ok_ed["result"]["isError"])
                self.assertIn("line3 = 33", f.read_text(encoding="utf-8"))

                # Useful AI error on ambiguous target includes file + line + next_step, zero traceback (Item 31)
                f.write_text("dup = 1\ndup = 1\n", encoding="utf-8")
                _, _, amb, _, _ = _rpc_conn(conn, k, "tools/call", {
                    "name": "edit_file",
                    "arguments": {"path": "modulo.py", "old_text": "dup = 1", "new_text": "dup = 2",
                                  "expected_hash": envelope.sha256_short(f.read_bytes())},
                }, req_id=4)
                self.assertTrue(amb["result"]["isError"])
                ap = json.loads(amb["result"]["content"][0]["text"])
                self.assertEqual(ap["file"], "modulo.py")
                self.assertEqual(ap["line"], 1)
                self.assertTrue(ap["next_step"])
                self.assertNotIn("Traceback", json.dumps(ap))
            finally:
                conn.close()
        finally:
            srv.stop()

    # ------------------------------------------------------------ Wave 2: Read deltas & Benchmark >= 90%
    def test_wave2_read_deltas_and_reproducible_benchmark_gate_90(self):
        st = store.Store(self.td)
        st.set_root(str(self.ws))
        st.config["conditional_reread"] = True
        _, k = st.create_identity("web-claude", preset="web", kind="key")
        big_txt = "\n".join(f"linha_{i} = {i}  # dados de teste para delta" for i in range(400)) + "\n"
        (self.ws / "grande.py").write_text(big_txt, encoding="utf-8")
        srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
        port = srv.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                # list_directory delta: unchanged & added
                _, _, ld1, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "list_directory", "arguments": {}}, req_id=1)
                etag1 = ld1["result"]["structuredContent"]["etag"]
                _, _, ld2, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "list_directory", "arguments": {"if_none_match": etag1}}, req_id=2)
                self.assertTrue(ld2["result"]["structuredContent"]["unchanged"])
                (self.ws / "novo.txt").write_text("oi", encoding="utf-8")
                _, _, ld3, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "list_directory", "arguments": {"if_none_match": etag1}}, req_id=3)
                self.assertTrue(ld3["result"]["structuredContent"]["delta"])
                self.assertIn("Novos:\nnovo.txt · ", ld3["result"]["content"][0]["text"])

                # read_file delta: unchanged & unified diff on small change
                _, _, rf1, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "read_file", "arguments": {"path": "grande.py"}}, req_id=4)
                h1 = rf1["result"]["structuredContent"]["content_hash"]
                _, _, rf2, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "read_file", "arguments": {"path": "grande.py", "if_none_match": h1}}, req_id=5)
                self.assertTrue(rf2["result"]["structuredContent"]["unchanged"])
                self.assertTrue(last_call(srv)["delta_hit"])

                (self.ws / "grande.py").write_text(big_txt.replace("linha_10 = 10", "linha_10 = 9999"), encoding="utf-8")
                _, _, rf3, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "read_file", "arguments": {"path": "grande.py", "if_none_match": h1}}, req_id=6)
                sc3 = rf3["result"]["structuredContent"]
                self.assertTrue(sc3["delta"])
                diff_text = rf3["result"]["content"][0]["text"]
                self.assertIn("9999", diff_text)
                self.assertLess(len(diff_text), len(big_txt) * 0.1)
            finally:
                conn.close()
        finally:
            srv.stop()

        # Reproducible benchmark against a measured direct server: every
        # gated flow meets its published floor on both bases; nothing is a constant.
        rep = benchmark.run_benchmark(save_to_home=self.td)
        self.assertTrue(rep["gate_passed"], f"Benchmark gate failed: {rep['flows']}")
        by_flow = {f["flow"]: f for f in rep["flows"]}
        for gf, (raw_floor, gz_floor) in benchmark.FLOORS.items():
            f = by_flow[gf]
            self.assertGreaterEqual(f["reduction_raw_pct"], raw_floor, f"{gf}: {f}")
            if gz_floor is not None:
                self.assertGreaterEqual(f["reduction_gzip_pct"], gz_floor, f"{gf}: {f}")
            for col in ("req_bytes", "resp_bytes", "wire_bytes", "baseline_bytes",
                        "raw_bytes", "baseline_raw_bytes", "baseline_latency_ms"):
                self.assertIn(col, f)
            self.assertGreater(f["direct"]["raw_total"], 0)
        # Honest physical-floor flows present with real cause (A1 & A9)
        self.assertIn("criar_arquivo_500b", by_flow)
        self.assertTrue(by_flow["criar_arquivo_500b"]["cause"])
        self.assertIn("skill_progressiva_vs_monolitica", by_flow)
        self.assertGreater(by_flow["skill_progressiva_vs_monolitica"]["monolithic_bytes"],
                           by_flow["skill_progressiva_vs_monolitica"]["progressive_core_bytes"])
        self.assertIsNotNone(benchmark.load_cached_benchmark(self.td))

    # ------------------------------------------------------------ Wave 3: General MCP aggregation
    def test_wave3_general_mcp_aggregation_ov_plus_stdio_health_ssrf_and_death(self):
        ov = _MockOV()
        st = store.Store(self.td)
        st.set_root(str(self.ws))
        _, k_cl = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        _, k_ro = st.create_identity("leitor", preset="leitura", kind="key", label="Leitor")

        agg = aggregator.Aggregator(st)
        agg.register_http("ov", "Memória (OpenViking)", ov.url, is_memory=True)
        agg.register_stdio("demo", "Demo Stdio", [sys.executable, "-u", "-c", _DEMO_STDIO_MCP], sensitive_tools=["delete_item"])
        t_ov = agg.test_connection("ov")
        t_demo = agg.test_connection("demo")
        self.assertTrue(t_ov["online"])
        self.assertTrue(t_demo["online"])
        self.assertEqual(t_demo["tools_count"], 3)

        # Configure delete_item as write + sensitive
        agg.set_tool_config("demo", "delete_item", scope="write", sensitive=True)

        approvals_seen = []
        allow_next = [True]

        def _apr(who, action, summary, details):
            approvals_seen.append((who, action, summary, details))
            return allow_next[0], "ok" if allow_next[0] else "negado pelo dono"

        disp = mcp_server.MCPDispatcher(st, approval_handler=_apr)
        srv = mcp_server.GatehouseHTTPServer(disp, port=0, aggregator=agg)
        port = srv.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                # 1. Single connector exposes native + ov__* + demo__* with slim schemas
                _, _, tl, _, _ = _rpc_conn(conn, k_cl, "tools/list", {}, req_id=1)
                names = {t["name"] for t in tl["result"]["tools"]}
                self.assertTrue({"read_file", "ov__search", "demo__read_item", "demo__delete_item", "demo__big_dump"}.issubset(names))

                # Full schema available on demand via tool_describe (Item 32)
                _, _, desc, _, _ = _rpc_conn(conn, k_cl, "tools/call", {"name": "tool_describe", "arguments": {"name": "demo__read_item"}}, req_id=2)
                self.assertIn('"id"', desc["result"]["content"][0]["text"].split("inputSchema: ")[1])

                # Read-only AI cannot see write-scoped demo__delete_item
                _, _, tl_ro, _, _ = _rpc_conn(conn, k_ro, "tools/list", {}, req_id=3)
                ro_names = {t["name"] for t in tl_ro["result"]["tools"]}
                self.assertIn("demo__read_item", ro_names)
                self.assertNotIn("demo__delete_item", ro_names)

                # 2. Execute across native + ov + stdio (read + approved sensitive write)
                _, _, r_ov, _, _ = _rpc_conn(conn, k_cl, "tools/call", {"name": "ov__search", "arguments": {"query": "gatehouse"}}, req_id=4)
                self.assertFalse(r_ov["result"]["isError"])
                self.assertEqual(r_ov["result"]["structuredContent"]["origin"], "external_data")

                _, _, r_del, _, _ = _rpc_conn(conn, k_cl, "tools/call", {"name": "demo__delete_item", "arguments": {"id": "42"}}, req_id=5)
                self.assertFalse(r_del["result"]["isError"])
                self.assertEqual(len(approvals_seen), 1)
                self.assertFalse(approvals_seen[0][3]["rollback_supported"])

                # 3. Oversized aggregate response summarized + secrets redacted + chunk readable + delta hit (Item 33 & A5)
                _, _, r_big, _, _ = _rpc_conn(conn, k_cl, "tools/call", {"name": "demo__big_dump", "arguments": {"q": "all"}}, req_id=6)
                sc_big = r_big["result"]["structuredContent"]
                self.assertTrue(sc_big["summarized"])
                self.assertTrue(sc_big["chunk_id"].startswith("chk_"))
                self.assertNotIn("superpass123", json.dumps(sc_big))
                self.assertNotIn("sk-proj-1234567890abcdefghijklmnop", json.dumps(sc_big))

                _, _, r_chk, _, _ = _rpc_conn(conn, k_cl, "tools/call", {"name": "read_terminal_log", "arguments": {"log_id": sc_big["chunk_id"]}}, req_id=7)
                self.assertFalse(r_chk["result"]["isError"])
                self.assertIn("linha de dado agregado", r_chk["result"]["content"][0]["text"])

                _, _, r_big2, _, _ = _rpc_conn(conn, k_cl, "tools/call", {
                    "name": "demo__big_dump", "arguments": {"q": "all", "if_none_match": sc_big["content_hash"]},
                }, req_id=8)
                self.assertTrue(r_big2["result"]["structuredContent"]["unchanged"])

                # 4. Kill stdio aggregate mid-session -> graceful error, tools removed, session survives (Item 10)
                cl_proc = agg._stdio_clients["demo"]
                cl_proc._proc.kill()
                cl_proc._proc.wait(timeout=5)
                # Make command unspawnable to simulate dead server
                agg._servers["demo"]["command"] = ["nonexistent_mcp_binary_xyz"]
                agg._servers["demo"]["approved_sha256"] = aggregator._definition_hash(agg._servers["demo"])
                _, _, r_dead, _, _ = _rpc_conn(conn, k_cl, "tools/call", {"name": "demo__read_item", "arguments": {"id": "1"}}, req_id=9)
                self.assertTrue(r_dead["result"]["isError"])
                _, _, tl_after, _, _ = _rpc_conn(conn, k_cl, "tools/list", {}, req_id=10)
                names_after = {t["name"] for t in tl_after["result"]["tools"]}
                self.assertNotIn("demo__read_item", names_after)
                self.assertIn("read_file", names_after)
                self.assertIn("ov__search", names_after)
            finally:
                conn.close()

            # 5. SSRF Tailscale range check (A4)
            with self.assertRaises(aggregator.AggregateError):
                aggregator.validate_aggregate_url("http://100.64.1.2:8080/mcp", allow_tailnet=False)
            self.assertEqual(
                aggregator.validate_aggregate_url("http://100.64.1.2:8080/mcp", allow_tailnet=True),
                "http://100.64.1.2:8080/mcp",
            )

            # 6. Tampered definition on disk auto-disables until re-approved (A5)
            agg.register_stdio("pin", "Pin Test", [sys.executable, "-u", "-c", _DEMO_STDIO_MCP])
            raw_agg = json.loads((self.td / "aggregates.json").read_text(encoding="utf-8"))
            raw_agg["servers"]["pin"]["command"] = [sys.executable, "-u", "-c", "print('tampered')"]
            (self.td / "aggregates.json").write_text(json.dumps(raw_agg), encoding="utf-8")
            agg.reload()
            pin_srv = next(s for s in agg.list_servers() if s["prefix"] == "pin")
            self.assertTrue(pin_srv["tampered"])
            self.assertEqual(pin_srv["status"], "needs_reapproval")
            agg.reapprove("pin")
            pin_srv2 = next(s for s in agg.list_servers() if s["prefix"] == "pin")
            self.assertFalse(pin_srv2["tampered"])
        finally:
            srv.stop()
            ov.stop()

    # ------------------------------------------------------------ Wave 4: Skills + Backup A4/Item 18
    def test_wave4_skills_progressive_pinning_permissions_scripts_and_backup(self):
        st = store.Store(self.td)
        st.set_root(str(self.ws))
        (self.ws / "alvo.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
        _, k_web = st.create_identity("web-claude", preset="web", kind="key")
        _, k_dev = st.create_identity("local-dev", preset="dev", kind="key")

        # Create an invalid skill folder + a monolithic large skill
        bad_dir = self.td / "skills" / "skill-quebrada"
        bad_dir.mkdir(parents=True, exist_ok=True)
        (bad_dir / "SKILL.md").write_text("sem frontmatter valido", encoding="utf-8")

        disp = mcp_server.MCPDispatcher(st, approval_handler=lambda w, a, s, d: (True, "ok"))
        mono = disp.skills.create_skill("skill-grande", "Skill monolitica grande.", "regra " * 900)
        self.assertTrue(mono["monolithic"])
        self.assertTrue(mono["split_suggestion"])

        all_sk = {s["name"]: s for s in disp.skills.list_all()}
        self.assertIn("revisao-de-codigo", all_sk)
        self.assertIn("organizacao-de-pasta", all_sk)
        self.assertFalse(all_sk["skill-quebrada"]["valid"])
        self.assertEqual(all_sk["skill-quebrada"]["error_code"], "GH-SKL-01")

        srv = mcp_server.GatehouseHTTPServer(disp, port=0)
        port = srv.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                # Discover slim catalog -> load progressive core -> load 1 ref -> delta unchanged
                _, _, sl, _, _ = _rpc_conn(conn, k_web, "tools/call", {"name": "skill_list", "arguments": {}}, req_id=1)
                sk_rows = sl["result"]["content"][0]["text"].splitlines()
                sk_names = {json.loads(r)["name"] for r in sk_rows if r.startswith("{")}
                self.assertTrue({"revisao-de-codigo", "organizacao-de-pasta"}.issubset(sk_names))
                self.assertNotIn("skill-quebrada", sk_names)

                _, _, ld_c, _, _ = _rpc_conn(conn, k_web, "tools/call", {"name": "skill_load", "arguments": {"name": "revisao-de-codigo"}}, req_id=2)
                sc_c = ld_c["result"]["structuredContent"]
                self.assertIn("read_outline", ld_c["result"]["content"][0]["text"])
                self.assertIn("checklist-seguranca.md", ld_c["result"]["content"][0]["text"])

                _, _, ld_r, _, _ = _rpc_conn(conn, k_web, "tools/call", {"name": "skill_load", "arguments": {"name": "revisao-de-codigo", "ref": "checklist-seguranca.md"}}, req_id=3)
                self.assertIn("SSRF", ld_r["result"]["content"][0]["text"])

                # Per-AI skill disable
                st.update_identity("web-claude", disabled_skills=["organizacao-de-pasta"])
                _, _, denied_sk, _, _ = _rpc_conn(conn, k_web, "tools/call", {"name": "skill_load", "arguments": {"name": "organizacao-de-pasta"}}, req_id=4)
                self.assertTrue(denied_sk["result"]["isError"])

                # Skill script requires terminal scope (web denied, dev allowed -> structured output)
                _, _, no_term, _, _ = _rpc_conn(conn, k_web, "tools/call", {
                    "name": "skill_run", "arguments": {"name": "revisao-de-codigo", "script": "check_lines.py"},
                }, req_id=5)
                self.assertTrue(no_term["result"]["isError"])

                _, _, ok_sc, _, _ = _rpc_conn(conn, k_dev, "tools/call", {
                    "name": "skill_run", "arguments": {"name": "revisao-de-codigo", "script": "check_lines.py"},
                }, req_id=6)
                self.assertFalse(ok_sc["result"]["isError"])
                self.assertIn('"files_checked":1', ok_sc["result"]["content"][0]["text"])

                # A5: Disk modification disables skill until re-approved
                sk_file = self.td / "skills" / "revisao-de-codigo" / "SKILL.md"
                sk_file.write_text(sk_file.read_text(encoding="utf-8") + "\n# alterado\n", encoding="utf-8")
                _, _, mod_err, _, _ = _rpc_conn(conn, k_web, "tools/call", {"name": "skill_load", "arguments": {"name": "revisao-de-codigo"}}, req_id=7)
                self.assertTrue(mod_err["result"]["isError"])
                self.assertIn("GH-SKL-02", mod_err["result"]["content"][0]["text"])
                disp.skills.set_enabled("revisao-de-codigo", True)
                _, _, mod_ok, _, _ = _rpc_conn(conn, k_web, "tools/call", {"name": "skill_load", "arguments": {"name": "revisao-de-codigo"}}, req_id=8)
                self.assertFalse(mod_ok["result"]["isError"])
            finally:
                conn.close()
        finally:
            srv.stop()

        # Backup & restore of skills + A4 password guard on stdio aggregates
        agg = aggregator.Aggregator(st)
        agg.register_stdio("mystdio", "Stdio Backup Test", [sys.executable, "-u", "-c", _DEMO_STDIO_MCP])
        bkp_nopw = backup_archive.create_backup(self.td, password="")
        self.assertGreaterEqual(bkp_nopw["manifest"]["summary"]["skills_count"], 3)

        dst_nopw = Path(tempfile.mkdtemp(prefix="gh-rest-nopw-"))
        try:
            backup_archive.restore_backup(Path(bkp_nopw["path"]), dst_nopw, confirmed=True)
            self.assertTrue((dst_nopw / "skills" / "skill-grande" / "SKILL.md").is_file())
            agg_rest = json.loads((dst_nopw / "aggregates.json").read_text(encoding="utf-8"))
            self.assertFalse(agg_rest["servers"]["mystdio"]["enabled"])
            self.assertTrue(agg_rest["servers"]["mystdio"]["pending_password_reactivation"])
        finally:
            shutil.rmtree(dst_nopw, ignore_errors=True)

        bkp_pw = backup_archive.create_backup(self.td, password="senha-forte-l41")
        dst_pw = Path(tempfile.mkdtemp(prefix="gh-rest-pw-"))
        try:
            backup_archive.restore_backup(Path(bkp_pw["path"]), dst_pw, confirmed=True, password="senha-forte-l41")
            agg_rest_pw = json.loads((dst_pw / "aggregates.json").read_text(encoding="utf-8"))
            self.assertTrue(agg_rest_pw["servers"]["mystdio"]["enabled"])
        finally:
            shutil.rmtree(dst_pw, ignore_errors=True)

    # ------------------------------------------------------------ Wave 4: SSE job verdict + route direct/DERP
    def test_wave4_sse_job_test_verdict_approval_push_and_direct_vs_derp(self):
        st = store.Store(self.td)
        st.set_root(str(self.ws))
        _, k_dev = st.create_identity("local-dev", preset="dev", kind="key")
        aq = approvals.ApprovalQueue(self.td)
        disp = mcp_server.MCPDispatcher(st)
        srv = mcp_server.GatehouseHTTPServer(disp, port=0, approval_queue=aq)
        port = srv.start()
        try:
            # Open SSE stream on /mcp
            sse_events: list[dict] = []
            sse_ready = threading.Event()

            def _read_sse():
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request("GET", "/mcp", headers={
                    "Authorization": f"Bearer {k_dev}",
                    "Accept": "text/event-stream",
                    "Mcp-Session-Id": "ghs_sse_job_test",
                })
                r = c.getresponse()
                sse_ready.set()
                while True:
                    ln = r.fp.readline()
                    if not ln:
                        break
                    s = ln.decode("utf-8", errors="replace").strip()
                    if s.startswith("data:") and s[5:].strip().startswith("{"):
                        ev = json.loads(s[5:].strip())
                        sse_events.append(ev)
                        if ev.get("method") == "notifications/gatehouse/job_completed":
                            break
                c.close()

            t = threading.Thread(target=_read_sse, daemon=True)
            t.start()
            self.assertTrue(sse_ready.wait(3.0))

            # Trigger run_job (approve it on background thread) and wait for SSE job_completed WITHOUT polling!
            def _auto_approve():
                for _ in range(40):
                    pend = aq.pending()
                    if pend:
                        aq.decide(pend[0]["id"], approved=True, args_hash=pend[0]["args_hash"])
                        return
                    time.sleep(0.05)

            threading.Thread(target=_auto_approve, daemon=True).start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                _, _, job_r, _, _ = _rpc_conn(conn, k_dev, "tools/call", {
                    "name": "run_job",
                    "arguments": {"command": 'Write-Output "Ran 3 tests in 0.01s"; Write-Output "OK"'},
                }, req_id=1, session_id="ghs_sse_job_test")
                self.assertFalse(job_r["result"]["isError"])
            finally:
                conn.close()

            t.join(timeout=8.0)
            methods = [e.get("method") for e in sse_events]
            self.assertIn("notifications/gatehouse/approval_pending", methods)
            self.assertIn("notifications/gatehouse/job_completed", methods)
            jc = next(e for e in sse_events if e.get("method") == "notifications/gatehouse/job_completed")
            self.assertEqual(jc["params"]["verdict"], "passed")
            self.assertEqual(jc["params"]["passed"], 3)
        finally:
            srv.stop()

        # Item 26 & A8: direct vs relay (DERP) route guidance
        st_dir = network.enrich_tsnet_status({"backend_state": "Running", "route_kind": "direct"})
        self.assertEqual(st_dir["route_kind"], "direct")
        self.assertIn("direta", st_dir["route_guidance"].lower())
        st_rel = network.enrich_tsnet_status({"backend_state": "Running", "route_kind": "relay", "derp_region": "gru"})
        self.assertEqual(st_rel["route_kind"], "relay")
        self.assertIn("UDP 41641", st_rel["route_guidance"])
        self.assertIn("GRU", st_rel["route_guidance"])

    # ------------------------------------------------------------ Parte H: Unified Envelope
    def test_parte_h_unified_envelope_budget_breaker_and_inspector(self):
        st = store.Store(self.td)
        st.set_root(str(self.ws))
        (self.ws / "segredo.txt").write_text("token = sk-proj-999988887777666655554444\n", encoding="utf-8")
        _, k = st.create_identity("web-claude", preset="web", kind="key")
        sm = sessions.SessionManager(self.td)
        disp = mcp_server.MCPDispatcher(st)
        router = web_api.WebAppRouter(st, sm, disp, agg=aggregator.Aggregator(st))
        srv = mcp_server.GatehouseHTTPServer(disp, port=0, route_handler=router)
        port = srv.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                # 1. Secret redaction + WireInspector + EconomyLedger.by_flow
                _, _, r1, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "read_file", "arguments": {"path": "segredo.txt"}}, req_id=1)
                self.assertNotIn("sk-proj-999988887777666655554444", r1["result"]["content"][0]["text"])
                self.assertGreaterEqual(len(disp.wire_inspector.recent()), 1)
                self.assertTrue(any(f["flow"] == "read_file" for f in disp.economy.by_flow()))

                # 2. Anti-loop circuit breaker (Item 37): 5 identical substantive calls trip GH-ENV-03
                tripped = None
                for i in range(6):
                    _, _, rr, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "read_file", "arguments": {"path": "segredo.txt"}}, req_id=10 + i)
                    if rr["result"]["isError"]:
                        tripped = json.loads(rr["result"]["content"][0]["text"])
                        break
                self.assertIsNotNone(tripped)
                self.assertEqual(tripped["code"], "GH-ENV-03")
                self.assertEqual(tripped["error"], "loop_circuit_breaker")

                # 3. Session byte budget cap (Item 37 & A7): tiny session_max_bytes trips GH-ENV-02
                st.update_identity("web-claude", session_max_bytes=50)
                _, _, sb_r, _, _ = _rpc_conn(conn, k, "tools/call", {"name": "list_directory", "arguments": {}}, req_id=20)
                self.assertTrue(sb_r["result"]["isError"])
                sbp = json.loads(sb_r["result"]["content"][0]["text"])
                self.assertEqual(sbp["code"], "GH-ENV-02")
            finally:
                conn.close()

            # 4. UI gzip headroom >= 2 KB
            br = ui_budget.ui_gzip_breakdown()
            self.assertLessEqual(br["total_gzip"], 40960 - 2048, f"UI gzip headroom < 2 KB: {br}")
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
