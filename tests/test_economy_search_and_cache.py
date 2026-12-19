"""Slim catalog and discovery, semantic search with FTS5 fallback, shared outline cache, hourly budget."""
from __future__ import annotations

import json
import re
import sqlite3
import tempfile
import unittest
import urllib.request
from pathlib import Path

from gatehouse import economy, mcp_server, store
from tests.ledger import last_call

ROOT = Path(__file__).resolve().parent.parent


def _mcp(base: str, key: str, method: str, params: dict, req_id: int = 1) -> dict:
    req = urllib.request.Request(
        f"{base}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read())["result"]


class TestEconomyPhase2(unittest.TestCase):

    def test_parte_a_slim_catalog_under_50_pct_and_discovery_battery(self):
        with tempfile.TemporaryDirectory(prefix="gh_cat_") as td:
            st = store.Store(Path(td))
            st.create_identity("web-claude", preset="web", kind="key", label="Claude")
            disp = mcp_server.MCPDispatcher(st)
            tools = disp._tools_for("web-claude")
            rep = economy.definition_tax_report(tools)
            # Baseline pre-slim full BUILTIN_TOOLS was 8220 bytes (2163 tokens)
            self.assertLessEqual(rep["total_bytes"], 4110, f"Definition tax {rep['total_bytes']} > 50% of 8220")
            self.assertIn("arquivos", rep["groups"])
            self.assertIn("economia", rep["groups"])

            # Discovery battery (>= 10 named tasks -> >= 90% first-try match)
            tasks = [
                ("listar arquivos pasta", "list_directory"),
                ("ler arquivo completo", "read_file"),
                ("estrutura imports linhas", "read_outline"),
                ("ler fatia linhas start_line end_line", "read_file"),  # one reading tool
                ("buscar codigo projeto", "search_code"),
                ("substituir trecho arquivo old_text new_text", "edit_file"),
                ("criar escrever arquivo", "write_file"),
                ("renomear arquivo", "rename_file"),
                ("apagar arquivo", "delete_file"),
            ]
            import re
            by_name = {t["name"]: t for t in tools}
            hits = 0
            for intent, expected in tasks:
                q_toks = set(re.findall(r"[a-z0-9_]+", intent.lower()))
                def _score(n: str) -> int:
                    props = " ".join((by_name[n].get("inputSchema") or {}).get("properties", {}).keys())
                    doc = set(re.findall(r"[a-z0-9_]+", (n.replace("_", " ") + " " + by_name[n]["description"] + " " + props).lower()))
                    return len(q_toks & doc)
                best_name = max(by_name, key=_score)
                if best_name == expected:
                    hits += 1
            acc = hits / len(tasks)
            self.assertGreaterEqual(acc, 0.90, f"Discovery accuracy {acc:.2%} < 90%")

    def test_parte_b_semantic_search_fallback_and_20_query_ab(self):
        with tempfile.TemporaryDirectory(prefix="gh_sem_") as td:
            idx = economy.CodeIndex(Path(td))
            root = ROOT / "gatehouse"
            idx.sync(root, force=True)

            # 1. Semantic mode with offline OV -> automatic honest fallback to FTS5 texto
            res_fb = idx.search(root, "MCPDispatcher", limit=5, sync_first=False, mode="semantic",
                                ov_hook=lambda q, lim: (_ for _ in ()).throw(ConnectionRefusedError("offline")))
            self.assertEqual(res_fb["search_mode"], "texto")
            self.assertTrue(res_fb["fallback_used"])
            self.assertGreater(len(res_fb["symbols"]) + len(res_fb["matches"]), 0)

            # 2. Semantic mode with live OV hook -> semântica
            res_ok = idx.search(root, "autenticacao oauth", limit=5, sync_first=False, mode="semantic",
                                ov_hook=lambda q, lim: [{"path": "gatehouse/oauth.py", "snippet": "OAuthServer", "score": 0.95}])
            self.assertEqual(res_ok["search_mode"], "semântica")
            self.assertFalse(res_ok["fallback_used"])

            # 3. 20 real project queries A/B -> FTS5 Precision@5 >= 0.95
            queries = [
                ("MCPDispatcher", "mcp_server.py"), ("BackupError", "backup_archive.py"),
                ("EconomyLedger", "economy.py"), ("RateLimiter", "policy.py"),
                ("ApprovalQueue", "approvals.py"), ("OAuthServer", "oauth.py"),
                ("SessionManager", "sessions.py"), ("NetworkManager", "network.py"),
                ("JobObject", "procs.py"), ("WebAppRouter", "web_api.py"),
                ("FileTools", "files_tools.py"), ("TerminalTools", "terminal_tools.py"),
                ("Aggregator", "aggregator.py"), ("StoreError", "store.py"),
                ("extract_outline_text", "economy.py"), ("number_snippet", "economy.py"),
                ("waiting_reapproval", "aggregator.py"), ("authenticate_access_token", "oauth.py"),
                ("smart_truncate", "economy.py"), ("run_terminal_elevated", "terminal_tools.py"),
            ]
            hits = 0
            for q, exp in queries:
                r = idx.search(root, q, limit=5, sync_first=False, mode="text")
                top = [s["path"] for s in r["symbols"]] + [m["path"] for m in r["matches"]]
                if any(exp in p for p in top[:5]):
                    hits += 1
            self.assertGreaterEqual(hits / len(queries), 0.95)

    def test_parte_c_quorum_shared_outline_cache_dep_graph_and_invalidation(self):
        with tempfile.TemporaryDirectory(prefix="gh_quorum_") as td:
            home = Path(td)
            ws = home / "workspace"
            ws.mkdir(parents=True, exist_ok=True)
            big = "import json\nimport os\n\n" + "\n".join(f"def fn_{i}(x):\n    return x + {i}\n" for i in range(120))
            (ws / "helper_mod.py").write_text(big, encoding="utf-8")
            (ws / "caller_mod.py").write_text("import helper_mod\n\ndef main():\n    return helper_mod.fn_1(2)\n", encoding="utf-8")

            st = store.Store(home)
            st.set_root(str(ws))
            _, k1 = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
            _, k2 = st.create_identity("web-gemini", preset="web", kind="key", label="Gemini")
            disp = mcp_server.MCPDispatcher(st)
            disp.code_index.sync(ws, force=True)
            srv = mcp_server.GatehouseHTTPServer(disp, port=0)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # IA-1 maps helper_mod.py
                r1 = _mcp(base, k1, "tools/call", {"name": "read_outline", "arguments": {"path": "helper_mod.py"}})
                self.assertIn("caller_mod.py", r1["content"][0]["text"])
                self.assertEqual(last_call(srv)["reuse_saved_bytes"], 0)

                # IA-2 requests same unchanged outline -> quorum cache reuse!
                r2 = _mcp(base, k2, "tools/call", {"name": "read_outline", "arguments": {"path": "helper_mod.py"}})
                self.assertFalse(r2["isError"])
                self.assertEqual(last_call(srv)["economy_basis"], "quorum_outline_cache")
                self.assertGreater(last_call(srv)["reuse_saved_bytes"], 0)

                # File changes -> hash invalidates cache immediately
                (ws / "helper_mod.py").write_text(big + "\ndef fn_new():\n    return 99\n", encoding="utf-8")
                r3 = _mcp(base, k2, "tools/call", {"name": "read_outline", "arguments": {"path": "helper_mod.py"}})
                self.assertNotEqual(last_call(srv)["economy_basis"], "quorum_outline_cache")
                self.assertIn(" def fn_new()", r3["content"][0]["text"])
            finally:
                srv.stop()

    def test_parte_d_phase1_9983b_benchmark_and_budget_enforcement(self):
        with tempfile.TemporaryDirectory(prefix="gh_bench_") as td:
            home = Path(td)
            ws = home / "workspace"
            ws.mkdir(parents=True, exist_ok=True)
            # Build exact ~9,983-byte Python file
            body = "def alpha():\n    return 1\n\n" + ("# padding comment line for benchmark\n" * 260) + "def target_fn():\n    return 42\n"
            raw = body.encode("utf-8")
            if len(raw) < 9983:
                body += "#" * (9983 - len(raw))
            elif len(raw) > 9983:
                body = raw[:9983].decode("utf-8", errors="ignore")
            (ws / "bench.py").write_text(body, encoding="utf-8")
            fsize = (ws / "bench.py").stat().st_size

            st = store.Store(home)
            st.set_root(str(ws))
            _, key = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                ro = _mcp(base, key, "tools/call", {"name": "read_outline", "arguments": {"path": "bench.py"}})
                ro_out = last_call(srv)["bytes_out"]
                tgt_line = int(re.search(r"^(\d+)-\d+ def target_fn", ro["content"][0]["text"], re.M)[1])
                _mcp(base, key, "tools/call", {"name": "read_lines", "arguments": {"path": "bench.py", "start_line": tgt_line, "end_line": tgt_line + 1}})
                combined_out = ro_out + last_call(srv)["bytes_out"]
                # bytes_out is the WHOLE response (envelope and economy
                # block included), so the honest reduction on a ~9.98 KB file is ~83%.
                self.assertLess(combined_out, fsize * 0.20)

                # Budget enforcement (GH-BUD-01) applies to search_code
                st.update_identity("web-claude", budget_tokens_per_hour=1, budget_mode="soft_block")
                blocked = _mcp(base, key, "tools/call", {"name": "search_code", "arguments": {"query": "target_fn", "mode": "text"}})
                self.assertTrue(blocked["isError"])
                self.assertIn("GH-BUD-01", blocked["content"][0]["text"])
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
