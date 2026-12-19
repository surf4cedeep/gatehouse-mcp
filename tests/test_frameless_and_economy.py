"""Frameless Tauri window and token economy.

Covers:
  * Frameless transparent window config, custom titlebar controls & ACL, 12px CSS clip.
  * Per-call telemetry (bytes_in/out/saved, calibrated ~tokens_saved, audit columns, SQLite index).
  * Progressive disclosure: before/after byte measurement (read_file vs read_outline+read_lines),
      compact unified_diff on edit_file, smart terminal truncation + read_terminal_log.
  * Hybrid local search (search_code via FTS5 BM25 + AST symbols) in disposable index.db.
  * Per-identity hourly token budgets (warn | soft_block -> GH-BUD-01) + /api/economy.
  * Vision economy: downscale + perceptual dHash deduplication.
  * Performance budgets: read_outline p95 <= 30ms; search_code p95 <= 120ms on 5,000 files.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from gatehouse import computer_use, economy, mcp_server, store
from tests.ledger import last_call

ROOT = Path(__file__).resolve().parent.parent


def _p95(samples_ms: list[float]) -> float:
    s = sorted(samples_ms)
    return s[min(len(s) - 1, int(len(s) * 0.95))]


def _mcp(base: str, key: str, method: str, params: dict, req_id: int = 1) -> dict:
    req = urllib.request.Request(
        f"{base}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())["result"]


class TestFramelessAndEconomy(unittest.TestCase):
    def test_a_frameless_window_config_css_and_acl(self):
        cfg = json.loads((ROOT / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
        win = cfg["app"]["windows"][0]
        self.assertFalse(win["decorations"])
        self.assertTrue(win["transparent"])
        self.assertFalse(win["shadow"])
        self.assertTrue(win["resizable"])

        caps = json.loads((ROOT / "src-tauri" / "capabilities" / "default.json").read_text(encoding="utf-8"))
        for perm in ("allow-win-minimize", "allow-win-toggle-maximize", "allow-win-close",
                     "allow-win-start-drag", "allow-win-is-maximized"):
            self.assertIn(perm, caps["permissions"])

        css = (ROOT / "gatehouse" / "ui" / "app.css").read_text(encoding="utf-8")
        self.assertIn("border-radius:var(--r-win)", css)
        self.assertIn("--r-win:16px", css)
        self.assertIn("border:1px solid var(--glass-bd-hi)", css)
        self.assertIn("body.is-maximized .window-frame{border-radius:0;border:0}", css)
        self.assertIn("background:transparent", css)

        html = (ROOT / "gatehouse" / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn("data-tauri-drag-region", html)
        self.assertIn('id="win-close"', html)

    def test_progressive_disclosure_before_after_telemetry_and_budgets(self):
        with tempfile.TemporaryDirectory(prefix="gh_econ_") as td:
            home = Path(td)
            ws = home / "workspace"
            ws.mkdir(parents=True, exist_ok=True)

            # Create a realistic ~38 KB Python file with 150 functions
            big_lines = ["import os\n", "import json\n\n", "class Engine:\n"]
            for i in range(150):
                big_lines.append(
                    f"    def compute_metric_{i}(self, value: int, factor: float = 1.5) -> float:\n"
                    f"        '''Compute metric {i} with detailed documentation string for realistic size.'''\n"
                    f"        result = (value + {i}) * factor\n"
                    f"        return round(result, 4)\n\n"
                )
            big_file = ws / "engine.py"
            big_file.write_text("".join(big_lines), encoding="utf-8")

            st = store.Store(home)
            st.set_root(str(ws))
            _, key_claude = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
            srv = mcp_server.GatehouseHTTPServer(mcp_server.MCPDispatcher(st), port=0)
            port = srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # BEFORE: full read_file
                full_res = _mcp(base, key_claude, "tools/call", {"name": "read_file", "arguments": {"path": "engine.py"}})
                full_bytes = len(json.dumps(full_res, ensure_ascii=False).encode("utf-8"))
                self.assertNotIn("economy", full_res["structuredContent"])

                # AFTER: read_outline + read_lines (only 12 lines around target method)
                ol_res = _mcp(base, key_claude, "tools/call", {"name": "read_outline", "arguments": {"path": "engine.py"}})
                self.assertFalse(ol_res["isError"])
                ol = last_call(srv)
                self.assertEqual((ol["economy_basis"], ol["model_family"]), ("outline_vs_full", "claude"))
                self.assertGreater(ol["bytes_saved"], 10000)

                ln_res = _mcp(base, key_claude, "tools/call",
                              {"name": "read_lines", "arguments": {"path": "engine.py", "start_line": 4, "end_line": 15}})
                self.assertEqual(last_call(srv)["economy_basis"], "lines_slice_vs_full")
                self.assertGreater(last_call(srv)["bytes_saved"], 25000)
                after_bytes = len(json.dumps(ln_res, ensure_ascii=False).encode("utf-8"))
                self.assertLess(after_bytes * 5, full_bytes, "Progressive slice should be >80% smaller than full read")

                # read_file mode="outline" & mode="lines"
                m_ol = _mcp(base, key_claude, "tools/call",
                            {"name": "read_file", "arguments": {"path": "engine.py", "mode": "outline"}})
                self.assertIn("symbols:", m_ol["content"][0]["text"])

                # Compact diff on edit_file
                ed_res = _mcp(base, key_claude, "tools/call", {
                    "name": "edit_file",
                    "arguments": {
                        "path": "engine.py",
                        "old_text": "def compute_metric_0(self, value: int, factor: float = 1.5)",
                        "new_text": "def compute_metric_0(self, value: int, factor: float = 2.0)",
                        "expected_hash": mcp_server.envelope.sha256_short(big_file.read_bytes()),
                    },
                })
                self.assertFalse(ed_res["isError"])
                self.assertIn("def compute_metric_0(self, value: int, factor: float = 2.0)", big_file.read_text(encoding="utf-8"))
                self.assertEqual(last_call(srv)["economy_basis"], "compact_diff")

                # Audit JSONL has additive economy columns
                aud = [json.loads(ln) for ln in (home / "audit" / "audit.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
                tc = [e for e in aud if e.get("event") == "tool_call" and (e.get("details") or {}).get("tool") == "read_lines"]
                self.assertTrue(tc)
                det = tc[-1]["details"]
                for col in ("bytes_in", "bytes_out", "bytes_saved", "tokens_saved_est", "economy_basis"):
                    self.assertIn(col, det)

                # SQLite economy.db has composite index (identity, ts)
                con = sqlite3.connect(str(home / "audit" / "economy.db"))
                try:
                    idxs = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()]
                    self.assertIn("idx_econ_ident_ts", idxs)
                finally:
                    con.close()

                # Budget enforcement: warn vs soft_block
                st.update_identity("web-claude", budget_tokens_per_hour=1, budget_mode="warn")
                warn_res = _mcp(base, key_claude, "tools/call", {"name": "get_config", "arguments": {}})
                self.assertFalse(warn_res["isError"])
                self.assertIn("budget_warning", warn_res["structuredContent"])
                self.assertIn("orçamento horário", warn_res["content"][0]["text"], "web AIs only read the text")

                st.update_identity("web-claude", budget_tokens_per_hour=1, budget_mode="soft_block")
                blk_res = _mcp(base, key_claude, "tools/call", {"name": "get_config", "arguments": {}})
                self.assertTrue(blk_res["isError"])
                self.assertIn("GH-BUD-01", blk_res["content"][0]["text"])
            finally:
                srv.stop()

    def test_terminal_smart_truncate_and_read_log(self):
        with tempfile.TemporaryDirectory(prefix="gh_tlog_") as td:
            logs = economy.TerminalLogStore(Path(td))
            big_out = "\n".join(f"line {i:04d}: output payload data for truncation test" for i in range(400))
            compact, meta = logs.smart_truncate(big_out, max_bytes=2048)
            self.assertTrue(meta["truncated"])
            self.assertGreater(meta["bytes_saved"], 10000)
            self.assertIn("linhas omitidas", compact)
            full_part = logs.read_log(meta["log_id"], offset=0, limit=4096)
            self.assertIn("line 0000:", full_part["content"])

    def test_vision_downscale_and_perceptual_hash(self):
        # Synthetic 320x180 gradient RGB image -> downscale to 160px + dHash dedup
        w, h = 320, 180
        rgb = bytes((x * 2 + y) % 256 for y in range(h) for x in range(w) for _ in range(3))
        dw, dh, scaled = computer_use._downscale_rgb(w, h, rgb, 160)
        self.assertEqual((dw, dh), (160, 90))
        self.assertLess(len(scaled), len(rgb))
        h1 = computer_use.perceptual_hash_rgb(dw, dh, scaled)
        h2 = computer_use.perceptual_hash_rgb(dw, dh, scaled)
        self.assertEqual(len(h1), 16)
        self.assertEqual(h1, h2)
        inverted = bytes(255 - b for b in scaled)
        h3 = computer_use.perceptual_hash_rgb(dw, dh, inverted)
        self.assertNotEqual(h1, h3)

    def test_screenshot_saving_is_the_difference_between_two_real_pictures(self):
        w, h = 320, 180
        whole = (0, 0, w, h)
        busy = bytes((x * 7 + y * 13 + c * 31) * 2654435761 >> 7 & 255 for y in range(h) for x in range(w) for c in range(3))
        flat = bytes(w * h * 3)
        for rgb in (busy, flat):
            full = computer_use.package_frame(w, h, rgb, whole)
            size = len(full["data_base64"])
            self.assertEqual(full["bytes_saved"], 0, "a tela inteira não economiza nada")
            for kw, area in (({"max_width": 160}, whole), ({"crop": "active_window"}, (40, 20, 100, 80))):
                part = computer_use.package_frame(w, h, rgb, area, **kw)
                self.assertEqual(part["bytes_saved"], max(0, size - len(part["data_base64"])), kw)
            same = computer_use.package_frame(w, h, rgb, whole, frame_hash=full["frame_hash"])
            self.assertTrue(same["unchanged"])
            self.assertEqual(same["bytes_saved"], size, "nada foi enviado: a base é o PNG que iria")
        cut = computer_use.package_frame(w, h, busy, (40, 20, 100, 80), crop="active_window")
        self.assertEqual((cut["width"], cut["height"]), (100, 80))
        self.assertNotIn("0.25", Path(computer_use.__file__).read_text(encoding="utf-8"))

    def test_hybrid_search_5000_files_and_outline_latency_budgets(self):
        with tempfile.TemporaryDirectory(prefix="gh_bench_") as td:
            home = Path(td)
            ws = home / "workspace"
            ws.mkdir(parents=True, exist_ok=True)
            idx = economy.CodeIndex(home)

            # Verify disposable index.db schema tables
            con = sqlite3.connect(str(idx.db_path))
            try:
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                self.assertTrue({"files", "files_fts", "symbols", "outlines"}.issubset(tables))
                # Populate 5,000 files directly in index.db (same schema as sync()) for fast deterministic benchmark
                f_rows, fts_rows, sym_rows = [], [], []
                for i in range(5000):
                    p = f"pkg_{i // 100}/mod_{i}.py"
                    content = (f"def handler_{i}(req):\n    return {{'id': {i}, 'status': 'ok'}}\n"
                               if i != 3456 else
                               "def quantum_gatehouse_router(req):\n    return {'target': 'needle_5000'}\n")
                    f_rows.append((p, 1700000000.0, len(content), f"sha{i:04x}"))
                    fts_rows.append((p, content))
                    sym_name = "quantum_gatehouse_router" if i == 3456 else f"handler_{i}"
                    sym_rows.append((p, sym_name, "function", 1, 2, f"def {sym_name}(req)"))
                con.executemany("INSERT INTO files VALUES (?,?,?,?)", f_rows)
                con.executemany("INSERT INTO files_fts VALUES (?,?)", fts_rows)
                con.executemany("INSERT INTO symbols VALUES (?,?,?,?,?,?)", sym_rows)
                con.commit()
            finally:
                con.close()

            # Measure search_code p95 over 25 queries against 5,000 indexed files (budget <= 120ms)
            search_ms = []
            for _ in range(25):
                t0 = time.monotonic()
                res = idx.search(ws, "quantum_gatehouse_router", limit=10, sync_first=False)
                search_ms.append((time.monotonic() - t0) * 1000.0)
                self.assertTrue(any(s["name"] == "quantum_gatehouse_router" for s in res["symbols"]))
                self.assertTrue(any("mod_3456.py" in m["path"] for m in res["matches"]))
            p95_search = _p95(search_ms)
            self.assertLessEqual(p95_search, 120.0, f"search_code p95={p95_search:.1f}ms > 120ms")

            # Measure read_outline p95 over 25 calls on a realistic 300-line Python file (budget <= 30ms)
            sample = ws / "sample.py"
            sample.write_text("\n".join(f"def fn_{i}(a, b):\n    return a + b + {i}\n" for i in range(100)), encoding="utf-8")
            idx.sync(ws, force=True)
            ol_ms = []
            for _ in range(25):
                t0 = time.monotonic()
                ol = idx.get_outline(ws, sample)
                ol_ms.append((time.monotonic() - t0) * 1000.0)
                self.assertEqual(len(ol["symbols"]), 100)
            p95_ol = _p95(ol_ms)
            self.assertLessEqual(p95_ol, 30.0, f"read_outline p95={p95_ol:.1f}ms > 30ms")


if __name__ == "__main__":
    unittest.main()
