"""Gzip size of the panel files, checked against the published budget."""
from __future__ import annotations

import gzip
from pathlib import Path

UI_DIR = Path(__file__).resolve().parent / "ui"
BUDGET = 40960


def ui_gzip_breakdown(ui_dir: Path | None = None) -> dict:
    per_file: dict[str, dict[str, int]] = {}
    for name in ("index.html", "app.css", "app.js", "i18n.js"):
        raw = ((ui_dir or UI_DIR) / name).read_bytes()
        per_file[name] = {"raw": len(raw), "gzip": len(gzip.compress(raw, compresslevel=6))}
    total = sum(f["gzip"] for f in per_file.values())
    return {"files": per_file, "total_raw": sum(f["raw"] for f in per_file.values()),
            "total_gzip": total, "budget": BUDGET, "headroom": BUDGET - total}
