"""What one call cost, read from the local ledger. These numbers are kept for
the owner's panel and no longer travel to the AI."""
from __future__ import annotations

import sqlite3


def last_call(srv_or_disp) -> dict:
    economy = getattr(srv_or_disp, "dispatcher", srv_or_disp).economy
    economy._settle()
    con = sqlite3.connect(str(economy.db_path))
    con.row_factory = sqlite3.Row
    try:
        row = dict(con.execute("SELECT * FROM economy_events ORDER BY id DESC LIMIT 1").fetchone())
    finally:
        con.close()
    return {**row, "baseline_bytes": row["bytes_out"] + row["bytes_saved"]}