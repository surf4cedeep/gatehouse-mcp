"""Name of the published build ("core").

The startup handshake with the native shell and the signed update manifest both carry it,
so a package built for something else is refused.
"""
from __future__ import annotations

CORE = "core"


def normalize_profile(raw: str | None) -> str:
    return str(raw or "").strip().lower() or CORE


def current_profile() -> str:
    return CORE
