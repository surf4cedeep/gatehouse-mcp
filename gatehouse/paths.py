"""Data folder layout. Everything the app persists lives under one fixed home:
%USERPROFILE%\\.gatehouse (spec decision #1).

Override with GATEHOUSE_HOME (tests and isolated proofs use a temporary folder).
"""
from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "Gatehouse"


def default_home() -> Path:
    return Path.home() / ".gatehouse"


def data_dir() -> Path:
    override = os.environ.get("GATEHOUSE_HOME")
    base = Path(override) if override else default_home()
    base.mkdir(parents=True, exist_ok=True)
    return base


def legacy_home_candidates(exe_dir: Path | None = None) -> list[Path]:
    """Previous data folders that may contain config.json from earlier builds."""
    cands: list[Path] = []
    local = os.environ.get("LOCALAPPDATA")
    if local:
        cands.append(Path(local) / APP_NAME)
    if exe_dir:
        cands.append(Path(exe_dir))
    return cands


def sub(name: str) -> Path:
    p = data_dir() / name
    p.mkdir(parents=True, exist_ok=True)
    return p


def config_file() -> Path:
    return data_dir() / "config.json"


def keys_file() -> Path:
    return data_dir() / "chaves.txt"


def audit_file() -> Path:
    return sub("audit") / "audit.jsonl"


def state_file() -> Path:
    return data_dir() / "state.json"


def protected_dirs() -> list[Path]:
    """Folders the AI tools and terminal guard must never touch."""
    return [data_dir()]
