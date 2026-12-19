"""One-time cleanup migration.

Earlier Gatehouse builds could register HKCU\\...\\Run\\GatehouseMCP. The rule
"nothing starts by itself" means we delete it once, audit the removal and
never record the removed value. This module only ever DELETES autostart
entries; it never creates any.
"""
from __future__ import annotations

import json
import sys

from . import audit, paths

RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
LEGACY_VALUES = ("GatehouseMCP",)
MARKER = "migration_run_cleanup_v1"


def remove_legacy_autostart(subkey: str = RUN_SUBKEY, names=LEGACY_VALUES) -> list[str]:
    """Delete legacy Run values. Returns the names removed (never the data)."""
    if sys.platform != "win32":
        return []
    import winreg
    removed = []
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0,
                             winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE)
    except OSError:
        return removed
    with key:
        for name in names:
            try:
                winreg.QueryValueEx(key, name)
            except OSError:
                continue
            try:
                winreg.DeleteValue(key, name)
                removed.append(name)
            except OSError:
                pass
    return removed


def run_once(subkey: str = RUN_SUBKEY) -> list[str]:
    """Run the migration once per data folder."""
    state_path = paths.state_file()
    state = {}
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except ValueError:
            state = {}
    if state.get(MARKER):
        return []
    removed = remove_legacy_autostart(subkey)
    for name in removed:
        audit.record("legacy_autostart_removed", who="system", entry=name)
    state[MARKER] = True
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return removed
