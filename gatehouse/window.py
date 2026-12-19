"""Window geometry memory and monitor validation (spec 4.10 & decision #2).

The app window itself is owned by the native Tauri (Rust + WebView2) shell.
Edge --app is prohibited. This module provides monitor work-area queries,
960x640 minimum clamping and window.json persistence.
"""
from __future__ import annotations

import ctypes
import json
import os
import sys
from ctypes import wintypes
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"

DEFAULT_W, DEFAULT_H = 1200, 820
MIN_W, MIN_H = 960, 640


class _RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG),
                ("right", wintypes.LONG), ("bottom", wintypes.LONG)]


class _MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", _RECT),
                ("rcWork", _RECT), ("dwFlags", wintypes.DWORD)]


def monitor_work_areas() -> list[tuple[int, int, int, int]]:
    """Return list of (left, top, right, bottom) work areas for real monitors."""
    if not IS_WINDOWS:
        return [(0, 0, 1920, 1080)]
    areas: list[tuple[int, int, int, int]] = []
    user32 = ctypes.windll.user32
    CB = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HMONITOR, wintypes.HDC,
                            ctypes.POINTER(_RECT), wintypes.LPARAM)

    def _cb(hmon, hdc, rect, lparam):
        mi = _MONITORINFO()
        mi.cbSize = ctypes.sizeof(_MONITORINFO)
        if user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
            r = mi.rcWork
            areas.append((int(r.left), int(r.top), int(r.right), int(r.bottom)))
        return True

    user32.EnumDisplayMonitors(0, 0, CB(_cb), 0)
    return areas or [(0, 0, 1920, 1080)]


def clamp_geometry(geo: dict | None, monitors: list[tuple[int, int, int, int]] | None = None) -> dict:
    """Validate and clamp saved window geometry against live monitors."""
    mons = monitors or monitor_work_areas()
    prim = mons[0]
    pw, ph = max(MIN_W, prim[2] - prim[0]), max(MIN_H, prim[3] - prim[1])

    g = dict(geo or {})
    w = max(MIN_W, int(g.get("w") or DEFAULT_W))
    h = max(MIN_H, int(g.get("h") or DEFAULT_H))
    x = g.get("x")
    y = g.get("y")

    chosen = None
    if x is not None and y is not None:
        cx, cy = int(x) + w // 2, int(y) + h // 2
        for m in mons:
            if m[0] <= cx <= m[2] and m[1] <= cy <= m[3]:
                chosen = m
                break
    if chosen is None:
        chosen = prim
        w = min(w, pw)
        h = min(h, ph)
        x = chosen[0] + max(0, (pw - w) // 2)
        y = chosen[1] + max(0, (ph - h) // 2)
    else:
        mw, mh = max(MIN_W, chosen[2] - chosen[0]), max(MIN_H, chosen[3] - chosen[1])
        w = max(MIN_W, min(w, mw))
        h = max(MIN_H, min(h, mh))
        x = max(chosen[0], min(int(x), chosen[2] - w))
        y = max(chosen[1], min(int(y), chosen[3] - h))

    return {"x": int(x), "y": int(y), "w": int(w), "h": int(h)}


class GeometryStore:
    def __init__(self, home: Path) -> None:
        self.path = home / "window.json"

    def load(self, monitors: list[tuple[int, int, int, int]] | None = None) -> dict:
        raw = None
        if self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
            except ValueError:
                raw = None
        return clamp_geometry(raw, monitors)

    def save(self, geo: dict) -> None:
        clean = {k: int(geo[k]) for k in ("x", "y", "w", "h") if k in geo}
        if len(clean) == 4:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(clean, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)

