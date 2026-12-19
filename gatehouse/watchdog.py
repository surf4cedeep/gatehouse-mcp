"""In-process server watchdog (5 restarts / 10 min) + 1-click updater with rollback.

Rules (spec 2 & 4.10):
  * The watchdog ONLY runs as a thread while the app is open; closing the app
    stops it immediately. After 5 restarts in 10 minutes it gives up honestly.
  * The update helper is the single detached spawn allowed (procs.spawn_detached_updater,
    still hidden). If the new binary fails its /health check, the helper rolls
    back to the backup and stops the failed process rather than leaving it loose.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import threading
import time
from collections import deque
from pathlib import Path

from . import audit, procs

MAX_RESTARTS = 5
WINDOW_SECONDS = 600.0


class ServerWatchdog:
    def __init__(self, home: Path, *, health_fn, restart_fn,
                 interval: float = 5.0, max_restarts: int = MAX_RESTARTS,
                 window_seconds: float = WINDOW_SECONDS,
                 on_give_up=None, clock=None) -> None:
        self.home = home
        self.health_fn = health_fn
        self.restart_fn = restart_fn
        self.interval = interval
        self.max_restarts = max_restarts
        self.window_seconds = window_seconds
        self.on_give_up = on_give_up
        self.clock = clock or time.monotonic
        self.audit_file = home / "audit" / "audit.jsonl"
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._restarts: deque = deque()
        self.gave_up = False
        self.events: list[dict] = []

    def check_once(self) -> str:
        """Run one watchdog check. Returns 'ok', 'restarted', or 'gave_up'."""
        if self.gave_up:
            return "gave_up"
        try:
            if self.health_fn():
                return "ok"
        except Exception:
            pass

        now = self.clock()
        while self._restarts and (now - self._restarts[0]) >= self.window_seconds:
            self._restarts.popleft()
        if len(self._restarts) >= self.max_restarts:
            self.gave_up = True
            ev = {"ts": round(time.time(), 3), "kind": "gave_up", "count": len(self._restarts)}
            self.events.append(ev)
            audit.record("watchdog_gave_up", who="system", result="error",
                         file=self.audit_file, restarts=len(self._restarts))
            if self.on_give_up:
                try:
                    self.on_give_up()
                except Exception:
                    pass
            return "gave_up"

        self._restarts.append(now)
        ev = {"ts": round(time.time(), 3), "kind": "restarted", "count": len(self._restarts)}
        self.events.append(ev)
        audit.record("watchdog_restart", who="system", file=self.audit_file,
                     attempt=len(self._restarts))
        self.restart_fn()
        return "restarted"

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="gh-watchdog", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            if self.check_once() == "gave_up":
                return

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(2.0)


class UpdateError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def apply_update_with_rollback(current_exe: Path, new_exe: Path, expected_sha256: str,
                               *, health_check_fn, audit_file: Path | None = None) -> dict:
    """Verify SHA256, back up current_exe, swap in new_exe, verify health,
    and roll back cleanly if the new binary does not become healthy."""
    if not new_exe.exists():
        raise UpdateError("missing_new", "Arquivo de atualização não encontrado.")
    actual = _sha256(new_exe)
    if actual != expected_sha256.lower().strip():
        raise UpdateError("hash_mismatch", "Hash SHA256 da atualização não confere.")

    bak = current_exe.with_suffix(current_exe.suffix + ".bak")
    if current_exe.exists():
        shutil.copy2(current_exe, bak)
    shutil.copy2(new_exe, current_exe)

    ok = False
    try:
        ok = bool(health_check_fn())
    except Exception:
        ok = False

    if not ok:
        if bak.exists():
            shutil.copy2(bak, current_exe)
        if audit_file:
            audit.record("update_rolled_back", who="system", result="error", file=audit_file)
        return {"ok": False, "rolled_back": True}

    if audit_file:
        audit.record("update_applied", who="owner", file=audit_file, sha256=actual)
    return {"ok": True, "rolled_back": False, "sha256": actual}


def launch_detached_updater(current_exe: Path, new_exe: Path, expected_sha256: str,
                            parent_pid: int, health_url: str = "http://127.0.0.1:1934/health",
                            expected_version: str | None = None) -> Path:
    """Generate a temporary PowerShell update helper that swaps the single
    paired executable (shell + embedded core + sidecar) with rollback and
    version handshake check, launched via the single allowed hidden detached spawn."""
    if _sha256(new_exe) != expected_sha256.lower().strip():
        raise UpdateError("hash_mismatch", "Hash SHA256 da atualização não confere.")
    helper = current_exe.parent / ".gatehouse-update.ps1"
    ver_check = (
        f"$j = $r.Content | ConvertFrom-Json; if ($j.version -eq '{expected_version}') {{ $ok = $true; break }}"
        if expected_version else "$ok = $true; break"
    )
    script = f"""
$ErrorActionPreference = 'Stop'
$ppid = {int(parent_pid)}
for ($i = 0; $i -lt 40; $i++) {{
  if (-not (Get-Process -Id $ppid -ErrorAction SilentlyContinue)) {{ break }}
  Start-Sleep -Milliseconds 250
}}
$cur = '{str(current_exe)}'
$new = '{str(new_exe)}'
$bak = '{str(current_exe)}.bak'
Copy-Item -Force $cur $bak
Copy-Item -Force $new $cur
$p = Start-Process -FilePath $cur -WindowStyle Hidden -PassThru
$ok = $false
for ($i = 0; $i -lt 30; $i++) {{
  Start-Sleep -Milliseconds 500
  try {{
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 '{health_url}'
    if ($r.StatusCode -eq 200) {{ {ver_check} }}
  }} catch {{}}
}}
if (-not $ok) {{
  if ($p -and -not $p.HasExited) {{ Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }}
  Copy-Item -Force $bak $cur
}}
Remove-Item -Force $MyInvocation.MyCommand.Path -ErrorAction SilentlyContinue
"""
    helper.write_text(script.strip() + "\n", encoding="utf-8")
    procs.spawn_detached_updater([
        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
        "-File", str(helper),
    ])
    return helper
