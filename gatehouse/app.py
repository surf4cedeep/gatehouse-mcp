"""Gatehouse single-app entry point (spec 2, 3, 4.10).

One app, one window, one tray icon, zero autostart, zero console windows.
Closing the app stops the server, network sidecar, watchdog and tray, then
closes the kill-on-close Job Object so zero child processes survive.
"""
from __future__ import annotations

import argparse
import os
import sys
import threading
import time
import urllib.request
from pathlib import Path

from . import (
    __version__,
    aggregator,
    approvals,
    audit,
    backup_import,
    cleanup,
    mcp_server,
    network,
    oauth,
    paths,
    procs,
    profile,
    selftest,
    sessions,
    store,
    tray,
    watchdog,
    web_api,
)


def _resource_path(*parts: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base.joinpath(*parts)


def _find_sidecar() -> tuple[Path | None, str | None]:
    for cand in (
        _resource_path("net", "gatehouse-net.exe"),
        _resource_path("net", "bin", "gatehouse-net.exe"),
    ):
        if cand.exists():
            sha_p = cand.with_suffix(".sha256")
            expected = sha_p.read_text(encoding="utf-8").strip() if sha_p.exists() else None
            return cand, expected
    return None, None


class GatehouseApp:
    def __init__(self, *, home: Path | None = None, port: int = mcp_server.DEFAULT_PORT,
                 open_window: bool = True, start_tray: bool = True,
                 start_network: bool = True) -> None:
        self.home = Path(home) if home else paths.data_dir()
        self.port = port
        self.open_window = open_window
        self.start_tray = start_tray
        self.start_network = start_network
        self._stop_ev = threading.Event()
        self._stopped = False
        self._lock = threading.Lock()

        self.job = procs.job()
        self.store = store.Store(self.home)
        self.sessions = sessions.SessionManager(self.home)
        self.approvals = approvals.ApprovalQueue(self.home, on_new=self._on_approval)
        self.oauth = oauth.OAuthServer(self.store, on_auth_request=self._on_oauth_req)
        self.aggregator = aggregator.Aggregator(self.store)
        sidecar_path, sidecar_sha = _find_sidecar()
        self.network = network.NetworkManager(
            self.store, core_port=self.port, sidecar_src=sidecar_path,
            expected_sha256=sidecar_sha)
        self.dispatcher = mcp_server.MCPDispatcher(self.store)
        self.router = web_api.WebAppRouter(
            self.store, self.sessions, self.dispatcher,
            aq=self.approvals, oa=self.oauth, agg=self.aggregator,
            net=self.network, lifecycle_cb=self._on_lifecycle_cmd,
        )
        self.server = self._make_server()
        self.watchdog = watchdog.ServerWatchdog(
            self.home, health_fn=self._check_health, restart_fn=self._restart_server)
        self.tray = tray.TrayIcon(
            web_api.UI_DIR / "icon.ico",
            on_open=None,
            on_restart=self._restart_server,
            on_quit=self.stop,
        )

    def _make_server(self, port: int | None = None) -> mcp_server.GatehouseHTTPServer:
        return mcp_server.GatehouseHTTPServer(
            self.dispatcher, port=self.port if port is None else port, route_handler=self.router,
            oauth_server=self.oauth, approval_queue=self.approvals,
            aggregator=self.aggregator, public_base_url_fn=self.network.public_base_url,
        )

    def _on_approval(self, item: dict) -> None:
        self.tray.notify("Gatehouse — aprovação pendente", f"{item['who']}: {item['summary']}")

    def _on_oauth_req(self, item: dict) -> None:
        self.tray.notify("Gatehouse — nova IA web", f"{item['client_name']} quer se conectar.")

    def _on_lifecycle_cmd(self, action: str) -> None:
        if action == "restart":
            # Must run off the HTTP handler thread so httpd.shutdown() never deadlocks
            def _do_restart():
                time.sleep(0.15)
                self._restart_server()
            threading.Thread(target=_do_restart, name="gh-restart", daemon=True).start()
        elif action == "stop":
            threading.Thread(target=lambda: (time.sleep(0.1), self.stop()), name="gh-stop", daemon=True).start()

    def _check_health(self) -> bool:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health", timeout=2.0) as r:
                if r.status != 200:
                    return False
            with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/.well-known/oauth-authorization-server", timeout=2.0
            ) as r2:
                return r2.status == 200
        except Exception:
            return False

    def _wait_health(self, port: int, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.0) as r:
                    if r.status == 200:
                        return True
            except Exception:
                time.sleep(0.05)
        return False

    def _restart_server(self) -> None:
        with self._lock:
            if self._stopped:
                return
            audit.record("server_restarting", who="owner", file=self.home / "audit" / "audit.jsonl")
            # Zero-downtime blue/green core swap.
            # 1. Start staging core on ephemeral port and verify /health == 200 before touching old core.
            staging = self._make_server(port=0)
            staging_port = staging.start()
            staging_ok = self._wait_health(staging_port, timeout=5.0)
            swapped = False
            if staging_ok:
                swapped = self.network.set_upstream(staging_port)

            # 2. Stop old primary core and immediately bind fresh primary on self.port.
            old_port = self.port
            self.server.stop()
            new_primary = self._make_server(port=old_port)
            new_port = new_primary.start()
            self._wait_health(new_port, timeout=5.0)
            self.server = new_primary
            self.port = new_port

            # 3. Point sidecar back to primary port (zero Funnel drop!) and retire staging core.
            if swapped:
                self.network.set_upstream(self.port)
            else:
                self.network.core_port = self.port
                if self.start_network and self.network.transport != network.TRANSPORT_LOCAL:
                    st = self.network.status()
                    if not st.get("running"):
                        try:
                            self.network.stop()
                        except Exception:
                            pass
                        try:
                            self.network.start()
                        except Exception:
                            pass
            staging.stop()
            audit.record("server_restarted", who="owner", file=self.home / "audit" / "audit.jsonl", port=self.port)

    def _bootstrap_url(self) -> str:
        tok = self.sessions.issue_onetime_token(label="App local")
        return f"http://127.0.0.1:{self.port}/api/auth/bootstrap?token={tok}"

    def start(self) -> int:
        self.job.adopt_self()
        cleanup.run_once()
        # Frente 1 Item 5: never auto-migrate silently; only detect legacy data for explicit owner consent.
        if not os.environ.get("GATEHOUSE_HOME"):
            exe_dir = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else None
            self.pending_migration = backup_import.detect_legacy_home(
                self.home, paths.legacy_home_candidates(exe_dir))
        else:
            self.pending_migration = None
        audit.record("app_start", who="owner", file=self.home / "audit" / "audit.jsonl")
        self.port = self.server.start()
        self.network.core_port = self.port
        # Verify first boot after an update; auto-rollback on failure.
        try:
            self.router.updater.verify_boot_health(
                lambda: bool(selftest.run_selftest(
                    f"http://127.0.0.1:{self.port}", self.store, agg=self.aggregator, net=self.network
                ).get("ok"))
            )
        except Exception:
            pass
        if self.start_network and self.network.transport != network.TRANSPORT_LOCAL:
            try:
                self.network.start()
            except Exception:
                pass
        self.watchdog.start()
        if self.start_tray:
            self.tray.start()
        return self.port

    def wait(self) -> None:
        try:
            while not self._stop_ev.wait(0.5):
                pass
        except KeyboardInterrupt:
            self.stop()

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        self._stop_ev.set()
        self.watchdog.stop()
        self.tray.stop()
        try:
            self.aggregator.close()
        except Exception:
            pass
        self.network.stop()
        self.server.stop()
        audit.record("app_stop", who="owner", file=self.home / "audit" / "audit.jsonl")


def main(argv: list[str] | None = None) -> int:
    import json
    ap = argparse.ArgumentParser(prog="Gatehouse", description="Gatehouse — Suas IAs web trabalhando no seu PC.")
    ap.add_argument("--port", type=int, default=mcp_server.DEFAULT_PORT)
    ap.add_argument("--home", type=str, default=None)
    ap.add_argument("--core-mode", action="store_true", help="Run as Tauri-supervised core (announces JSON on stdout)")
    ap.add_argument("--no-window", action="store_true")
    ap.add_argument("--no-tray", action="store_true")
    ap.add_argument("--no-network", action="store_true")
    args = ap.parse_args(argv)

    app = GatehouseApp(
        home=Path(args.home) if args.home else None,
        port=args.port,
        open_window=False,
        start_tray=not (args.no_tray or args.core_mode),
        start_network=not args.no_network,
    )
    port = app.start()
    if args.core_mode:
        print(json.dumps({
            "ready": True,
            "version": __version__,
            "profile": profile.current_profile(),
            "port": port,
            "bootstrap_url": app._bootstrap_url(),
        }), flush=True)
    app.wait()
    return 0
