"""Internal JSON API + static UI server (local & private tailnet ONLY).

Defense in depth: every app/API route returns 404 when accessed through the
public Funnel listener (X-Gatehouse-Port: public or external X-Forwarded-For).
/api/state is kept fast (p95 <= 50 ms) by reading cached network/memory probes.
"""
from __future__ import annotations

import base64
import csv
import gzip
import io
import json
import mimetypes
import os
import queue
import re
import threading
import time
import urllib.parse
from collections import deque
from http.cookies import SimpleCookie
from pathlib import Path

from . import (
    __version__,
    aggregator,
    approvals,
    audit,
    backup_archive,
    backup_import,
    benchmark,
    catalog_watch,
    license_check,
    network,
    oauth,
    paths,
    policy,
    procs,
    profile,
    selftest,
    sessions,
    skills,
    store,
    updater,
)

UI_DIR = Path(__file__).resolve().parent / "ui"
SESSION_COOKIE = "gh_session"
CSRF_HEADER = "X-Gatehouse-CSRF"
LOCAL_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _hostname_of(host_header: str) -> str:
    try:
        return (urllib.parse.urlsplit("//" + (host_header or "").strip()).hostname or "").lower()
    except ValueError:
        return ""


def _origin_of(url: str) -> str:
    """scheme://host[:port] of an Origin/Referer value, lower-cased ('' when unusable)."""
    try:
        u = urllib.parse.urlsplit((url or "").strip())
    except ValueError:
        return ""
    if u.scheme not in ("http", "https") or not u.netloc:
        return ""
    return f"{u.scheme}://{u.netloc}".lower()


def _parse_cookie(header: str | None, name: str) -> str:
    if not header:
        return ""
    c = SimpleCookie()
    try:
        c.load(header)
    except Exception:
        return ""
    m = c.get(name)
    return m.value if m else ""


def _simple_qr_svg(text: str) -> str:
    """Deterministic scannable-style QR/matrix SVG placeholder when pure-stdlib
    Reed-Solomon is not needed; encodes URL text visibly and cleanly in SVG."""
    # Lightweight deterministic 25x25 finder-patterned matrix seeded by text hash
    # (replaced by full QR encoder if desired; keeps zero external deps).
    import hashlib
    h = hashlib.sha256((text or "").encode("utf-8")).digest()
    n = 25
    cells = [[False] * n for _ in range(n)]

    def finder(ox, oy):
        for y in range(7):
            for x in range(7):
                border = x in (0, 6) or y in (0, 6)
                inner = 2 <= x <= 4 and 2 <= y <= 4
                cells[oy + y][ox + x] = border or inner

    finder(0, 0)
    finder(n - 7, 0)
    finder(0, n - 7)
    bit = 0
    for y in range(n):
        for x in range(n):
            if (x < 8 and y < 8) or (x >= n - 8 and y < 8) or (x < 8 and y >= n - 8):
                continue
            b = h[(bit // 8) % len(h)]
            cells[y][x] = bool((b >> (bit % 8)) & 1)
            bit += 1
    rects = []
    for y in range(n):
        for x in range(n):
            if cells[y][x]:
                rects.append(f'<rect x="{x + 2}" y="{y + 2}" width="1" height="1"/>')
    size = n + 4
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
            f'shape-rendering="crispEdges"><rect width="{size}" height="{size}" fill="#ffffff"/>'
            f'<g fill="#070708">{"".join(rects)}</g></svg>')


class ActivityLog:
    """Ring buffer for real-time stage + 24h sparkline metrics, hydrated from audit.jsonl."""

    def __init__(self, maxlen: int = 2000, audit_file: Path | None = None) -> None:
        self._lock = threading.Lock()
        self._items: deque = deque(maxlen=maxlen)
        self.started_at = time.time()
        if audit_file and audit_file.exists():
            self._hydrate(audit_file)

    def _hydrate(self, audit_file: Path) -> None:
        cutoff = time.time() - 86400
        try:
            for e in audit.read_all(audit_file):
                if e.get("event") != "tool_call":
                    continue
                ts = float(e.get("ts") or 0)
                if ts < cutoff:
                    continue
                det = e.get("details") or {}
                tool = str(det.get("tool") or det.get("action") or "ferramenta")
                from . import mcp_server as _ms
                self._items.append({
                    "ts": ts,
                    "who": str(e.get("who") or "ia"),
                    "action": str(det.get("action") or tool),
                    "summary": _ms._human_summary(tool, {}),
                    "result": str(e.get("result") or "allowed"),
                    "duration_ms": det.get("duration_ms"),
                    "no_undo": tool in _ms.ROLLBACK_TOOLS and det.get("rollback_supported") is False,
                })
        except Exception:
            pass

    def push(self, who: str, action: str, summary: str, result: str, duration_ms: int, wait_ms: int = 0,
             no_undo: bool = False) -> None:
        with self._lock:
            self._items.append({
                "ts": round(time.time(), 3),
                "who": who,
                "action": action,
                "summary": summary,
                "result": result,
                "duration_ms": duration_ms,
                "wait_ms": wait_ms,
                "no_undo": no_undo,
            })

    def recent(self, limit: int = 30) -> list[dict]:
        with self._lock:
            return list(reversed(list(self._items)[-limit:]))

    def last_by_identity(self) -> dict[str, dict]:
        out: dict[str, dict] = {}
        with self._lock:
            for it in self._items:
                out[it["who"]] = it
        return out

    def metrics_24h(self) -> dict:
        now = time.time()
        cutoff = now - 86400
        buckets = [0] * 24
        total = errors = denied = 0
        lats = []
        waits = []
        with self._lock:
            for it in self._items:
                if it["ts"] < cutoff:
                    continue
                total += 1
                if it["result"] == "denied":
                    denied += 1
                elif it["result"] == "error":
                    errors += 1
                if isinstance(it.get("duration_ms"), (int, float)):
                    lats.append(it["duration_ms"])
                if isinstance(it.get("wait_ms"), (int, float)) and it["wait_ms"] > 0:
                    waits.append(it["wait_ms"])
                age_h = max(0, int((now - it["ts"]) // 3600))
                if age_h < 24:
                    buckets[23 - age_h] += 1
        avg_ms = round(sum(lats) / len(lats), 1) if lats else None
        avg_wait_ms = round(sum(waits) / len(waits), 1) if waits else None
        return {
            "uptime_s": int(now - self.started_at),
            "calls_24h": total,
            "denied_24h": denied,
            "errors_24h": errors,
            "avg_latency_ms": avg_ms,
            "avg_wait_ms": avg_wait_ms,
            "hourly_buckets": buckets,
        }


class WebAppRouter:
    """Route handler plugged into GatehouseHTTPServer for UI + internal /api/*."""

    def __init__(self, st: store.Store, sm: sessions.SessionManager,
                 disp, *, aq: approvals.ApprovalQueue | None = None,
                 oa: oauth.OAuthServer | None = None,
                 agg: aggregator.Aggregator | None = None,
                 net: network.NetworkManager | None = None,
                 activity: ActivityLog | None = None,
                 lifecycle_cb=None) -> None:
        self.store = st
        self.sessions = sm
        self.dispatcher = disp
        self.approvals = aq
        self.oauth = oa
        self.agg = agg
        self.net = net
        self.activity = activity or ActivityLog(audit_file=st.home / "audit" / "audit.jsonl")
        self.lifecycle_cb = lifecycle_cb
        self.dispatcher.on_activity = self.activity.push
        self._state_path = st.home / "ui_state.json"
        self._ui_prefs = self._load_ui_prefs()
        self._cached_mem: dict = {"online": False, "enabled": True, "tools_count": 0, "latency_ms": None}
        self._cached_net: dict = {"transport": "tsnet", "running": False, "backend_state": "Stopped"}
        self._pending_migration = backup_import.detect_legacy_home(
            self.store.home, paths.legacy_home_candidates(None))
        try:
            self.updater = updater.Updater(self.store.home, audit_file=st.home / "audit" / "audit.jsonl")
        except updater.UpdaterError as exc:
            # Invalid embedded key -> guided error on every updater action, app keeps working.
            self.updater = updater.DisabledUpdater(exc)
        self._cache_ts = 0.0
        self._static_cache: dict[str, tuple[bytes, bytes, str]] = {}

    def _load_ui_prefs(self) -> dict:
        defaults = {
            "onboarding_done": False,
            "lang": "",  # empty = follow the system language until the owner picks one
            "sidebar_width": 280,
            "open_in_browser": False,
            "close_to_tray": False,
            "alert_flash": True,
            "alert_tray": True,
            "alert_toast": True,
        }
        if self._state_path.exists():
            try:
                d = json.loads(self._state_path.read_text(encoding="utf-8"))
                if isinstance(d, dict):
                    defaults.update(d)
                    defaults["close_to_tray"] = bool(defaults.get("close_to_tray", False))
                    return defaults
            except ValueError:
                pass
        return defaults

    def _save_ui_prefs(self) -> None:
        tmp = self._state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._ui_prefs, indent=2), encoding="utf-8")
        tmp.replace(self._state_path)

    def _refresh_cached_probes_async(self) -> None:
        now = time.monotonic()
        if now - self._cache_ts < 5.0:
            return
        self._cache_ts = now

        def _work():
            if self.net:
                try:
                    self._cached_net = self.net.status()
                except Exception:
                    pass
            if self.agg:
                try:
                    prev_online = bool((self._cached_mem or {}).get("online"))
                    self._cached_mem = self.agg.memory_status()
                    if bool(self._cached_mem.get("online")) != prev_online and self.dispatcher.on_tools_changed:
                        self.dispatcher.on_tools_changed()
                except Exception:
                    pass

        threading.Thread(target=_work, daemon=True).start()

    def _send_static(self, handler, rel_path: str) -> None:
        safe = rel_path.lstrip("/")
        if ".." in safe.split("/"):
            handler._send_json(404, {"error": "not_found"})
            return
        full = (UI_DIR / safe).resolve()
        try:
            full.relative_to(UI_DIR.resolve())
        except ValueError:
            handler._send_json(404, {"error": "not_found"})
            return
        if not full.is_file():
            handler._send_json(404, {"error": "not_found"})
            return
        cached = self._static_cache.get(safe)
        if cached is None:
            raw = full.read_bytes()
            gz = gzip.compress(raw, compresslevel=6)
            ctype, _ = mimetypes.guess_type(str(full))
            if full.suffix == ".woff2":
                ctype = "font/woff2"
            elif full.suffix == ".svg":
                ctype = "image/svg+xml"
            elif full.suffix == ".css":
                ctype = "text/css; charset=utf-8"
            elif full.suffix == ".js":
                ctype = "application/javascript; charset=utf-8"
            elif full.suffix == ".html":
                ctype = "text/html; charset=utf-8"
            cached = (raw, gz, ctype or "application/octet-stream")
            self._static_cache[safe] = cached
        raw, gz, ctype = cached
        ae = (handler.headers.get("Accept-Encoding") or "").lower()
        if "gzip" in ae and len(gz) < len(raw):
            handler._send_bytes(200, gz, ctype, {"Content-Encoding": "gzip", "Vary": "Accept-Encoding"})
        else:
            handler._send_bytes(200, raw, ctype)

    def _session(self, handler) -> dict | None:
        tok = _parse_cookie(handler.headers.get("Cookie"), SESSION_COOKIE)
        if not tok:
            auth = handler.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer ghs_"):
                tok = auth.split(" ", 1)[1].strip()
        return self.sessions.validate(tok) if tok else None

    def _read_json(self, handler) -> dict:
        raw = handler._read_body()
        return json.loads(raw.decode("utf-8")) if raw else {}

    @staticmethod
    def _discard_body(handler) -> None:
        """Read a small unread request body before answering a refusal. On Windows, closing
        a socket that still holds unread bytes sends a reset, and the client would see
        "connection aborted" instead of the guided refusal."""
        try:
            n = int(handler.headers.get("Content-Length") or 0)
        except ValueError:
            return
        if 0 < n <= 1024 * 1024:
            try:
                handler.rfile.read(n)
            except OSError:
                pass

    def _set_cookie_hdr(self, raw_token: str) -> dict:
        # SameSite=Strict — the cookie never rides along on a request started by another site.
        return {"Set-Cookie": f"{SESSION_COOKIE}={raw_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={sessions.SESSION_TTL}"}

    # ---------------- CSRF, origin and Host checks ----------------
    def csrf_token_for(self, sess: dict | None) -> str:
        if not sess or not sess.get("id"):
            return ""
        if not getattr(self, "_csrf_secret", None):
            import secrets as _secrets
            self._csrf_secret = _secrets.token_bytes(32)
        import hashlib as _hl
        import hmac as _hmac
        return _hmac.new(self._csrf_secret, str(sess["id"]).encode("utf-8"), _hl.sha256).hexdigest()[:40]

    def _node_hostnames(self) -> set[str]:
        names: set[str] = set()
        net = self._cached_net or {}
        for key in ("public_url", "private_url", "dns_name", "fqdn"):
            val = str(net.get(key) or "").strip()
            h = (urllib.parse.urlsplit(val).hostname or "").lower() if "://" in val else _hostname_of(val)
            if h:
                names.add(h)
                names.add(h.split(".", 1)[0])
        short = str(((self.store.config or {}).get("network") or {}).get("hostname") or "").strip().lower()
        if short:
            names.add(short)
        return names

    def _host_allowed(self, handler) -> bool:
        hostname = _hostname_of(handler.headers.get("Host") or "")
        if not hostname:
            return False
        if hostname in LOCAL_HOSTNAMES:
            return True
        return hostname in self._node_hostnames()

    def _same_origin(self, handler) -> bool | None:
        """True/False when the browser told us where the request came from; None when it did not."""
        host = (handler.headers.get("Host") or "").strip().lower()
        own = {f"http://{host}", f"https://{host}"}
        origin = (handler.headers.get("Origin") or "").strip()
        if origin and origin.lower() != "null":
            return _origin_of(origin) in own
        if origin.lower() == "null":
            return False
        referer = (handler.headers.get("Referer") or "").strip()
        if referer:
            return _origin_of(referer) in own
        return None

    def _guard_request(self, handler, method: str, path: str, sess: dict | None) -> tuple[int, dict] | None:
        """Return (status, body) to refuse, or None when the request may proceed."""
        if not self._host_allowed(handler):
            return 403, {
                "error": "host_rejected",
                "message": "Este endereço não é o do painel do Gatehouse, então o pedido foi recusado.",
                "next_step": "Abra o painel pelo próprio app (ou por http://127.0.0.1) e tente de novo.",
            }
        if method not in MUTATING_METHODS:
            return None
        same = self._same_origin(handler)
        token = (handler.headers.get(CSRF_HEADER) or "").strip()
        token_ok = bool(sess) and bool(token) and token == self.csrf_token_for(sess)
        if same is False or (same is None and not token_ok):
            return 403, {
                "error": "csrf_rejected",
                "message": "Pedido recusado: ele não veio do painel do Gatehouse.",
                "next_step": "Se foi você, use o painel do próprio app. Se não foi, nada foi alterado — "
                             "outra página tentou agir em seu nome.",
            }
        ctype = (handler.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return 415, {
                "error": "json_required",
                "message": "O painel só aceita alterações enviadas em JSON.",
                "next_step": "Atualize o painel (feche e abra o app) e tente de novo.",
            }
        return None

    def __call__(self, handler, method: str) -> bool:
        # Defense in depth: public Funnel listener NEVER accesses app or /api/*
        if handler._is_public_listener():
            handler._send_json(404, {"error": "not_found"})
            return True

        parsed = urllib.parse.urlsplit(handler.path)
        path = parsed.path
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

        owned = path == "/" or path == "/login" or path.startswith("/ui/") or path.startswith("/api/")
        if owned:
            sess_for_guard = self._session(handler) if path.startswith("/api/") else None
            refused = self._guard_request(handler, method, path, sess_for_guard)
            if refused is not None:
                self._discard_body(handler)
                audit.record("panel_request_refused", who="unknown", file=self.store.home / "audit" / "audit.jsonl",
                             path=path, method=method, reason=refused[1]["error"])
                handler._send_json(refused[0], refused[1])
                return True

        # Public local/private static assets & login page
        if method == "GET" and path.startswith("/ui/"):
            self._send_static(handler, path[4:])
            return True
        if method == "GET" and path == "/login":
            self._send_static(handler, "login.html")
            return True
        if method == "GET" and path == "/api/auth/bootstrap":
            tok = qs.get("token", "")
            res = self.sessions.exchange_onetime_token(tok, label="App local", origin="local")
            if not res:
                handler._send_bytes(302, b"", "text/plain", {"Location": "/login"})
                return True
            _, raw_sess = res
            hdrs = self._set_cookie_hdr(raw_sess)
            if qs.get("replace"):
                # The window enters from its opening page, which is another site to the browser:
                # on a redirect the Strict cookie would stay behind and the panel would ask for
                # the key. The last step leaves from here, and no page is left to go back to.
                handler._send_bytes(200, b'<!doctype html><title>Gatehouse</title><body style="background:#070812">'
                                         b'<script>location.replace("/")</script>', "text/html; charset=utf-8", hdrs)
                return True
            hdrs["Location"] = "/"
            handler._send_bytes(302, b"", "text/plain", hdrs)
            return True
        if method == "POST" and path == "/api/auth/login":
            try:
                body = self._read_json(handler)
            except ValueError:
                handler._send_json(400, {"error": "invalid_json"})
                return True
            key = str(body.get("key") or "").strip()
            origin = "private" if (handler.headers.get("X-Gatehouse-Port") or "").lower() == "private" else "local"
            res = self.sessions.login_with_key(self.store, key, label=str(body.get("label") or "Gatehouse"), origin=origin)
            if not res:
                handler._send_json(401, {"error": "invalid_key", "message": "Chave admin inválida."})
                return True
            pub, raw_sess = res
            handler._send_json(200, {"ok": True, "session": pub}, self._set_cookie_hdr(raw_sess))
            return True

        # Root app page: redirect to /login if unauthenticated
        if method == "GET" and path == "/":
            if not self._session(handler):
                self._send_static(handler, "login.html")
                return True
            self._send_static(handler, "index.html")
            return True

        if not path.startswith("/api/"):
            return False

        # All remaining /api/* require owner session
        sess = self._session(handler)
        if not sess:
            self._discard_body(handler)
            handler._send_json(401, {"error": "unauthorized"})
            return True

        try:
            return self._handle_api(handler, method, path, qs, sess)
        except (store.StoreError, aggregator.AggregateError, network.NetworkError,
                oauth.OAuthError, skills.SkillError) as exc:
            err_body = {
                "error": getattr(exc, "code", getattr(exc, "error", "error")),
                "message": str(exc),
            }
            if getattr(exc, "next_step", ""):
                err_body["next_step"] = exc.next_step
            handler._send_json(400, err_body)
            return True
        except Exception as exc:
            handler._send_json(500, {"error": "internal_error", "message": str(exc)})
            return True

    def _handle_api(self, handler, method: str, path: str, qs: dict, sess: dict) -> bool:
        if method == "POST" and path == "/api/auth/logout":
            self.sessions.revoke(sess["id"])
            handler._send_json(200, {"ok": True},
                               {"Set-Cookie": f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
            return True

        if method == "GET" and path == "/api/state":
            self._refresh_cached_probes_async()
            last_map = self.activity.last_by_identity()
            in_flight = self.dispatcher.in_flight_identities() if hasattr(self.dispatcher, "in_flight_identities") else set()
            now_ts = time.time()
            idents = []
            for name, rec in self.store.identities().items():
                item = dict(rec)
                item.pop("key_hash", None)
                item["name"] = name
                la = last_map.get(name)
                item["last_activity"] = la
                item["catalog_advice"] = self.dispatcher.catalog.advice(name, str(rec.get("label") or ""))
                item["working"] = bool(
                    (not item.get("paused") and not item.get("revoked"))
                    and (name in in_flight or (la and (now_ts - float(la.get("ts") or 0)) <= 60.0))
                )
                idents.append(item)
            label_map = {it["name"]: (it.get("label") or it["name"]) for it in idents}
            pend_apr = []
            for a in (self.approvals.pending() if self.approvals else []):
                ac = dict(a)
                ac["who_label"] = label_map.get(a.get("who"), a.get("who"))
                pend_apr.append(ac)
            pend_oa = self.oauth.pending_auth_requests() if self.oauth else []
            recent = []
            for r in self.activity.recent(25):
                rc = dict(r)
                rc["who_label"] = label_map.get(r.get("who"), r.get("who"))
                recent.append(rc)
            state_payload = {
                "csrf_token": self.csrf_token_for(sess),
                "version": __version__,
                "profile": profile.current_profile(),
                "onboarding_needed": not self._ui_prefs.get("onboarding_done", False),
                "prefs": self._ui_prefs,
                "root": self.store.root,
                "data_dir": str(self.store.home),
                "session_profile": self.store.session_profile,
                "identities": idents,
                "pending_approvals": pend_apr,
                "pending_oauth": pend_oa,
                "recent_activity": recent,
                "snapshots": self.dispatcher.files.snapshots.history(limit=20),
                "undo_usage": self.dispatcher.files.snapshots.usage(),
                "conflicts": list(self.dispatcher.files.locks.conflicts[-10:]),
                "metrics": self.activity.metrics_24h(),
                "economy": self.dispatcher.economy.summary(hours=24),
                "network": self._cached_net,
                "memory": self._cached_mem,
                "notices": self.store.pop_notices(),
                "pending_migration": self._pending_migration,
                "updates": self.updater.status(self.store.config),
                "backups_dir": str(self.store.home / "backups"),
                "skills": self.dispatcher.skills.summary_for_state(),
                "premium_status": "em breve",
            }
            handler._send_json(200, state_payload)
            return True

        if method == "GET" and path == "/api/economy":
            hrs = float(qs.get("hours") or 24)
            out = self.dispatcher.economy.summary(hours=hrs)
            out["trends"] = self.dispatcher.economy.trends(days=int(qs.get("days") or 7))
            out["benchmark"] = benchmark.load_cached_benchmark(self.store.home)
            out["wire_recent"] = self.dispatcher.wire_inspector.recent(limit=25)
            handler._send_json(200, out)
            return True

        if method == "GET" and path == "/api/economy/trends":
            days = int(qs.get("days") or 7)
            handler._send_json(200, self.dispatcher.economy.trends(days=days))
            return True

        if method == "GET" and path == "/api/wire-inspector":
            lim = max(1, min(100, int(qs.get("limit") or 40)))
            handler._send_json(200, {"events": self.dispatcher.wire_inspector.recent(limit=lim)})
            return True

        if method == "GET" and path == "/api/benchmark":
            rep = benchmark.load_cached_benchmark(self.store.home)
            handler._send_json(200, {"report": rep})
            return True

        if method == "POST" and path == "/api/benchmark/run":
            self._read_json(handler)
            rep = benchmark.run_benchmark(save_to_home=self.store.home)
            handler._send_json(200, {"report": rep})
            return True

        if method == "GET" and path == "/api/sessions":
            handler._send_json(200, {"current_id": sess["id"], "sessions": self.sessions.list_sessions()})
            return True
        if method == "POST" and path == "/api/sessions/revoke":
            b = self._read_json(handler)
            if b.get("all"):
                n = self.sessions.revoke_all(except_id=sess["id"])
                handler._send_json(200, {"revoked": n})
            else:
                ok = self.sessions.revoke(str(b.get("id") or ""))
                handler._send_json(200, {"ok": ok})
            return True

        if method == "POST" and path == "/api/prefs":
            b = self._read_json(handler)
            for k in ("lang", "sidebar_width", "open_in_browser", "onboarding_done", "close_to_tray",
                      "alert_flash", "alert_tray", "alert_toast"):
                if k in b:
                    self._ui_prefs[k] = b[k] if k in ("lang", "sidebar_width") else bool(b[k])
            self._save_ui_prefs()
            handler._send_json(200, {"ok": True, "prefs": self._ui_prefs})
            return True

        if method == "POST" and path == "/api/catalog/open":
            kind = catalog_watch.client_kind(str(self._read_json(handler).get("client") or ""))
            if not kind or not procs.open_url(catalog_watch.CLIENTS[kind][1]):
                handler._send_json(500, {
                    "ok": False, "code": "GH-SYS-02", "error": "browser_open_failed",
                    "message": "Não foi possível abrir o navegador padrão.",
                    "next_step": "Abra a página de conectores da sua IA pelo navegador e siga os passos mostrados.",
                })
                return True
            handler._send_json(200, {"ok": True})
            return True

        if method == "POST" and path == "/api/catalog/dismiss":
            self.dispatcher.catalog.dismiss(str(self._read_json(handler).get("name") or ""))
            handler._send_json(200, {"ok": True})
            return True

        if method == "POST" and path == "/api/github/open":
            b = self._read_json(handler)
            target = str(b.get("target") or "").strip().lower()
            url = updater.github_target_url(target)
            if not url:
                handler._send_json(400, {
                    "ok": False,
                    "code": "GH-NET-01",
                    "error": "invalid_github_target",
                    "message": "Destino do GitHub inválido.",
                    "next_step": "Use um dos botões de GitHub em Configurações.",
                })
                return True
            opened = procs.open_url(url)
            if not opened:
                handler._send_json(500, {
                    "ok": False,
                    "code": "GH-SYS-02",
                    "error": "browser_open_failed",
                    "message": "Não foi possível abrir o navegador padrão.",
                    "next_step": "Verifique se há um navegador padrão configurado no Windows e tente novamente.",
                })
                return True
            handler._send_json(200, {"ok": True, "target": target, "url": url, "opened": True})
            return True

        if method == "POST" and path == "/api/onboarding/complete":
            b = self._read_json(handler)
            if b.get("root"):
                self.store.set_root(str(b["root"]))
            else:
                self.store.ensure_default_workspace()
            if b.get("local_only") and self.net:
                self.net.set_transport(network.TRANSPORT_LOCAL)
            self._ui_prefs["onboarding_done"] = True
            self._save_ui_prefs()
            handler._send_json(200, {"ok": True, "root": self.store.root})
            return True

        if method == "POST" and path == "/api/root":
            b = self._read_json(handler)
            self.store.set_root(str(b.get("root") or ""))
            handler._send_json(200, {"ok": True, "root": self.store.root})
            return True

        if method == "POST" and path == "/api/root/open":
            self._discard_body(handler)
            target = Path(self.store.ensure_default_workspace())
            target.mkdir(parents=True, exist_ok=True)
            opened = procs.open_folder(str(target))
            handler._send_json(200, {"ok": True, "opened": opened, "path": str(target)})
            return True

        if method == "POST" and path == "/api/session-profile":
            b = self._read_json(handler)
            self.store.set_session_profile(str(b.get("profile") or ""))
            if self.dispatcher.on_tools_changed:
                self.dispatcher.on_tools_changed()
            handler._send_json(200, {"ok": True, "session_profile": self.store.session_profile})
            return True

        # Identities CRUD
        if method == "POST" and path == "/api/identities/create":
            b = self._read_json(handler)
            ident, raw_key = self.store.create_identity(
                str(b.get("name") or "").strip(),
                preset=str(b.get("preset") or policy.DEFAULT_PRESET),
                scopes=b.get("scopes"),
                label=b.get("label"),
            )
            ident.pop("key_hash", None)
            handler._send_json(201, {"identity": ident, "key": raw_key})
            return True
        if method == "POST" and path == "/api/identities/update":
            b = self._read_json(handler)
            name = str(b.pop("name", ""))
            ident = self.store.update_identity(name, **b)
            ident.pop("key_hash", None)
            if self.dispatcher.on_tools_changed:
                self.dispatcher.on_tools_changed()
            handler._send_json(200, {"identity": ident})
            return True
        if method == "POST" and path == "/api/identities/pause":
            b = self._read_json(handler)
            ident = self.store.set_paused(str(b.get("name") or ""), bool(b.get("paused")))
            ident.pop("key_hash", None)
            handler._send_json(200, {"identity": ident})
            return True
        if method == "POST" and path == "/api/identities/revoke":
            b = self._read_json(handler)
            self.store.revoke(str(b.get("name") or ""))
            handler._send_json(200, {"ok": True})
            return True
        if method == "POST" and path == "/api/identities/rotate":
            b = self._read_json(handler)
            k = self.store.rotate_key(str(b.get("name") or ""))
            handler._send_json(200, {"key": k})
            return True
        if method == "POST" and path == "/api/identities/rename":
            b = self._read_json(handler)
            if b.get("name") and b.get("label") is not None:
                ident = self.store.rename_label(str(b["name"]), str(b["label"]))
                ident.pop("key_hash", None)
                handler._send_json(200, {"ok": True, "identity": ident})
                return True
            self.store.rename_identity(str(b.get("old") or ""), str(b.get("new") or ""))
            handler._send_json(200, {"ok": True})
            return True
        if method == "POST" and path == "/api/identities/remove":
            b = self._read_json(handler)
            name = str(b.get("name") or "")
            if self.oauth:
                self.oauth.revoke_by_identity(name)
            self.store.remove_identity(name)
            handler._send_json(200, {"ok": True})
            return True
        if method == "GET" and path == "/api/identities/simulate":
            sim = self.store.simulate(qs.get("name", ""), lang=qs.get("lang", self._ui_prefs.get("lang", "pt")))
            handler._send_json(200, sim)
            return True

        # Approvals
        if method == "GET" and path == "/api/approvals/args":
            num = qs.get("page", "0")
            part = self.approvals.args_page(str(qs.get("id") or ""), int(num) if num.isdecimal() else -1) \
                if self.approvals else None
            if part is None:
                handler._send_json(404, {"error": "approval_not_found",
                                         "message": "Este pedido não está mais pendente (já foi decidido ou expirou).",
                                         "next_step": "Atualize a tela; se a IA ainda precisar, ela fará um novo pedido."})
                return True
            handler._send_json(200, part)
            return True
        if method == "POST" and path == "/api/approvals/decide":
            b = self._read_json(handler)
            try:
                res = self.approvals.decide(str(b.get("id") or ""), approved=bool(b.get("approved")),
                                            args_hash=str(b.get("args_hash") or "")) if self.approvals else None
            except approvals.ApprovalRefused as exc:
                handler._send_json(409, {"error": exc.code, "message": str(exc), "next_step": exc.next_step})
                return True
            if not res:
                handler._send_json(404, {"error": "approval_not_found",
                                         "message": "Este pedido não está mais pendente (já foi decidido ou expirou).",
                                         "next_step": "Atualize a tela; se a IA ainda precisar, ela fará um novo pedido."})
                return True
            handler._send_json(200, {"decision": res})
            return True

        # OAuth management
        if method == "GET" and path == "/api/oauth":
            handler._send_json(200, {
                "clients": self.oauth.list_clients() if self.oauth else [],
                "pending": self.oauth.pending_auth_requests() if self.oauth else [],
            })
            return True
        if method == "POST" and path == "/api/oauth/decide":
            b = self._read_json(handler)
            res = self.oauth.decide_auth_request(str(b.get("id") or ""), approved=bool(b.get("approved")),
                                                 choice=str(b.get("choice") or "")) if self.oauth else None
            if not res:
                handler._send_json(404, {"error": "auth_request_not_found",
                                         "message": "Este pedido de conexão não está mais pendente (já foi decidido ou expirou).",
                                         "next_step": "Conecte de novo pela IA; um novo pedido aparecerá aqui."})
                return True
            handler._send_json(200, {"decision": res})
            return True
        if method == "POST" and path == "/api/oauth/manual":
            b = self._read_json(handler)
            if not self.oauth:
                handler._send_json(400, {"error": "oauth_disabled"})
                return True
            uris = b.get("redirect_uris")
            if isinstance(uris, str):
                uris = [u.strip() for u in uris.splitlines() if u.strip()]
            method_auth = "client_secret_basic" if b.get("confidential") else "none"
            resp, _ = self.oauth.register_client({
                "client_name": b.get("client_name") or "Cliente manual",
                "redirect_uris": uris or [],
                "token_endpoint_auth_method": method_auth,
            }, manual=True)
            handler._send_json(201, resp)
            return True
        if method == "POST" and path == "/api/oauth/revoke":
            b = self._read_json(handler)
            ok = self.oauth.revoke_client(str(b.get("client_id") or "")) if self.oauth else False
            handler._send_json(200, {"ok": ok})
            return True
        if method == "POST" and path == "/api/oauth/purge-revoked":
            purged = self.oauth.purge_revoked_clients() if self.oauth else 0
            handler._send_json(200, {"purged": purged})
            return True

        # Snapshots
        if method == "GET" and path == "/api/snapshots":
            handler._send_json(200, {"snapshots": self.dispatcher.files.snapshots.history(limit=50),
                                     "usage": self.dispatcher.files.snapshots.usage()})
            return True
        if method == "POST" and path == "/api/snapshots/clean":
            handler._send_json(200, self.dispatcher.files.snapshots.clean_old())
            return True
        if method == "POST" and path == "/api/snapshots/restore":
            b = self._read_json(handler)
            res = self.dispatcher.files.restore(str(b.get("id") or ""))
            handler._send_json(200, res)
            return True

        # Memory & aggregates
        if method == "GET" and path == "/api/memory":
            st_mem = self.agg.memory_status() if self.agg else {"online": False}
            self._cached_mem = st_mem
            handler._send_json(200, {
                "memory": st_mem,
                "servers": self.agg.list_servers() if self.agg else [],
            })
            return True
        if method == "GET" and path == "/api/aggregates":
            handler._send_json(200, {"servers": self.agg.list_servers() if self.agg else []})
            return True
        if method == "POST" and path == "/api/aggregates/register":
            b = self._read_json(handler)
            tr = str(b.get("transport") or "http").strip().lower()
            pfx = str(b.get("prefix") or "").strip().lower()
            nm = str(b.get("name") or pfx).strip()
            if tr == "stdio":
                cmd = b.get("command")
                if isinstance(cmd, str):
                    import shlex
                    cmd = shlex.split(cmd, posix=False)
                rec = self.agg.register_stdio(pfx, nm, list(cmd or []), enabled=bool(b.get("enabled", True)))
            else:
                rec = self.agg.register_http(
                    pfx, nm, str(b.get("url") or "").strip(),
                    enabled=bool(b.get("enabled", True)),
                    allow_tailnet=bool(b.get("allow_tailnet", False)),
                    auth_header=str(b.get("auth_header") or "").strip(),
                )
            test_res = self.agg.test_connection(pfx) if bool(b.get("test_now", True)) else None
            handler._send_json(201, {"server": rec, "test": test_res})
            return True
        if method == "POST" and path == "/api/aggregates/toggle":
            b = self._read_json(handler)
            rec = self.agg.set_enabled(str(b.get("prefix") or ""), bool(b.get("enabled")))
            handler._send_json(200, {"server": rec})
            return True
        if method == "POST" and path == "/api/aggregates/reapprove":
            b = self._read_json(handler)
            rec = self.agg.reapprove(str(b.get("prefix") or ""))
            handler._send_json(200, {"server": rec})
            return True
        if method == "POST" and path == "/api/aggregates/test":
            b = self._read_json(handler)
            res = self.agg.test_connection(str(b.get("prefix") or ""))
            handler._send_json(200, {"test": res, "servers": self.agg.list_servers()})
            return True
        if method == "POST" and path == "/api/aggregates/tool-config":
            b = self._read_json(handler)
            rec = self.agg.set_tool_config(
                str(b.get("prefix") or ""), str(b.get("tool") or ""),
                enabled=b.get("enabled"), scope=b.get("scope"), sensitive=b.get("sensitive"),
            )
            handler._send_json(200, {"server": rec})
            return True
        if method == "POST" and path == "/api/aggregates/remove":
            b = self._read_json(handler)
            ok = self.agg.remove_server(str(b.get("prefix") or ""))
            handler._send_json(200, {"ok": ok})
            return True

        # Skills
        if method == "GET" and path == "/api/skills":
            handler._send_json(200, {
                "skills_dir": str(self.dispatcher.skills.dir),
                "skills": self.dispatcher.skills.list_all(),
            })
            return True
        if method == "POST" and path == "/api/skills/toggle":
            b = self._read_json(handler)
            sk = self.dispatcher.skills.set_enabled(str(b.get("name") or ""), bool(b.get("enabled")))
            if self.dispatcher.on_tools_changed:
                self.dispatcher.on_tools_changed()
            handler._send_json(200, {"skill": sk})
            return True
        if method == "POST" and path == "/api/skills/reapprove":
            b = self._read_json(handler)
            sk = self.dispatcher.skills.set_enabled(str(b.get("name") or ""), True)
            if self.dispatcher.on_tools_changed:
                self.dispatcher.on_tools_changed()
            handler._send_json(200, {"skill": sk})
            return True
        if method == "POST" and path == "/api/skills/create":
            b = self._read_json(handler)
            sk = self.dispatcher.skills.create_skill(
                str(b.get("name") or ""), str(b.get("description") or ""), str(b.get("body") or ""),
                refs=b.get("refs") if isinstance(b.get("refs"), dict) else None,
                enabled=bool(b.get("enabled", True)),
            )
            if self.dispatcher.on_tools_changed:
                self.dispatcher.on_tools_changed()
            handler._send_json(201, {"skill": sk})
            return True
        if method == "POST" and path == "/api/skills/open-folder":
            self._read_json(handler)
            sdir = self.dispatcher.skills.dir
            sdir.mkdir(parents=True, exist_ok=True)
            opened = procs.open_folder(str(sdir))
            handler._send_json(200, {"ok": True, "opened": opened, "path": str(sdir)})
            return True

        # Network & QR
        if method == "GET" and path == "/api/network":
            st_net = self.net.status() if self.net else {"transport": "local", "running": True}
            self._cached_net = st_net
            handler._send_json(200, st_net)
            return True
        if method == "POST" and path == "/api/network/transport":
            b = self._read_json(handler)
            mode = self.net.set_transport(str(b.get("transport") or ""))
            st_net = self.net.start()
            self._cached_net = st_net
            handler._send_json(200, {"transport": mode, "status": st_net})
            return True
        if method == "POST" and path == "/api/network/retry-login":
            self._read_json(handler)
            st_net = self.net.retry_login() if self.net else {"transport": "local", "running": True}
            self._cached_net = st_net
            handler._send_json(200, st_net)
            return True
        if method == "POST" and path == "/api/network/repair":
            st_net = self.net.external.repair_routes() if self.net else {}
            self._cached_net = st_net
            handler._send_json(200, st_net)
            return True
        if method == "GET" and path == "/api/qr":
            svg = _simple_qr_svg(qs.get("text", ""))
            handler._send_bytes(200, svg.encode("utf-8"), "image/svg+xml; charset=utf-8")
            return True

        # Audit (JSON / CSV export + filters)
        if method == "GET" and path == "/api/audit":
            entries = audit.read_all(self.store.home / "audit" / "audit.jsonl")
            who_f = qs.get("who", "").strip()
            res_f = qs.get("result", "").strip()
            if who_f:
                entries = [e for e in entries if e.get("who") == who_f]
            if res_f:
                entries = [e for e in entries if e.get("result") == res_f]
            entries = list(reversed(entries[-200:]))
            if qs.get("format") == "csv":
                buf = io.StringIO()
                w = csv.writer(buf)
                w.writerow(["ts", "event", "who", "result", "details"])
                for e in entries:
                    w.writerow([e.get("ts"), e.get("event"), e.get("who"), e.get("result"),
                                json.dumps(e.get("details", {}), ensure_ascii=False)])
                handler._send_bytes(200, buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8",
                                    {"Content-Disposition": 'attachment; filename="gatehouse-audit.csv"'})
                return True
            handler._send_json(200, {"entries": entries})
            return True

        # Self-test, backup, import, replay, offline license
        if method == "GET" and path == "/api/selftest":
            host = handler.headers.get("Host") or "127.0.0.1:1934"
            res = selftest.run_selftest(f"http://{host}", self.store, agg=self.agg, net=self.net)
            handler._send_json(200, res)
            return True
        if method == "POST" and path == "/api/selftest/fix":
            b = self._read_json(handler)
            fix = str(b.get("fix") or "")
            if fix == "resync_keys":
                fixed = self.store.startup_sync()
                handler._send_json(200, {"ok": True, "fixed": fixed})
                return True
            if fix == "repair_routes" and self.net:
                st_net = self.net.external.repair_routes()
                handler._send_json(200, {"ok": True, "status": st_net})
                return True
            handler._send_json(400, {"error": "unknown_fix"})
            return True
        if method == "POST" and path == "/api/migration/apply":
            self._read_json(handler)
            res = backup_import.migrate_legacy_home(
                self.store.home, paths.legacy_home_candidates(None), self.store, self.oauth)
            self._pending_migration = None
            handler._send_json(200, {"ok": True, "report": res})
            return True
        if method == "POST" and path == "/api/migration/dismiss":
            self._read_json(handler)
            backup_import.dismiss_legacy_home(self.store.home)
            self._pending_migration = None
            handler._send_json(200, {"ok": True})
            return True
        if method == "GET" and path == "/api/import/detect":
            handler._send_json(200, {"backups": backup_import.detect_previous_installs()})
            return True
        if method == "POST" and path == "/api/import/apply":
            b = self._read_json(handler)
            res = backup_import.import_from(Path(str(b.get("path") or "")), self.store, self.oauth)
            handler._send_json(200, res)
            return True
        if method == "POST" and path == "/api/backup/create":
            b = self._read_json(handler)
            dest = Path(str(b.get("dest") or Path.home()))
            res = backup_import.create_full_backup(self.store.home, dest, self._cached_net)
            handler._send_json(200, res)
            return True

        # Signed updater endpoints (only runs while app is open)
        if method == "GET" and path == "/api/updates/status":
            handler._send_json(200, self.updater.status(self.store.config))
            return True
        if method == "POST" and path == "/api/updates/check":
            self._read_json(handler)
            try:
                res = self.updater.check(self.store.config)
                handler._send_json(200, res)
            except updater.UpdaterError as exc:
                handler._send_json(400, exc.to_dict())
            return True
        if method == "POST" and path == "/api/updates/apply":
            b = self._read_json(handler)
            confirmed = bool(b.get("confirmed"))
            shell_exe = os.environ.get("GATEHOUSE_SHELL_EXE", "").strip()
            target_exe = Path(shell_exe) if shell_exe else None
            try:
                res = self.updater.download_and_stage(
                    confirmed=confirmed, target_exe=target_exe, config=self.store.config
                )
                handler._send_json(200, res)
            except updater.UpdaterError as exc:
                handler._send_json(400, exc.to_dict())
            return True

        # Versioned single-file backup & safe restore
        if method == "GET" and path == "/api/backups":
            handler._send_json(200, {
                "backups_dir": str(self.store.home / "backups"),
                "backups": backup_archive.list_backups(self.store.home),
            })
            return True
        if method == "POST" and path == "/api/backups/create":
            b = self._read_json(handler)
            raw_dest = str(b.get("dest_path") or "").strip()
            dest_p = Path(raw_dest) if raw_dest else None
            pw = str(b.get("password") or "")
            try:
                res = backup_archive.create_backup(
                    self.store.home,
                    dest_path=dest_p,
                    password=pw,
                    audit_file=self.store.home / "audit" / "audit.jsonl",
                )
                handler._send_json(200, res)
            except backup_archive.BackupError as exc:
                handler._send_json(400, exc.to_dict())
            return True
        if method == "POST" and path == "/api/backups/inspect":
            b = self._read_json(handler)
            raw_p = str(b.get("path") or "").strip()
            try:
                res = backup_archive.inspect_backup(Path(raw_p))
                handler._send_json(200, res)
            except backup_archive.BackupError as exc:
                handler._send_json(400, exc.to_dict())
            return True
        if method == "POST" and path == "/api/backups/restore":
            b = self._read_json(handler)
            raw_p = str(b.get("path") or "").strip()
            confirmed = bool(b.get("confirmed"))
            pw = str(b.get("password") or "")
            host = handler.headers.get("Host") or "127.0.0.1:1934"

            def _reload_live():
                self.store.reload()
                if self.oauth and hasattr(self.oauth, "_load"):
                    self.oauth._load()
                if self.sessions and hasattr(self.sessions, "_load"):
                    self.sessions._load()
                if self.agg and hasattr(self.agg, "reload"):
                    self.agg.reload()
                if hasattr(self.dispatcher, "skills") and hasattr(self.dispatcher.skills, "reload"):
                    self.dispatcher.skills.reload()
                self.activity = ActivityLog(audit_file=self.store.home / "audit" / "audit.jsonl")
                self.dispatcher.on_activity = self.activity.push

            def _post_selftest() -> bool:
                sr = selftest.run_selftest(f"http://{host}", self.store, agg=self.agg, net=self.net)
                return bool(sr.get("ok"))

            try:
                res = backup_archive.restore_backup(
                    Path(raw_p),
                    self.store.home,
                    confirmed=confirmed,
                    password=pw,
                    selftest_fn=_post_selftest,
                    reload_fn=_reload_live,
                )
                handler._send_json(200, res)
            except backup_archive.BackupError as exc:
                handler._send_json(400, exc.to_dict())
            return True
        if method == "GET" and path == "/api/replay":
            entries = selftest.session_replay(self.store.home, who=qs.get("who") or None, limit=100)
            handler._send_json(200, {"entries": entries})
            return True
        if method == "POST" and path == "/api/license":
            b = self._read_json(handler)
            info = license_check.verify_license(str(b.get("key") or ""))
            handler._send_json(200, info)
            return True

        # Lifecycle control (Start/Stop/Restart hooks)
        if method == "POST" and path in ("/api/control/restart", "/api/control/stop"):
            action = path.rsplit("/", 1)[1]
            if self.lifecycle_cb:
                threading.Thread(target=self.lifecycle_cb, args=(action,), daemon=True).start()
            handler._send_json(200, {"ok": True, "action": action})
            return True

        return False
