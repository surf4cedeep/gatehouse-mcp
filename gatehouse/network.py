"""Network transport manager: embedded tsnet sidecar (default) + external Tailscale.

Rules (spec 3 & 4.9):
  * Embedded tsnet ('tsnet') is the explicit default, persisted on first run.
  * Sidecar binary SHA256 is verified before execution; launched strictly via
    procs.spawn_hidden (lives inside the app's kill-on-close Job Object).
  * Real LocalAPI status: auth URL, FQDN, suffix explanation, HTTPS/Funnel
    checks with copyable nodeAttrs snippet, key expiry warning.
  * External Tailscale transport (optional alternative): manages ALL Funnel
    routes together, detects partial state and repairs in 1 click.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import audit, procs, store

TRANSPORT_TSNET = "tsnet"
TRANSPORT_EXTERNAL = "external"
TRANSPORT_LOCAL = "local"
VALID_TRANSPORTS = (TRANSPORT_TSNET, TRANSPORT_EXTERNAL, TRANSPORT_LOCAL)

EXTERNAL_FUNNEL_PATHS = (
    "/mcp",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-authorization-server",
    "/oauth",
)

NODE_ATTRS_SNIPPET = json.dumps({
    "nodeAttrs": [
        {"target": ["autogroup:member"], "attr": ["funnel"]}
    ]
}, indent=2)

TAILSCALE_ADMIN_DNS = "https://login.tailscale.com/admin/dns"
TAILSCALE_ADMIN_ACLS = "https://login.tailscale.com/admin/acls/file"


class NetworkError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_and_stage_sidecar(src: Path, dst: Path, expected_sha256: str | None = None) -> Path:
    """Verify SHA256 of the Go sidecar binary before copying/staging it."""
    if not src.exists():
        raise NetworkError("sidecar_missing", "Binário de rede (gatehouse-net.exe) não encontrado.")
    actual = sha256_file(src)
    if expected_sha256 and actual != expected_sha256.lower().strip():
        raise NetworkError("sidecar_hash_mismatch",
                           "Verificação de integridade (SHA256) do binário de rede falhou.")
    if src.resolve() != dst.resolve():
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.exists() or sha256_file(dst) != actual:
            tmp = dst.with_suffix(".tmp")
            shutil.copy2(src, tmp)
            os.replace(tmp, dst)
    return dst


def enrich_tsnet_status(raw: dict) -> dict:
    """Turn raw Go LocalAPI status into actionable UI state + guided steps."""
    st = dict(raw or {})
    state = st.get("backend_state") or "Stopped"
    fqdn = st.get("fqdn") or ""
    wanted = st.get("hostname_wanted") or "gatehouse"
    actual = st.get("hostname_actual") or ""
    has_suffix = bool(st.get("has_suffix")) or (bool(actual) and actual != wanted)
    https_ok = bool(st.get("https_enabled"))
    funnel_ok = bool(st.get("funnel_enabled"))
    funnel_active = bool(st.get("funnel_active"))

    steps = []
    if state == "NeedsLogin" and st.get("auth_url"):
        steps.append({
            "id": "login",
            "title": "Entrar na sua rede Tailscale",
            "action_url": st["auth_url"],
            "done": False,
        })
    if state == "Running" and not https_ok:
        steps.append({
            "id": "https",
            "title": "Ativar certificados HTTPS na tailnet",
            "action_url": TAILSCALE_ADMIN_DNS,
            "done": False,
        })
    if state == "Running" and not funnel_ok:
        steps.append({
            "id": "funnel",
            "title": "Ativar atributo funnel nas ACLs",
            "action_url": TAILSCALE_ADMIN_ACLS,
            "snippet": NODE_ATTRS_SNIPPET,
            "done": False,
        })

    expiry_warning = None
    key_exp = st.get("key_expiry") or ""
    if key_exp:
        try:
            dt = datetime.fromisoformat(key_exp.replace("Z", "+00:00"))
            days = (dt - datetime.now(timezone.utc)).days
            if days <= 14:
                expiry_warning = f"A chave deste nó expira em {max(0, days)} dia(s)."
        except ValueError:
            pass

    suffix_note = None
    if has_suffix and actual:
        suffix_note = f"O nome '{wanted}' já estava em uso na sua rede, então este nó ficou como '{actual}'."

    explanations = {
        "Starting": "Conectando sua rede… aguardando seu login.",
        "NoState": "Conectando sua rede… aguardando seu login.",
        "NeedsLogin": "Conectando sua rede… aguardando seu login na conta Tailscale.",
        "Running": "Conectado e pronto para suas IAs web." if (https_ok and funnel_ok)
                   else "Nó conectado, mas ainda faltam passos de HTTPS/Funnel abaixo.",
        "Stopped": "A rede está parada. Conecte a rede para gerar seu endereço HTTPS único.",
    }
    explanation = explanations.get(state, f"Estado atual da rede: {state}.")

    route_kind = str(st.get("route_kind") or ("unknown" if state == "Running" else ""))
    derp_region = str(st.get("derp_region") or "")
    if state == "Running":
        if route_kind == "direct":
            route_guidance = "Conexão direta ativa (menor latência)."
        elif route_kind == "relay":
            reg = f" ({derp_region.upper()})" if derp_region else ""
            route_guidance = (
                f"Conexão via relay DERP{reg}. Para reduzir a latência, libere a porta UDP 41641 "
                "(Tailscale) no roteador ou ative UPnP/NAT-PMP."
            )
        else:
            route_guidance = "Rota em negociação com a rede Tailscale."
    else:
        route_guidance = ""

    return {
        "transport": TRANSPORT_TSNET,
        "running": state == "Running",
        "backend_state": state,
        "status_explanation": explanation,
        "auth_url": st.get("auth_url") or "",
        "fqdn": fqdn,
        "public_url": st.get("public_url") or (f"https://{fqdn}/mcp" if fqdn else ""),
        "private_url": st.get("private_url") or (f"https://{fqdn}:8443/" if fqdn else ""),
        "https_enabled": https_ok,
        "funnel_enabled": funnel_ok,
        "funnel_active": funnel_active,
        "funnel_error": st.get("funnel_error") or "",
        "private_active": bool(st.get("private_active")),
        "route_kind": route_kind,
        "derp_region": derp_region,
        "route_guidance": route_guidance,
        "has_suffix": has_suffix,
        "suffix_note": suffix_note,
        "key_expiry": key_exp,
        "expiry_warning": expiry_warning,
        "guided_steps": steps,
    }


def _default_cli_runner(args: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    code, out, err, _ = procs.run_hidden(args, timeout=timeout)
    return code, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")


class ExternalTailscale:
    """Optional external Tailscale CLI transport: manages ALL Funnel routes
    together and detects/repairs partial route configurations."""

    def __init__(self, *, runner=None, core_port: int = 1934) -> None:
        self.runner = runner or _default_cli_runner
        self.core_port = core_port

    def status(self) -> dict:
        code, out, err = self.runner(["tailscale", "funnel", "status", "--json"], 10.0)
        if code != 0:
            return {"transport": TRANSPORT_EXTERNAL, "available": False, "routes": [],
                    "missing_routes": list(EXTERNAL_FUNNEL_PATHS), "partial": False,
                    "complete": False, "error": (err or out).strip()[:200]}
        try:
            data = json.loads(out or "{}")
        except ValueError:
            data = {}
        present = set()
        web = data.get("Web") or {}
        for host_cfg in web.values():
            handlers = (host_cfg or {}).get("Handlers") or {}
            for route in handlers:
                present.add(route.rstrip("/") or "/")
        missing = [r for r in EXTERNAL_FUNNEL_PATHS if r not in present]
        complete = len(missing) == 0
        partial = (0 < len(missing) < len(EXTERNAL_FUNNEL_PATHS))
        return {
            "transport": TRANSPORT_EXTERNAL,
            "available": True,
            "routes": sorted(present),
            "missing_routes": missing,
            "partial": partial,
            "complete": complete,
            "error": None,
        }

    def enable_all_routes(self) -> dict:
        target = f"http://127.0.0.1:{self.core_port}"
        errors = []
        for path in EXTERNAL_FUNNEL_PATHS:
            code, _, err = self.runner(
                ["tailscale", "funnel", "--bg", f"--set-path={path}", target], 15.0)
            if code != 0:
                errors.append(f"{path}: {err.strip()}")
        st = self.status()
        if errors:
            st["error"] = "; ".join(errors)
        return st

    def disable_all_routes(self) -> dict:
        self.runner(["tailscale", "funnel", "--https=443", "off"], 15.0)
        return self.status()

    def repair_routes(self) -> dict:
        return self.enable_all_routes()


class NetworkManager:
    """Coordinates transport choice (default: embedded tsnet), sidecar lifecycle,
    status polling and latency measurement."""

    def __init__(self, st: store.Store, *, core_port: int = 1934,
                 sidecar_src: Path | None = None, expected_sha256: str | None = None,
                 external_runner=None) -> None:
        self.store = st
        self.home = st.home
        self.core_port = core_port
        self.sidecar_src = sidecar_src
        self.expected_sha256 = expected_sha256
        self.external = ExternalTailscale(runner=external_runner, core_port=core_port)
        self._lock = threading.RLock()
        self._proc = None
        self._ctl_url: str | None = None
        self._cached_fqdn: str = ""
        self._ensure_default_transport()

    def _ensure_default_transport(self) -> None:
        # Spec 4.9 / lesson from parallel build: persist 'tsnet' explicitly on first run
        with self.store.lock:
            net = self.store.config.get("network")
            if not isinstance(net, dict) or net.get("transport") not in VALID_TRANSPORTS:
                self.store.config["network"] = {
                    "transport": TRANSPORT_TSNET,
                    "hostname": "gatehouse",
                }
                self.store.save()

    @property
    def transport(self) -> str:
        return (self.store.config.get("network") or {}).get("transport", TRANSPORT_TSNET)

    def set_transport(self, mode: str) -> str:
        if mode not in VALID_TRANSPORTS:
            raise NetworkError("invalid_transport", f"Transporte inválido: {mode}")
        with self._lock:
            self.stop()
            with self.store.lock:
                self.store.backup("network-transport")
                net = self.store.config.setdefault("network", {"hostname": "gatehouse"})
                net["transport"] = mode
                self.store.save()
            audit.record("network_transport_set", who="owner",
                         file=self.home / "audit" / "audit.jsonl", transport=mode)
            return mode

    def start(self) -> dict:
        with self._lock:
            if self.transport == TRANSPORT_LOCAL:
                return {"transport": TRANSPORT_LOCAL, "running": True, "public_url": ""}
            if self.transport == TRANSPORT_EXTERNAL:
                return self.external.status()
            if self._proc and self._proc.poll() is None:
                return self.status()
            src = self.sidecar_src
            if src is None:
                # Default location next to package or bundled resources
                cand = Path(__file__).resolve().parent.parent / "net" / "bin" / "gatehouse-net.exe"
                src = cand
            staged = verify_and_stage_sidecar(src, self.home / "runtime" / "gatehouse-net.exe",
                                              self.expected_sha256)
            state_dir = self.home / "tsnet-state"
            state_dir.mkdir(parents=True, exist_ok=True)
            hostname = (self.store.config.get("network") or {}).get("hostname", "gatehouse")
            self._proc = procs.spawn_hidden([
                str(staged),
                "-state", str(state_dir),
                "-hostname", hostname,
                "-upstream", f"http://127.0.0.1:{self.core_port}",
                "-ctl", "127.0.0.1:0",
            ])
            # Read the 1-line JSON control URL announcement
            box = []

            def _read():
                try:
                    box.append(self._proc.stdout.readline())
                except Exception:
                    pass

            t = threading.Thread(target=_read, daemon=True)
            t.start()
            t.join(5.0)
            if box and box[0]:
                try:
                    info = json.loads(box[0].decode("utf-8", errors="replace"))
                    self._ctl_url = info.get("ctl")
                except ValueError:
                    self._ctl_url = None
            return self.status()

    def status(self) -> dict:
        with self._lock:
            if self.transport == TRANSPORT_LOCAL:
                return {
                    "transport": TRANSPORT_LOCAL,
                    "running": True,
                    "backend_state": "Local",
                    "status_explanation": "Rodando apenas neste PC (127.0.0.1). Ative a rede embutida para conectar IAs web e celular.",
                    "public_url": "",
                    "private_url": "",
                }
            if self.transport == TRANSPORT_EXTERNAL:
                return self.external.status()
            if not self._ctl_url or not self._proc or self._proc.poll() is not None:
                return enrich_tsnet_status({"backend_state": "Stopped"})
            try:
                with urllib.request.urlopen(self._ctl_url + "/status", timeout=2.0) as r:
                    raw = json.loads(r.read().decode("utf-8"))
                st = enrich_tsnet_status(raw)
                if st.get("fqdn"):
                    self._cached_fqdn = st["fqdn"]
                return st
            except Exception as exc:
                return enrich_tsnet_status({"backend_state": "Starting", "last_error": str(exc)})

    def public_base_url(self) -> str | None:
        # Lock-free fast path so OAuth /.well-known/* discovery NEVER blocks on sidecar I/O
        fqdn = self._cached_fqdn
        if fqdn:
            return f"https://{fqdn}"
        return None

    def measure_latency(self, url: str, timeout: float = 3.0) -> float | None:
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                r.read(64)
            return round((time.monotonic() - t0) * 1000, 1)
        except urllib.error.HTTPError:
            # Even a 401/404 response measures real RTT to the endpoint
            return round((time.monotonic() - t0) * 1000, 1)
        except Exception:
            return None

    def retry_login(self) -> dict:
        with self._lock:
            if self.transport != TRANSPORT_TSNET:
                return self.status()
            if not self._ctl_url or not self._proc or self._proc.poll() is not None:
                return self.start()
            try:
                req = urllib.request.Request(self._ctl_url + "/retry-login", data=b"", method="POST")
                urllib.request.urlopen(req, timeout=5.0).read()
            except Exception:
                pass
            return self.status()

    def set_upstream(self, port: int) -> bool:
        """Hot-swap the tsnet reverse-proxy upstream URL without dropping Funnel."""
        with self._lock:
            self.core_port = port
            if self.transport != TRANSPORT_TSNET or not self._ctl_url or not self._proc or self._proc.poll() is not None:
                return False
            try:
                body = json.dumps({"upstream": f"http://127.0.0.1:{port}"}).encode("utf-8")
                req = urllib.request.Request(
                    self._ctl_url + "/set-upstream", data=body, method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=2.0) as r:
                    return r.status == 200
            except Exception:
                return False

    def stop(self) -> None:
        with self._lock:
            if self._ctl_url:
                try:
                    req = urllib.request.Request(self._ctl_url + "/stop", data=b"", method="POST")
                    urllib.request.urlopen(req, timeout=1.5).read()
                except Exception:
                    pass
            p = self._proc
            self._proc = None
            self._ctl_url = None
            if p and p.poll() is None:
                procs.kill_tree(p.pid)
