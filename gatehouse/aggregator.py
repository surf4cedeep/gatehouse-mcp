"""MCP server aggregation: PC tools and memory (OpenViking ov__*) in one connection

Rules:
  * External MCP servers (HTTP/tailnet or stdio) are exposed with a prefix (ov__, demo__, etc.).
  * OpenViking (127.0.0.1:1933) is registered in the exact same registry as every other aggregate,
    preserving ov__* tools and per-identity memory policy (none / read / readwrite, namespaces).
  * HTTP aggregates enforce strict SSRF protection: DNS resolved & validated BEFORE connect,
    redirects disabled, connection pinned to validated IP (exceptions only localhost and
    owner-authorized Tailscale 100.64.0.0/10).
  * Stdio aggregates run hidden via gatehouse.procs.spawn_hidden inside the kill-on-close
    Windows Job Object (zero shell, zero orphans), with lazy spawn and idle hibernation.
  * Server definitions have SHA-256 pinned on enable; disk changes disable and require re-approval.
  * Catalog enters slim (name + 1-line description); full schema is served on demand via tool_describe.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.parse
from pathlib import Path

from . import approvals, audit, envelope, policy, private_files, procs, store

PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
DEFAULT_OV_URL = "http://127.0.0.1:1933/mcp"
DISCOVERY_TIMEOUT = 2.5
# Localhost: a closed port fails fast, while a listening but cold server still gets
# DISCOVERY_TIMEOUT to answer.
LOCAL_CONNECT_TIMEOUT = 0.6
CALL_TIMEOUT = 15.0
TOOLS_CACHE_TTL = 30.0
EMPTY_CACHE_TTL = 2.0
IDLE_HIBERNATE_SECONDS = 300.0

TAILNET_NET = ipaddress.ip_network("100.64.0.0/10")

STDIO_SANDBOX_NOTE = (
    "Processo stdio de terceiro roda com as permissões do usuário do Windows; "
    "o Gatehouse filtra a ponte, não faz sandbox do processo."
)



class AggregateError(Exception):
    def __init__(self, code: str, message: str, *, next_step: str = "", http_status: int | None = None):
        super().__init__(message)
        self.code = code
        self.next_step = next_step
        self.http_status = http_status


def _is_tailnet_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return isinstance(ip, ipaddress.IPv4Address) and (ip in TAILNET_NET)


def resolve_and_validate_url(url: str, *, allow_tailnet: bool = False) -> tuple[str, str, str, int, str]:
    """Validate URL against SSRF and resolve IP before connecting.

    Returns (clean_url, pinned_ip, orig_host, port, scheme).
    """
    raw = (url or "").strip()
    p = urllib.parse.urlsplit(raw)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise AggregateError(
            "invalid_url",
            "Endereço do MCP deve usar http:// local/tailnet ou https://.",
            next_step="Informe um endereço começando com http://127.0.0.1:... ou https://...",
        )
    host = p.hostname.lower()
    port = p.port or (443 if p.scheme == "https" else 80)
    is_loopback_name = host in ("localhost", "127.0.0.1", "::1")

    addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        addrs.append(ipaddress.ip_address(host))
    except ValueError:
        if is_loopback_name:
            addrs.append(ipaddress.ip_address("127.0.0.1"))
        else:
            try:
                for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
                    ip_obj = ipaddress.ip_address(info[4][0])
                    if ip_obj not in addrs:
                        addrs.append(ip_obj)
            except OSError:
                raise AggregateError(
                    "ssrf_dns",
                    f"Não foi possível resolver o endereço do MCP: {host}.",
                    next_step="Confira o nome do host e a conexão de rede antes de tentar novamente.",
                )

    if not addrs:
        raise AggregateError("ssrf_dns", f"Nenhum endereço IP encontrado para {host}.")

    if p.scheme == "http":
        for ip in addrs:
            if ip.is_loopback:
                continue
            if allow_tailnet and _is_tailnet_ip(ip):
                continue
            raise AggregateError(
                "ssrf_blocked",
                f"Agregados HTTP só são permitidos em 127.0.0.1/localhost ou tailnet autorizada (bloqueado: {host}).",
                next_step="Use 127.0.0.1, ative a permissão de tailnet (100.64.0.0/10) ou use HTTPS.",
            )
        return raw, str(addrs[0]), host, port, p.scheme

    # HTTPS: allow localhost, owner-authorized tailnet (100.64.0.0/10), or public routable IPs only
    for ip in addrs:
        if is_loopback_name and ip.is_loopback:
            continue
        if allow_tailnet and _is_tailnet_ip(ip):
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified):
            raise AggregateError(
                "ssrf_blocked",
                f"Endereço privado/interno bloqueado por proteção SSRF: {host} ({ip}).",
                next_step="Use um endereço público HTTPS, localhost ou autorize explicitamente a faixa Tailscale.",
            )
    return raw, str(addrs[0]), host, port, p.scheme


def validate_aggregate_url(url: str, *, allow_tailnet: bool = False) -> str:
    """Block SSRF targets: metadata IPs, private LANs, non-HTTP(S) schemes."""
    clean, _, _, _, _ = resolve_and_validate_url(url, allow_tailnet=allow_tailnet)
    return clean


def _annotations(tool: dict | None) -> dict:
    ann = (tool or {}).get("annotations")
    return ann if isinstance(ann, dict) else {}


def owner_read_only(owner_cfg: dict | None) -> bool | None:
    """Owner's explicit annotation (True/False) or None when the owner never said."""
    if isinstance(owner_cfg, dict) and isinstance(owner_cfg.get("read_only"), bool):
        return owner_cfg["read_only"]
    return None


def tool_kind(tool: dict | None = None, owner_cfg: dict | None = None) -> str:
    """'read' | 'write' | 'destructive' — never decided by words in the tool name.

    - read: explicit read_only from the owner, or readOnlyHint=true from the server.
    - write: the server explicitly says readOnlyHint=false AND destructiveHint=false.
    - destructive: everything else (no annotation = destructive, with approval pause).
    """
    own = owner_read_only(owner_cfg)
    if own is True:
        return "read"
    ann = _annotations(tool)
    if own is None and ann.get("readOnlyHint") is True and ann.get("destructiveHint") is not True:
        return "read"
    if ann.get("readOnlyHint") is False and ann.get("destructiveHint") is False:
        return "write"
    return "destructive"


def classify_memory_tool(tool_name: str, tool: dict | None = None, owner_cfg: dict | None = None) -> str:
    """Memory action for policy.decide. `tool_name` is kept for call compatibility only."""
    kind = tool_kind(tool, owner_cfg)
    if kind == "read":
        return "memory_read"
    if kind == "write":
        return "memory_write"
    return "memory_forget"  # floor: always pauses, needs readwrite memory


def infer_tool_defaults(tool_name: str, tool: dict | None = None, owner_cfg: dict | None = None) -> dict:
    kind = tool_kind(tool, owner_cfg)
    if kind == "read":
        return {"enabled": True, "scope": "read", "sensitive": False}
    if kind == "write":
        return {"enabled": True, "scope": "write", "sensitive": False}
    return {"enabled": True, "scope": "write", "sensitive": True}


# Argument names that carry a memory path/URI.
_NS_KEY_RE = re.compile(
    r"^(uri|url|path|namespace|ns|target|source|src|dest|destination|from|to|parent|dir|folder|"
    r"[a-z0-9_]*_(uri|url|path|namespace|dir|folder)|(uris|urls|paths|namespaces))$",
    re.I,
)


_OTHER_URI = re.compile(r"(?!https?:)[a-z][a-z0-9+.\-]*:(?://|%2f%2f)\S+", re.I)


def extract_namespaces(args: dict) -> list[str]:
    """Every place a call names, at any depth: all text under a path/URI-like argument name,
    and any value that is a URI of its own (viking://…) whatever the argument is called."""
    out: list[str] = []
    todo: list[tuple[object, bool]] = [(args or {}, False)]
    while todo:
        value, named = todo.pop(0)
        if isinstance(value, dict):
            todo += [(v, named or bool(_NS_KEY_RE.match(str(k)))) for k, v in value.items()]
        elif isinstance(value, (list, tuple)):
            todo += [(v, named) for v in value]
        elif isinstance(value, str) and value.strip() and (named or _OTHER_URI.fullmatch(value.strip())):
            out.append(value.strip())
    return out


def normal_namespace(text: str) -> str | None:
    """The place as the memory server would read it: %2e%2e decoded, one kind of slash, none
    repeated. None when it climbs, hides behind repeated encoding or carries control characters."""
    for _ in range(4):
        plain = urllib.parse.unquote(text)
        if plain == text:
            break
        text = plain
    else:
        return None
    text = text.replace("\\", "/")
    scheme, sep, rest = text.partition("://")
    if not sep:
        scheme, rest = "", text
    parts = rest.split("/")
    if any(p.strip() in ("..", ".") for p in parts) or any(ord(c) < 32 or ord(c) == 127 for c in text):
        return None
    rest = ("/" if not sep and rest.startswith("/") else "") + "/".join(p for p in parts if p)
    return f"{scheme}{sep}{rest}" + ("/" if text.endswith("/") and rest and not rest.endswith("/") else "")


def _extract_namespace(args: dict) -> str | None:
    ns = extract_namespaces(args)
    return ns[0] if ns else None


def _definition_hash(rec: dict) -> str:
    """SHA-256 over the executable/network definition of an aggregate."""
    canon = {
        "prefix": rec.get("prefix", ""),
        "transport": rec.get("transport", ""),
        "url": rec.get("url", ""),
        "command": list(rec.get("command") or []),
        "allow_tailnet": bool(rec.get("allow_tailnet", False)),
    }
    return hashlib.sha256(json.dumps(canon, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _slim_tool_schema(prefix: str, raw_tool: dict) -> dict:
    """Slim catalog entry: name + concise 1-line description."""
    tname = str(raw_tool.get("name") or "")
    desc = " ".join(str(raw_tool.get("description") or tname).split())[:96]
    return {
        "name": f"{prefix}__{tname}",
        "description": desc or f"Ferramenta {tname} ({prefix}).",
        "inputSchema": {"type": "object"},
    }


def _unwrap_upstream_result(result: dict) -> dict:
    """Normalize upstream MCP result removing content/structuredContent duplication."""
    if not isinstance(result, dict):
        return {"value": result}
    if isinstance(result.get("structuredContent"), dict):
        return dict(result["structuredContent"])
    content = result.get("content")
    if isinstance(content, list) and content:
        first = content[0]
        if isinstance(first, dict) and first.get("type") == "text":
            txt = str(first.get("text") or "")
            if txt.strip().startswith(("{", "[")):
                try:
                    parsed = json.loads(txt)
                    if isinstance(parsed, dict):
                        return parsed
                    return {"items": parsed}
                except ValueError:
                    pass
            return {"text": txt}
    return dict(result)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while keeping SNI/cert verification on orig_host."""

    def __init__(self, pinned_ip: str, port: int, orig_host: str, timeout: float):
        ctx = ssl.create_default_context()
        super().__init__(orig_host, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._orig_host = orig_host

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._orig_host)


class _StdioClient:
    """Lazy-spawned line-delimited JSON-RPC client inside the kill-on-close Job Object."""

    def __init__(self, command: list[str], cwd: str | None = None) -> None:
        self.command = list(command)
        self.cwd = cwd
        self._lock = threading.Lock()
        self._proc = None
        self._next_id = 1
        self.last_used = 0.0

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self.is_running else None

    def _ensure(self):
        if self._proc is None or self._proc.poll() is not None:
            try:
                self._proc = procs.spawn_hidden(
                    self.command, cwd=self.cwd,
                    stdin=procs.subprocess.PIPE,
                    stdout=procs.subprocess.PIPE,
                    stderr=procs.subprocess.PIPE,
                )
            except OSError as exc:
                self._proc = None
                raise AggregateError(
                    "GH-AGG-02",
                    f"Não foi possível iniciar o servidor MCP stdio ({exc}).",
                    next_step="Confira o comando configurado em Configurações → Memória & MCPs.",
                ) from exc
            self._rpc_unlocked("initialize", {
                "protocolVersion": "2025-06-18",
                "clientInfo": {"name": "Gatehouse", "version": "1.0.0"},
                "capabilities": {},
            }, timeout=DISCOVERY_TIMEOUT)
        self.last_used = time.monotonic()

    def _rpc_unlocked(self, method: str, params: dict, timeout: float) -> dict:
        rid = self._next_id
        self._next_id += 1
        line = (json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n").encode("utf-8")
        try:
            self._proc.stdin.write(line)
            self._proc.stdin.flush()
        except (OSError, BrokenPipeError, ValueError) as exc:
            self.close()
            raise AggregateError(
                "GH-AGG-02",
                f"O servidor MCP stdio encerrou inesperadamente ({exc}).",
                next_step="Verifique o comando configurado e teste a conexão em Configurações → Memória & MCPs.",
            )

        box: list[bytes] = []

        def _read():
            try:
                box.append(self._proc.stdout.readline())
            except Exception:
                pass

        t = threading.Thread(target=_read, daemon=True)
        t.start()
        t.join(max(0.5, float(timeout)))
        if not box or not box[0]:
            self.close()
            raise AggregateError(
                "GH-AGG-02",
                "O servidor MCP stdio não respondeu dentro do prazo.",
                next_step="Verifique se o processo está saudável ou teste a conexão novamente.",
            )
        self.last_used = time.monotonic()
        try:
            return json.loads(box[0].decode("utf-8", errors="replace"))
        except ValueError as exc:
            self.close()
            raise AggregateError(
                "GH-AGG-03",
                f"Resposta JSON inválida do servidor MCP stdio: {exc}",
                next_step="Garanta que o servidor envia apenas mensagens JSON-RPC em stdout.",
            )

    def call(self, method: str, params: dict, timeout: float = CALL_TIMEOUT) -> dict:
        with self._lock:
            self._ensure()
            return self._rpc_unlocked(method, params, timeout)

    def maybe_hibernate(self, idle_seconds: float = IDLE_HIBERNATE_SECONDS) -> bool:
        with self._lock:
            if self.is_running and self.last_used > 0 and (time.monotonic() - self.last_used) >= idle_seconds:
                self.close()
                return True
            return False

    def close(self) -> None:
        p = self._proc
        self._proc = None
        if p:
            if p.poll() is None:
                procs.kill_tree(p.pid)
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
            for pipe in (p.stdin, p.stdout, p.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass


def _parse_mcp_payload(raw: bytes) -> dict:
    """Parse either plain JSON or Streamable HTTP SSE ('data: {...}')."""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    if text.startswith("{"):
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            part = line[5:].strip()
            if part and part != "[DONE]":
                try:
                    return json.loads(part)
                except ValueError:
                    continue
    return json.loads(text)


def _discover_local_ov_auth() -> str:
    """Read local OpenViking client key in memory only (never logged or persisted)."""
    for cand in (
        Path.home() / ".openviking" / "ovcli.conf",
        Path.home() / ".config" / "openviking" / "ovcli.conf",
    ):
        if not cand.is_file():
            continue
        try:
            data = json.loads(cand.read_text(encoding="utf-8"))
        except ValueError:
            continue
        key = data.get("api_key") or data.get("key") or data.get("token")
        if isinstance(key, str) and key.strip():
            return f"Bearer {key.strip()}"
    return ""


def _http_mcp_rpc(url: str, method: str, params: dict, *, timeout: float,
                  auth_header: str = "", allow_tailnet: bool = False,
                  connect_timeout: float | None = None) -> dict:
    """Pin DNS IP before connecting, disable redirects (3xx -> ssrf_redirect), propagate deadline."""
    clean_url, pinned_ip, orig_host, port, scheme = resolve_and_validate_url(url, allow_tailnet=allow_tailnet)
    p = urllib.parse.urlsplit(clean_url)
    req_path = p.path or "/"
    if p.query:
        req_path += "?" + p.query
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    host_hdr = orig_host if ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)) else f"{orig_host}:{port}"
    headers = {
        "Host": host_hdr,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Connection": "close",
    }
    if auth_header:
        headers["Authorization"] = auth_header

    conn = None
    try:
        if scheme == "https":
            conn = _PinnedHTTPSConnection(pinned_ip, port, orig_host, timeout=max(0.5, float(timeout)))
        else:
            conn = http.client.HTTPConnection(pinned_ip, port, timeout=max(0.5, float(timeout)))
        if connect_timeout is not None:
            conn.timeout = connect_timeout
            conn.connect()
            conn.sock.settimeout(max(0.5, float(timeout)))
        conn.request("POST", req_path, body=body, headers=headers)
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise AggregateError(
                "ssrf_redirect",
                "Redirecionamentos HTTP são bloqueados em MCPs agregados por segurança.",
                next_step="Configure o endereço final direto do servidor MCP sem redirecionamento.",
                http_status=resp.status,
            )
        raw = resp.read(2 << 20)
        if resp.status >= 400:
            raise AggregateError(
                "aggregate_http_error",
                f"Servidor MCP respondeu HTTP {resp.status}.",
                next_step="Verifique autenticação e rota /mcp do servidor agregado.",
                http_status=resp.status,
            )
        return _parse_mcp_payload(raw)
    except AggregateError:
        raise
    except (OSError, TimeoutError, http.client.HTTPException, ValueError) as exc:
        raise AggregateError(
            "aggregate_unreachable",
            f"Servidor MCP indisponível: {exc}",
            next_step="Verifique se o servidor está rodando e teste a conexão em Configurações.",
        )
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


class Aggregator:
    def __init__(self, st: store.Store, *, on_tools_changed=None) -> None:
        self.store = st
        self.home = st.home
        self.path = self.home / "aggregates.json"
        self.audit_file = self.home / "audit" / "audit.jsonl"
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)
        self.on_tools_changed = on_tools_changed
        self.lock = threading.RLock()
        self._servers: dict[str, dict] = {}
        self._tools_cache: dict[str, tuple[float, list[dict]]] = {}
        self._health: dict[str, dict] = {}
        self._live_down: set[str] = set()
        self._stdio_clients: dict[str, _StdioClient] = {}
        self._load()

    def _default_servers(self) -> dict[str, dict]:
        ov = {
            "prefix": "ov",
            "name": "Memória (OpenViking)",
            "transport": "http",
            "url": DEFAULT_OV_URL,
            "command": [],
            "enabled": True,
            "is_memory": True,
            "allow_tailnet": False,
            "sensitive_tools": [],
            "tools_config": {},
            "cached_tools": [],
            "auth_header": "",
            "pending_password_reactivation": False,
        }
        ov["approved_sha256"] = _definition_hash(ov)
        return {"ov": ov}

    def _load(self) -> None:
        if not self.path.exists():
            self._servers = self._default_servers()
            self._save()
            return
        try:
            private_files.keep(self.path, self.audit_file)
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except ValueError:
            data = {}
        srvs = data.get("servers") if isinstance(data, dict) else None
        if isinstance(srvs, dict) and srvs:
            self._servers = {}
            for k, v in srvs.items():
                if not isinstance(v, dict):
                    continue
                rec = dict(v)
                rec.setdefault("allow_tailnet", False)
                rec.setdefault("tools_config", {})
                rec.setdefault("cached_tools", [])
                rec.setdefault("pending_password_reactivation", False)
                # Backward compatibility for an aggregates.json without approved_sha256
                if "approved_sha256" not in rec:
                    rec["approved_sha256"] = _definition_hash(rec)
                self._servers[k] = rec
            if "ov" not in self._servers:
                self._servers["ov"] = self._default_servers()["ov"]
        else:
            self._servers = self._default_servers()

    def reload(self) -> None:
        with self.lock:
            self.close()
            self._tools_cache.clear()
            self._live_down.clear()
            self._health.clear()
            self._load()

    def _save(self) -> None:
        done = private_files.write_text(self.path, json.dumps({"version": 2, "servers": self._servers}, indent=2,
                                                              ensure_ascii=False))
        private_files.keep(self.path, self.audit_file, done)

    def _is_tampered(self, rec: dict) -> bool:
        expected = str(rec.get("approved_sha256") or "")
        return bool(expected) and (_definition_hash(rec) != expected)

    def waiting_reapproval(self) -> list[str]:
        """Enabled servers stopped until the owner approves them again."""
        with self.lock:
            servers = list(self._servers.values())
        return [r["prefix"] for r in servers if r.get("enabled")
                and (self._is_tampered(r) or r.get("pending_password_reactivation"))]

    def _public_server(self, rec: dict) -> dict:
        prefix = rec["prefix"]
        item = dict(rec)
        item.pop("auth_header", None)
        tampered = self._is_tampered(rec)
        cl = self._stdio_clients.get(prefix)
        h = dict(self._health.get(prefix) or {})
        if tampered:
            status = "needs_reapproval"
        elif rec.get("pending_password_reactivation"):
            status = "pending_password_reactivation"
        elif not rec.get("enabled"):
            status = "disabled"
        elif prefix in self._live_down:
            status = "offline"
        elif h.get("status"):
            status = h["status"]
        elif rec["transport"] == "stdio":
            status = "online" if (cl and cl.is_running) else "hibernated"
        else:
            status = "ready"
        item["tampered"] = tampered
        item["status"] = status
        item["health"] = h
        item["rollback_supported"] = False
        if rec["transport"] == "stdio":
            item["sandbox_note"] = STDIO_SANDBOX_NOTE
            item["running"] = bool(cl and cl.is_running)
        else:
            item["sandbox_note"] = ""
            item["running"] = bool(h.get("online"))
        # Build per-tool UI list
        cached = (self._tools_cache.get(prefix) or (0.0, []))[1] or rec.get("cached_tools") or []
        tcfg = rec.get("tools_config") or {}
        sens_set = set(rec.get("sensitive_tools") or [])
        tools_ui = []
        for t in cached:
            rn = str(t.get("name") or "")
            if not rn:
                continue
            custom = tcfg.get(rn) if isinstance(tcfg.get(rn), dict) else {}
            cfg = dict(infer_tool_defaults(rn, t, custom))
            if rn in sens_set or custom.get("sensitive_owner") is True:
                cfg["sensitive"] = True
            if "enabled" in custom:
                cfg["enabled"] = bool(custom["enabled"])
            tools_ui.append({
                "name": rn,
                "full_name": f"{prefix}__{rn}",
                "description": str(t.get("description") or "")[:120],
                "enabled": bool(cfg.get("enabled", True)),
                "scope": str(cfg.get("scope") or "read"),
                "sensitive": bool(cfg.get("sensitive", False)),
            })
        item["tools"] = tools_ui
        item["tools_count"] = len(tools_ui)
        return item

    # ------------------------------------------------------------ management
    def list_servers(self) -> list[dict]:
        with self.lock:
            return [self._public_server(s) for s in self._servers.values()]

    def register_http(self, prefix: str, name: str, url: str, *,
                      enabled: bool = True, is_memory: bool = False,
                      allow_tailnet: bool = False,
                      sensitive_tools: list[str] | None = None,
                      auth_header: str = "") -> dict:
        if not PREFIX_RE.match(prefix or ""):
            raise AggregateError("invalid_prefix", "Prefixo inválido (use letras minúsculas, ex.: ov, ob).",
                                 next_step="Escolha um prefixo curto com letras minúsculas e números.")
        clean_url = validate_aggregate_url(url, allow_tailnet=allow_tailnet)
        with self.lock:
            rec = {
                "prefix": prefix,
                "name": (name or prefix)[:60],
                "transport": "http",
                "url": clean_url,
                "command": [],
                "enabled": bool(enabled),
                "is_memory": bool(is_memory),
                "allow_tailnet": bool(allow_tailnet),
                "sensitive_tools": list(sensitive_tools or []),
                "tools_config": {},
                "cached_tools": [],
                "auth_header": auth_header or "",
                "pending_password_reactivation": False,
            }
            rec["approved_sha256"] = _definition_hash(rec)
            self._servers[prefix] = rec
            self._tools_cache.pop(prefix, None)
            self._live_down.discard(prefix)
            self._save()
        audit.record("aggregate_registered", who="owner", file=self.audit_file,
                     prefix=prefix, transport="http", url=clean_url, allow_tailnet=bool(allow_tailnet))
        if self.on_tools_changed:
            self.on_tools_changed()
        return self._public_server(rec)

    def register_stdio(self, prefix: str, name: str, command: list[str], *,
                       enabled: bool = True, sensitive_tools: list[str] | None = None) -> dict:
        if not PREFIX_RE.match(prefix or ""):
            raise AggregateError("invalid_prefix", "Prefixo inválido (use letras minúsculas, ex.: fs, db).",
                                 next_step="Informe um prefixo curto com letras minúsculas.")
        if not command or not isinstance(command, list) or not all(isinstance(c, str) and c.strip() for c in command):
            raise AggregateError("invalid_command", "Comando stdio obrigatório (lista de argumentos sem shell).",
                                 next_step="Informe o executável e argumentos separados (ex.: python servidor_mcp.py).")
        with self.lock:
            old = self._stdio_clients.pop(prefix, None)
            if old:
                old.close()
            rec = {
                "prefix": prefix,
                "name": (name or prefix)[:60],
                "transport": "stdio",
                "url": "",
                "command": [str(c) for c in command],
                "enabled": bool(enabled),
                "is_memory": False,
                "allow_tailnet": False,
                "sensitive_tools": list(sensitive_tools or []),
                "tools_config": {},
                "cached_tools": [],
                "auth_header": "",
                "pending_password_reactivation": False,
            }
            rec["approved_sha256"] = _definition_hash(rec)
            self._servers[prefix] = rec
            self._tools_cache.pop(prefix, None)
            self._live_down.discard(prefix)
            self._save()
        audit.record("aggregate_registered", who="owner", file=self.audit_file,
                     prefix=prefix, transport="stdio", rollback_supported=False)
        if self.on_tools_changed:
            self.on_tools_changed()
        return self._public_server(rec)

    def set_enabled(self, prefix: str, enabled: bool) -> dict:
        with self.lock:
            rec = self._servers.get(prefix)
            if not rec:
                raise AggregateError("not_found", f"Agregado '{prefix}' não encontrado.")
            rec["enabled"] = bool(enabled)
            if enabled:
                rec["approved_sha256"] = _definition_hash(rec)
                rec["pending_password_reactivation"] = False
                self._live_down.discard(prefix)
            else:
                cl = self._stdio_clients.pop(prefix, None)
                if cl:
                    cl.close()
            self._tools_cache.pop(prefix, None)
            self._save()
            pub = self._public_server(rec)
        if self.on_tools_changed:
            self.on_tools_changed()
        return pub

    def reapprove(self, prefix: str) -> dict:
        """Owner explicitly re-approves a modified or imported aggregate definition."""
        return self.set_enabled(prefix, True)

    def set_tool_config(self, prefix: str, raw_name: str, *,
                        enabled: bool | None = None,
                        scope: str | None = None,
                        sensitive: bool | None = None) -> dict:
        with self.lock:
            rec = self._servers.get(prefix)
            if not rec:
                raise AggregateError("not_found", f"Agregado '{prefix}' não encontrado.")
            tcfg = rec.setdefault("tools_config", {})
            # Store ONLY the owner's explicit choices.
            prev = tcfg.get(raw_name) if isinstance(tcfg.get(raw_name), dict) else {}
            own = {k: prev[k] for k in ("enabled", "read_only", "sensitive_owner") if k in prev}
            if enabled is not None:
                own["enabled"] = bool(enabled)
            if scope is not None:
                sc = str(scope).strip().lower()
                if sc not in ("read", "write"):
                    raise AggregateError("invalid_scope", "Escopo da ferramenta deve ser 'read' ou 'write'.")
                own["read_only"] = sc == "read"
            if sensitive is not None:
                own["sensitive_owner"] = bool(sensitive)
            tcfg[raw_name] = own
            sens = set(rec.get("sensitive_tools") or [])
            if own.get("sensitive_owner") is True:
                sens.add(raw_name)
            elif own.get("sensitive_owner") is False:
                sens.discard(raw_name)
            rec["sensitive_tools"] = sorted(sens)
            self._save()
            pub = self._public_server(rec)
        cur = self._tool_cfg(rec, raw_name)
        cur.pop("kind", None)
        audit.record("aggregate_tool_configured", who="owner", file=self.audit_file,
                     prefix=prefix, tool=raw_name, **cur)
        if self.on_tools_changed:
            self.on_tools_changed()
        return pub

    def remove_server(self, prefix: str) -> bool:
        with self.lock:
            if prefix not in self._servers:
                return False
            del self._servers[prefix]
            self._tools_cache.pop(prefix, None)
            self._live_down.discard(prefix)
            self._health.pop(prefix, None)
            cl = self._stdio_clients.pop(prefix, None)
            if cl:
                cl.close()
            self._save()
        if self.on_tools_changed:
            self.on_tools_changed()
        return True

    def hibernate_idle(self, idle_seconds: float = IDLE_HIBERNATE_SECONDS) -> list[str]:
        """Close idle stdio aggregate processes so no background process lingers."""
        hibernated: list[str] = []
        with self.lock:
            for prefix, cl in list(self._stdio_clients.items()):
                if cl.maybe_hibernate(idle_seconds=idle_seconds):
                    hibernated.append(prefix)
                    self._health[prefix] = {
                        "online": False, "status": "hibernated",
                        "message": "Hibernado por ociosidade; sobe automaticamente na próxima chamada.",
                    }
        return hibernated

    def _effective_auth(self, rec: dict) -> str:
        if rec.get("auth_header"):
            return str(rec["auth_header"])
        if rec.get("is_memory") and rec.get("prefix") == "ov":
            return _discover_local_ov_auth()
        return ""

    # ------------------------------------------------------------ discovery & health
    def _fetch_tools(self, rec: dict, *, force: bool = False, allow_lazy_spawn: bool = True) -> list[dict]:
        prefix = rec["prefix"]
        if not rec.get("enabled") or self._is_tampered(rec) or rec.get("pending_password_reactivation"):
            return []
        if prefix in self._live_down and not force:
            return []
        now = time.monotonic()
        if not force:
            cached = self._tools_cache.get(prefix)
            if cached:
                ttl = TOOLS_CACHE_TTL if cached[1] else EMPTY_CACHE_TTL
                if (now - cached[0]) < ttl:
                    return cached[1]
            # Lazy spawn for stdio: if we already have cached_tools on disk and process isn't running,
            # advertise cached tools without spawning until first tools/call!
            if rec["transport"] == "stdio" and rec.get("cached_tools") and not allow_lazy_spawn:
                return list(rec["cached_tools"])
        try:
            tools = self._list_upstream(rec)
            self._remember_tools(prefix, tools)
        except Exception:
            tools = []
            if force:
                self._live_down.add(prefix)
            self._tools_cache[prefix] = (now, tools)
        return tools

    def _list_upstream(self, rec: dict) -> list[dict]:
        """One live tools/list. Raises AggregateError: a failure is never an empty catalog."""
        prefix = rec["prefix"]
        if rec["transport"] == "http":
            host = urllib.parse.urlsplit(rec["url"]).hostname
            resp = _http_mcp_rpc(
                rec["url"], "tools/list", {}, timeout=DISCOVERY_TIMEOUT,
                auth_header=self._effective_auth(rec),
                allow_tailnet=bool(rec.get("allow_tailnet")),
                connect_timeout=LOCAL_CONNECT_TIMEOUT if host in ("127.0.0.1", "localhost", "::1") else None,
            )
        else:
            with self.lock:
                cl = self._stdio_clients.get(prefix)
                if cl is None:
                    cl = _StdioClient(rec["command"])
                    self._stdio_clients[prefix] = cl
            resp = cl.call("tools/list", {}, timeout=DISCOVERY_TIMEOUT)
        if "error" in resp:
            err = resp["error"]
            raise AggregateError(
                "upstream_error",
                f"O servidor recusou listar as ferramentas: {err.get('message', err) if isinstance(err, dict) else err}",
                next_step="Teste a conexão em Configurações → Memória & MCPs.",
            )
        return list((resp.get("result") or {}).get("tools") or [])

    def _remember_tools(self, prefix: str, tools: list[dict]) -> None:
        self._live_down.discard(prefix)
        with self.lock:
            if prefix in self._servers and tools:
                self._servers[prefix]["cached_tools"] = tools
        self._tools_cache[prefix] = (time.monotonic(), tools)

    def test_connection(self, prefix: str) -> dict:
        """Guided connection test for any registered aggregate."""
        with self.lock:
            rec = self._servers.get(prefix)
        if not rec:
            raise AggregateError("not_found", f"MCP '{prefix}' não encontrado.",
                                 next_step="Cadastre o MCP antes de testar a conexão.")
        if self._is_tampered(rec):
            st = {
                "online": False, "status": "needs_reapproval", "code": "GH-AGG-05",
                "tools_count": 0, "latency_ms": None,
                "error": f"A definição de '{rec['name']}' mudou em disco desde a última aprovação.",
                "next_step": "Revise o comando/endereço e clique em Reaprovar para reativar.",
            }
            self._health[prefix] = st
            return st
        if rec.get("pending_password_reactivation"):
            st = {
                "online": False, "status": "pending_password_reactivation", "code": "GH-AGG-06",
                "tools_count": 0, "latency_ms": None,
                "error": "MCP stdio importado de backup sem senha permanece desabilitado por segurança.",
                "next_step": "Revise o comando e reative manualmente em Configurações → Memória & MCPs.",
            }
            self._health[prefix] = st
            return st
        t0 = time.monotonic()
        try:
            if rec["transport"] == "http":
                resp = _http_mcp_rpc(
                    rec["url"], "tools/list", {}, timeout=DISCOVERY_TIMEOUT,
                    auth_header=self._effective_auth(rec),
                    allow_tailnet=bool(rec.get("allow_tailnet")),
                )
            else:
                with self.lock:
                    cl = self._stdio_clients.get(prefix)
                    if cl is None:
                        cl = _StdioClient(rec["command"])
                        self._stdio_clients[prefix] = cl
                resp = cl.call("tools/list", {}, timeout=DISCOVERY_TIMEOUT)
            tools = list((resp.get("result") or {}).get("tools") or [])
            lat = round((time.monotonic() - t0) * 1000, 1)
            with self.lock:
                self._tools_cache[prefix] = (time.monotonic(), tools)
                self._live_down.discard(prefix)
                rec["cached_tools"] = tools
                self._save()
            st = {
                "online": True, "status": "online", "code": "",
                "tools_count": len(tools), "latency_ms": lat,
                "error": None, "next_step": "",
                "tools": [t.get("name", "") for t in tools],
            }
            self._health[prefix] = st
            if self.on_tools_changed:
                self.on_tools_changed()
            return st
        except AggregateError as exc:
            lat = round((time.monotonic() - t0) * 1000, 1)
            self._tools_cache.pop(prefix, None)
            self._live_down.add(prefix)
            st = {
                "online": False,
                "status": "auth_required" if exc.http_status in (401, 403) else "offline",
                "code": exc.code,
                "http_status": exc.http_status,
                "tools_count": 0,
                "latency_ms": lat if exc.http_status else None,
                "error": str(exc),
                "next_step": exc.next_step or "Verifique se o servidor MCP está no ar e tente testar novamente.",
            }
            self._health[prefix] = st
            if self.on_tools_changed:
                self.on_tools_changed()
            return st

    def memory_status(self) -> dict:
        """Honest probe of OpenViking (preserves existing contract while sharing registry)."""
        with self.lock:
            ov = self._servers.get("ov")
        if not ov or not ov.get("enabled"):
            return {"online": False, "server_up": False, "enabled": False,
                    "status": "disabled", "http_status": None,
                    "url": ov["url"] if ov else DEFAULT_OV_URL,
                    "tools_count": 0, "latency_ms": None, "error": "desligado"}
        t0 = time.monotonic()
        auth = self._effective_auth(ov)
        try:
            resp = _http_mcp_rpc(ov["url"], "tools/list", {}, timeout=2.0, auth_header=auth,
                                 allow_tailnet=bool(ov.get("allow_tailnet")))
            tools = list((resp.get("result") or {}).get("tools") or [])
            lat = round((time.monotonic() - t0) * 1000, 1)
            self._tools_cache["ov"] = (time.monotonic(), tools)
            self._live_down.discard("ov")
            st = {"online": True, "server_up": True, "enabled": True,
                  "status": "online", "http_status": 200, "url": ov["url"],
                  "tools_count": len(tools), "latency_ms": lat, "error": None}
            self._health["ov"] = st
            return st
        except AggregateError as exc:
            lat = round((time.monotonic() - t0) * 1000, 1)
            http_code = getattr(exc, "http_status", None)
            if http_code is not None:
                st_kind = "auth_required" if http_code in (401, 403) else "route_error"
                msg = (f"OpenViking no ar (HTTP {http_code}): configure a chave de acesso para listar ferramentas."
                       if st_kind == "auth_required"
                       else f"OpenViking no ar (HTTP {http_code} em /mcp): verifique a rota MCP.")
                st = {"online": False, "server_up": True, "enabled": True,
                      "status": st_kind, "http_status": http_code, "url": ov["url"],
                      "tools_count": 0, "latency_ms": lat, "error": msg}
                self._health["ov"] = st
                return st
            self._tools_cache.pop("ov", None)
            self._live_down.add("ov")
            st = {"online": False, "server_up": False, "enabled": True,
                  "status": "offline", "http_status": None, "url": ov["url"],
                  "tools_count": 0, "latency_ms": None,
                  "error": "OpenViking fora do ar em 127.0.0.1:1933. Quando voltar, o Gatehouse reconecta sozinho."}
            self._health["ov"] = st
            return st

    # ------------------------------------------------------------ MCPDispatcher hooks
    def describe_tool(self, full_tool: str) -> dict | None:
        """Return full upstream tool schema on demand for tool_describe."""
        prefix, _, raw_name = full_tool.partition("__")
        with self.lock:
            rec = self._servers.get(prefix)
            if not rec:
                return None
            cached = (self._tools_cache.get(prefix) or (0.0, []))[1] or rec.get("cached_tools") or []
        for t in cached:
            if t.get("name") == raw_name:
                out = dict(t)
                out["name"] = full_tool
                out["server"] = rec["name"]
                out["origin"] = "external_aggregate"
                out["rollback_supported"] = False
                return out
        return None

    def _cached_tool(self, rec: dict, raw_name: str) -> dict | None:
        with self.lock:
            cached = (self._tools_cache.get(rec["prefix"]) or (0.0, []))[1] or rec.get("cached_tools") or []
        for t in cached:
            if t.get("name") == raw_name:
                return t
        return None

    def _tool_definition(self, rec: dict, raw_name: str) -> dict | None:
        """Definition used to classify a call: the cache the catalog fills, else a live
        listing. None means the server answered and has no such tool;
        an unreachable server raises instead of being classified by missing data."""
        tool = self._cached_tool(rec, raw_name)
        if tool is not None:
            return tool
        prefix = rec["prefix"]
        was_down = prefix in self._live_down
        tools = self._list_upstream(rec)
        self._remember_tools(prefix, tools)
        if was_down and self.on_tools_changed:
            self.on_tools_changed()
        return next((t for t in tools if t.get("name") == raw_name), None)

    def _tool_cfg(self, rec: dict, raw_name: str, tool: dict | None = None) -> dict:
        """Effective per-tool config. Only the owner's EXPLICIT choices override the
        annotation-based default; legacy stored scope/sensitive values from the old
        name heuristic are ignored so they cannot downgrade a tool to 'read'."""
        if tool is None:
            tool = self._cached_tool(rec, raw_name)
        custom = (rec.get("tools_config") or {}).get(raw_name)
        custom = custom if isinstance(custom, dict) else {}
        cfg = dict(infer_tool_defaults(raw_name, tool, custom))
        cfg["kind"] = tool_kind(tool, custom)
        if raw_name in (rec.get("sensitive_tools") or []) or custom.get("sensitive_owner") is True:
            cfg["sensitive"] = True
        elif custom.get("sensitive_owner") is False and cfg["kind"] != "destructive":
            cfg["sensitive"] = False
        if "enabled" in custom:
            cfg["enabled"] = bool(custom["enabled"])
        return cfg

    def list_tools_for(self, identity_name: str, ident: dict) -> list[dict]:
        """Slim aggregated tool catalog filtered by server health, per-tool toggle, and AI policy."""
        mem_mode = (ident.get("memory") or {}).get("mode", "none")
        eff_scopes = policy.effective_scopes(ident, self.store.session_profile)
        dis_aggs = set(ident.get("disabled_aggregates") or [])
        dis_tools = set(ident.get("disabled_tools") or [])
        out = []
        with self.lock:
            servers = list(self._servers.values())
        for rec in servers:
            prefix = rec["prefix"]
            if not rec.get("enabled") or self._is_tampered(rec) or rec.get("pending_password_reactivation"):
                continue
            if prefix in dis_aggs or prefix in self._live_down:
                continue
            if rec.get("is_memory") and mem_mode == "none":
                continue
            for t in self._fetch_tools(rec):
                tname = t.get("name", "")
                if not tname:
                    continue
                full_name = f"{prefix}__{tname}"
                if full_name in dis_tools:
                    continue
                cfg = self._tool_cfg(rec, tname, t)
                if not cfg.get("enabled", True):
                    continue
                if rec.get("is_memory"):
                    act = classify_memory_tool(tname, t, (rec.get("tools_config") or {}).get(tname))
                    if act in ("memory_write", "memory_forget") and mem_mode != "readwrite":
                        continue
                else:
                    req_scope = cfg.get("scope", "read")
                    if req_scope not in eff_scopes:
                        continue
                out.append(_slim_tool_schema(prefix, t))
        return out

    def call_tool(self, identity_name: str, ident: dict, full_tool: str, args: dict,
                  approval_handler=None, *, timeout: float | None = None) -> tuple[bool, dict, str]:
        prefix, _, raw_name = full_tool.partition("__")
        with self.lock:
            rec = self._servers.get(prefix)
        if not rec or not rec.get("enabled"):
            return False, envelope.format_ai_error(
                "GH-AGG-01", f"O servidor MCP '{prefix}' está desabilitado ou não cadastrado.",
                error_key="aggregate_disabled",
                next_step="O dono pode ativar este MCP em Configurações → Memória & MCPs.",
            ), "denied"
        if self._is_tampered(rec):
            return False, envelope.format_ai_error(
                "GH-AGG-05", f"A definição do MCP '{rec['name']}' mudou em disco e precisa de nova aprovação.",
                error_key="aggregate_tampered",
                next_step="O dono precisa revisar e reaprovar o MCP em Configurações → Memória & MCPs.",
            ), "denied"
        if rec.get("pending_password_reactivation"):
            return False, envelope.format_ai_error(
                "GH-AGG-06", f"O MCP stdio '{rec['name']}' veio de um backup sem senha e aguarda reativação.",
                error_key="aggregate_pending_reactivation",
                next_step="O dono precisa reativar o MCP em Configurações → Memória & MCPs.",
            ), "denied"
        if prefix in set(ident.get("disabled_aggregates") or []) or full_tool in set(ident.get("disabled_tools") or []):
            return False, envelope.format_ai_error(
                "GH-POL-08", f"A ferramenta '{full_tool}' está desligada para esta IA.",
                error_key="aggregate_tool_disabled",
                next_step="O dono pode ativar esta ferramenta na página de permissões desta IA.",
            ), "denied"

        own = (rec.get("tools_config") or {}).get(raw_name)
        if isinstance(own, dict) and own.get("enabled") is False:
            return False, envelope.format_ai_error(
                "GH-AGG-04", f"A ferramenta '{full_tool}' foi desativada pelo dono neste MCP.",
                error_key="aggregate_tool_disabled",
                next_step="O dono pode reativá-la em Configurações → Memória & MCPs.",
            ), "denied"

        # An AI with no access at all is refused without contacting the server.
        if rec.get("is_memory"):
            gate = policy.decide(ident, "memory_read", session_profile=self.store.session_profile,
                                 namespace=policy.allowed_namespace(ident))
            if gate.verdict == policy.DENY:
                return False, envelope.format_ai_error(
                    "GH-POL-01", f"Permissão negada para '{full_tool}' ({gate.reason}).",
                    error_key=gate.reason,
                    next_step="O dono pode ajustar os escopos desta IA na página de permissões.",
                ), "denied"

        try:
            tool_def = self._tool_definition(rec, raw_name)
        except AggregateError as exc:
            return False, envelope.format_ai_error(
                exc.code if str(exc.code).startswith("GH-") else "GH-AGG-02",
                f"O MCP '{rec['name']}' está indisponível, então '{full_tool}' não foi executada: {exc}",
                error_key=exc.code,
                next_step=exc.next_step or "Verifique se o servidor está no ar e tente de novo.",
            ), "error"
        if tool_def is None:
            return False, envelope.format_ai_error(
                "GH-AGG-07", f"O MCP '{rec['name']}' não tem a ferramenta '{raw_name}'.",
                error_key="unknown_tool",
                next_step="Atualize a lista de ferramentas e use um dos nomes publicados.",
            ), "denied"
        cfg = self._tool_cfg(rec, raw_name, tool_def)

        if rec.get("is_memory"):
            action = classify_memory_tool(raw_name, tool_def, (rec.get("tools_config") or {}).get(raw_name))
            dec = policy.decide(ident, action, session_profile=self.store.session_profile,
                                namespace=policy.allowed_namespace(ident))
            allowed_ns = ((ident.get("memory") or {}).get("namespaces") or [])
            if dec.verdict != policy.DENY and allowed_ns:
                # Every path/URI-like argument is checked, not just the first one. A call that
                # does not say where (reading included) could reach everything, so it is refused.
                for ns in extract_namespaces(args) or [None]:
                    if ns is None:
                        dec = policy.decide(ident, action, session_profile=self.store.session_profile)
                        break
                    ns = normal_namespace(ns)
                    if ns is None:
                        dec = policy.Decision(policy.DENY, "memory_namespace")
                        break
                    d_ns = policy.decide(ident, action, session_profile=self.store.session_profile, namespace=ns)
                    if d_ns.verdict == policy.DENY:
                        dec = d_ns
                        break
            if dec.verdict == policy.ALLOW and cfg.get("sensitive"):
                marked = policy.decide(ident, "external_tool_sensitive", session_profile=self.store.session_profile)
                dec = marked if marked.verdict == policy.PAUSE else dec
        else:
            req_scope = cfg.get("scope", "read")
            scope_action = "read_file" if req_scope == "read" else "edit_file"
            dec_scope = policy.decide(ident, scope_action, session_profile=self.store.session_profile)
            if dec_scope.verdict == policy.DENY:
                dec = dec_scope
                action = scope_action
            else:
                action = "external_tool_sensitive" if cfg.get("sensitive") else "external_tool"
                dec = policy.decide(ident, action, session_profile=self.store.session_profile)

        if dec.verdict == policy.DENY:
            return False, envelope.format_ai_error(
                "GH-POL-01", f"Permissão negada para '{full_tool}' ({dec.reason}).",
                error_key=dec.reason,
                next_step=(f"Repita informando o caminho (uri) dentro de: {', '.join(map(str, allowed_ns))}."
                           if dec.reason == "memory_namespace_missing"
                           else "O dono pode ajustar os escopos desta IA na página de permissões."),
            ), "denied"

        result_tag = "allowed"
        if dec.verdict == policy.PAUSE:
            approved = False
            reason = "acao negada pelo dono"
            if approval_handler:
                summary = (
                    f"esquecer memória ({raw_name})"
                    if action == "memory_forget"
                    else f"usar {full_tool} (MCP agregado, sem snapshot automático)"
                )
                frozen = json.loads(json.dumps({k: v for k, v in (args or {}).items() if k != "if_none_match"},
                                               ensure_ascii=False, default=str))
                bind_hash = approvals.args_digest(full_tool, frozen)
                approved, reason = approval_handler(
                    identity_name, action, summary,
                    {"tool": full_tool, "server": str(rec.get("name") or prefix), "args": frozen,
                     "origin": "external_aggregate", "rollback_supported": False},
                )
                if approved and approvals.args_digest(
                        full_tool, {k: v for k, v in (args or {}).items() if k != "if_none_match"}) != bind_hash:
                    approved, reason = False, "Os argumentos mudaram depois do pedido; é preciso uma nova aprovação."
                if approved:
                    args = frozen
            if not approved:
                return False, envelope.format_ai_error(
                    "GH-APR-01",
                    reason or "Pausei porque esta ação de MCP agregado é sensível e o dono decidiu não aprovar.",
                    error_key="approval_denied",
                    next_step="Explique ao dono o que precisa fazer ou ajuste a abordagem.",
                ), "denied"
            result_tag = "approved"

        # Strip Gatehouse delta hint before forwarding args upstream
        fwd_args = {k: v for k, v in (args or {}).items() if k != "if_none_match"}
        call_deadline = min(float(timeout or CALL_TIMEOUT), CALL_TIMEOUT)

        try:
            if rec["transport"] == "http":
                resp = _http_mcp_rpc(
                    rec["url"], "tools/call", {"name": raw_name, "arguments": fwd_args},
                    timeout=call_deadline, auth_header=self._effective_auth(rec),
                    allow_tailnet=bool(rec.get("allow_tailnet")),
                )
            else:
                with self.lock:
                    cl = self._stdio_clients.get(prefix)
                    if cl is not None and cl.command != rec["command"]:
                        cl.close()
                        cl = None
                    if cl is None:
                        cl = _StdioClient(rec["command"])
                        self._stdio_clients[prefix] = cl
                resp = cl.call("tools/call", {"name": raw_name, "arguments": fwd_args}, timeout=call_deadline)
        except AggregateError as exc:
            # Aggregate died mid-session -> hide its tools without breaking MCP session
            with self.lock:
                self._live_down.add(prefix)
                self._tools_cache.pop(prefix, None)
                self._health[prefix] = {
                    "online": False, "status": "offline", "code": exc.code,
                    "error": str(exc), "next_step": exc.next_step,
                }
            if self.on_tools_changed:
                self.on_tools_changed()
            return False, envelope.format_ai_error(
                exc.code if str(exc.code).startswith("GH-") else "GH-AGG-02",
                f"O MCP '{rec['name']}' ficou indisponível durante a chamada: {exc}",
                error_key=exc.code,
                next_step=exc.next_step or "As outras ferramentas continuam funcionando. O dono pode verificar o MCP em Configurações.",
            ), "error"

        if "error" in resp:
            err_obj = resp["error"]
            err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
            return False, envelope.format_ai_error(
                "GH-AGG-03", f"Erro retornado por '{rec['name']}': {err_msg}",
                error_key="upstream_error",
                next_step="Confira os parâmetros da ferramenta usando tool_describe.",
            ), "error"

        unwrapped = _unwrap_upstream_result(resp.get("result") or {})
        unwrapped.setdefault("server", rec["name"])
        return True, unwrapped, result_tag

    def close(self) -> None:
        with self.lock:
            for cl in self._stdio_clients.values():
                cl.close()
            self._stdio_clients.clear()
