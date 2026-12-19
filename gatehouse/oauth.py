"""OAuth 2.1 server for web AIs (Claude, ChatGPT, Gemini).

Features:
  * RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata
    (including path-inserted variants).
  * Dynamic Client Registration (RFC 7591) with public ('none') AND confidential
    ('client_secret_basic' / 'client_secret_post') clients, plus anti-abuse cap.
  * Manual client creation from the app (secret shown once, only hash stored).
  * In-app human approval on /oauth/authorize (no password typed on a public page).
  * PKCE S256 mandatory; short-lived access tokens (1h) + rotating refresh tokens
    with replay detection (reusing a rotated refresh token revokes the whole family).
  * New OAuth identities are created in the 'web' ("Web trabalhando") preset.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import urllib.parse
from collections import deque
from pathlib import Path

from . import audit, keys, policy, private_files, store

ACCESS_TTL = 3600             # 1 hour
REFRESH_TTL = 30 * 86400      # 30 days
CODE_TTL = 300                # 5 minutes
AUTH_REQ_TTL = 600            # 10 minutes
DCR_RATE_PER_MIN = 15
MAX_DCR_CLIENTS = 64
UNUSED_CLIENT_TTL = 86400     # a registration nobody approved in a day is gone
MAX_PENDING_PER_CLIENT = 3    # more requests than that push out the oldest one
DECIDED_GRACE = 120           # the AI's page still reads the outcome for this long
SCOPES = ("mcp", "offline_access")

AUTH_METHODS = ("none", "client_secret_basic", "client_secret_post")


class OAuthError(Exception):
    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def verify_pkce_s256(verifier: str, challenge: str) -> bool:
    # RFC 7636: unreserved ASCII characters only; anything else is a wrong verifier, not a crash.
    if not re.fullmatch(r"[A-Za-z0-9\-._~]{43,128}", verifier or "") or not _valid_s256_challenge(challenge or ""):
        return False
    computed = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return hmac.compare_digest(computed, challenge)


def _valid_s256_challenge(challenge: str) -> bool:
    """RFC 7636: BASE64URL(SHA256(verifier)) without padding = exactly 43 chars."""
    return re.fullmatch(r"[A-Za-z0-9\-_]{43}", challenge) is not None


def _valid_redirect_uri(uri: str) -> bool:
    if not isinstance(uri, str) or len(uri) > 512:
        return False
    p = urllib.parse.urlparse(uri)
    if p.fragment:
        return False
    if p.scheme == "https" and p.netloc:
        return True
    if p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost", "::1"):
        return True
    return False


def _friendly_identity_name(client_name: str, existing: set[str]) -> str:
    low = (client_name or "").lower()
    if "claude" in low or "anthropic" in low:
        base = "web-claude"
    elif "chatgpt" in low or "openai" in low:
        base = "web-chatgpt"
    elif "gemini" in low or "google" in low:
        base = "web-gemini"
    else:
        slug = re.sub(r"[^a-z0-9]+", "-", low).strip("-")[:20] or "ia"
        base = f"web-{slug}"
    if base not in existing and keys.valid_name(base):
        return base
    for i in range(2, 100):
        cand = f"{base[:28]}-{i}"
        if cand not in existing:
            return cand
    return f"web-{secrets.token_hex(4)}"


def _origins(uris) -> set[str]:
    """Where a client receives its codes: scheme://host[:port]. A loopback client picks a new
    port on every run (RFC 8252), so the port does not tell two of them apart."""
    out = set()
    for u in uris or []:
        p = urllib.parse.urlsplit(str(u))
        host = (p.hostname or "").lower()
        if host in ("127.0.0.1", "localhost", "::1"):
            out.add("http://localhost")
        elif host:
            out.add(f"{p.scheme}://{host}" + (f":{p.port}" if p.port and p.port != 443 else ""))
    return out


def _is_own_resource(resource: str, bases) -> bool:
    """RFC 8707: the address the token is for. Ours is <address> or <address>/mcp; some clients
    send it with a trailing slash."""
    try:
        p = urllib.parse.urlsplit(resource)
        if p.scheme not in ("http", "https") or not p.netloc or p.query or p.fragment or p.path.rstrip("/") not in ("", "/mcp"):
            return False
    except ValueError:
        return False
    own = {urllib.parse.urlsplit(b)[:2] for b in bases}
    return not own or (p.scheme, p.netloc.lower()) in {(s, n.lower()) for s, n in own}


def _same_name(a: str, b: str) -> bool:
    return " ".join(str(a or "").split()).casefold() == " ".join(str(b or "").split()).casefold()


def _hosts(origins) -> str:
    return ", ".join(sorted(o.split("://", 1)[-1] for o in origins))


class OAuthServer:
    def __init__(self, st: store.Store, *, on_auth_request=None) -> None:
        self.store = st
        self.home = st.home
        self.path = self.home / "oauth.json"
        self.audit_file = self.home / "audit" / "audit.jsonl"
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)
        self.diag_file = self.home / "logs" / "oauth-diag.log"
        self.diag_file.parent.mkdir(parents=True, exist_ok=True)
        self.on_auth_request = on_auth_request
        self.lock = threading.RLock()
        self._clients: dict[str, dict] = {}
        self._tokens: dict[str, dict] = {}
        self._auth_requests: dict[str, dict] = {}  # in-memory pending approvals
        self._codes: dict[str, dict] = {}          # in-memory single-use auth codes
        self._dcr_hits: deque = deque()
        self._load()

    # ------------------------------------------------------------ persistence
    def _load(self) -> None:
        if not self.path.exists():
            return
        private_files.keep(self.path, self.audit_file)
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except ValueError:
            return
        if isinstance(data, dict):
            self._clients = dict(data.get("clients") or {})
            self._tokens = dict(data.get("tokens") or {})

    def _save(self) -> None:
        payload = {"version": 1, "clients": self._clients, "tokens": self._tokens}
        done = private_files.write_text(self.path, json.dumps(payload, indent=2, ensure_ascii=False))
        private_files.keep(self.path, self.audit_file, done)

    def diag(self, stage: str, **fields) -> None:
        """Stage-by-stage OAuth diagnostic log (never writes secrets/tokens)."""
        safe = {}
        for k, v in fields.items():
            if any(s in k.lower() for s in ("secret", "token", "code", "verifier", "key")):
                continue
            safe[k] = v
        line = json.dumps({"ts": round(time.time(), 3), "stage": stage, **safe}, ensure_ascii=False)
        try:
            self.diag_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.diag_file, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    # ------------------------------------------------------------ discovery
    @staticmethod
    def protected_resource_metadata(base_url: str) -> dict:
        base = base_url.rstrip("/")
        return {
            "resource": f"{base}/mcp",
            "resource_name": "Gatehouse",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": list(SCOPES),
        }

    @staticmethod
    def authorization_server_metadata(base_url: str) -> dict:
        base = base_url.rstrip("/")
        return {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "revocation_endpoint": f"{base}/oauth/revoke",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": list(AUTH_METHODS),
            "scopes_supported": list(SCOPES),
        }

    def _purge(self, now: float) -> None:
        """Forget requests and codes whose time is over, and registrations nobody approved."""
        for rid in [i for i, r in self._auth_requests.items() if now >= r["expires_at"] + DECIDED_GRACE]:
            del self._auth_requests[rid]
        for h in [h for h, c in self._codes.items() if now >= c["expires_at"]]:
            del self._codes[h]
        busy = ({t["client_id"] for t in self._tokens.values()} | {c["client_id"] for c in self._codes.values()}
                | {r["client_id"] for r in self._auth_requests.values() if r["status"] == "pending" and now < r["expires_at"]})
        idle = [cid for cid, c in self._clients.items()
                if not c.get("manual") and not c.get("identity") and not c.get("revoked") and cid not in busy
                and now - float(c.get("created_at") or 0) >= UNUSED_CLIENT_TTL]
        for cid in idle:
            del self._clients[cid]
        if idle:
            self._save()
            audit.record("oauth_unused_clients_expired", file=self.audit_file, count=len(idle))

    # ------------------------------------------------------------ clients (DCR + manual)
    def register_client(self, body: dict, *, manual: bool = False, now: float | None = None) -> tuple[dict, str | None]:
        now = now if now is not None else time.time()
        if not isinstance(body, dict):
            raise OAuthError("invalid_client_metadata", "Corpo JSON inválido.")
        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris or not all(_valid_redirect_uri(u) for u in uris):
            raise OAuthError("invalid_redirect_uri", "Informe ao menos uma redirect_uri HTTPS válida.")
        name = str(body.get("client_name") or "Cliente web").strip()[:80]
        method = str(body.get("token_endpoint_auth_method") or "none").strip()
        if method not in AUTH_METHODS:
            raise OAuthError("invalid_client_metadata", f"Método de autenticação não suportado: {method}")

        with self.lock:
            self._purge(now)
            if not manual:
                while self._dcr_hits and now - self._dcr_hits[0] >= 60:
                    self._dcr_hits.popleft()
                if len(self._dcr_hits) >= DCR_RATE_PER_MIN:
                    raise OAuthError("too_many_requests", "Muitos registros em pouco tempo.", status=429)
                dyn_count = sum(1 for c in self._clients.values() if not c.get("manual") and not c.get("revoked"))
                if dyn_count >= MAX_DCR_CLIENTS:
                    raise OAuthError("invalid_client_metadata", "Limite de clientes dinâmicos atingido.", status=429)
                self._dcr_hits.append(now)

            client_id = ("ghm_" if manual else "ghc_") + secrets.token_urlsafe(18)
            raw_secret = None
            secret_hash = None
            if method in ("client_secret_basic", "client_secret_post"):
                raw_secret = "ghcs_" + secrets.token_urlsafe(32)
                secret_hash = keys.hash_key(raw_secret)

            rec = {
                "client_id": client_id,
                "client_name": name,
                "redirect_uris": list(dict.fromkeys(uris)),
                "token_endpoint_auth_method": method,
                "secret_hash": secret_hash,
                "manual": bool(manual),
                "identity": None,
                "created_at": round(now, 3),
                "revoked": False,
            }
            self._clients[client_id] = rec
            self._save()
            audit.record("oauth_client_registered", who="owner" if manual else "dcr",
                         file=self.audit_file, client_id=client_id, client_name=name,
                         auth_method=method, manual=manual)

        grant_types = body.get("grant_types")
        if not isinstance(grant_types, list) or not grant_types:
            grant_types = ["authorization_code", "refresh_token"]
        else:
            grant_types = [str(g) for g in grant_types if g in ("authorization_code", "refresh_token")] or ["authorization_code", "refresh_token"]
        response_types = body.get("response_types")
        if not isinstance(response_types, list) or not response_types:
            response_types = ["code"]
        else:
            response_types = [str(r) for r in response_types if r == "code"] or ["code"]
        req_scope = str(body.get("scope") or "").strip()

        resp = {
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": rec["redirect_uris"],
            "token_endpoint_auth_method": method,
            "grant_types": grant_types,
            "response_types": response_types,
            "client_id_issued_at": int(now),
        }
        if req_scope:
            resp["scope"] = req_scope
        if raw_secret:
            resp["client_secret"] = raw_secret
            resp["client_secret_expires_at"] = 0
        return resp, raw_secret

    def list_clients(self, *, auto_purge_days: int = 30) -> list[dict]:
        if auto_purge_days > 0:
            self.purge_revoked_clients(older_than_days=auto_purge_days)
        with self.lock:
            self._purge(time.time())
            items = [
                {
                    "client_id": c["client_id"],
                    "client_name": c["client_name"],
                    "redirect_uris": list(c["redirect_uris"]),
                    "token_endpoint_auth_method": c["token_endpoint_auth_method"],
                    "manual": c.get("manual", False),
                    "identity": c.get("identity"),
                    "created_at": c["created_at"],
                    "revoked": c.get("revoked", False),
                    "revoked_at": c.get("revoked_at"),
                }
                for c in self._clients.values()
            ]
            # Active clients always on top, newest first
            items.sort(key=lambda x: (1 if x["revoked"] else 0, -(x.get("created_at") or 0)))
            return items

    def revoke_client(self, client_id: str) -> bool:
        with self.lock:
            c = self._clients.get(client_id)
            if not c:
                return False
            c["revoked"] = True
            c["revoked_at"] = time.time()
            for tok in self._tokens.values():
                if tok["client_id"] == client_id:
                    tok["revoked"] = True
            self._save()
            audit.record("oauth_client_revoked", who="owner", file=self.audit_file, client_id=client_id)
            return True

    def purge_revoked_clients(self, *, older_than_days: int | None = None, now: float | None = None) -> int:
        """Remove revoked OAuth clients (all if older_than_days is None, or older than N days)."""
        ts_now = time.time() if now is None else float(now)
        cutoff = None if older_than_days is None else (ts_now - older_than_days * 86400.0)
        removed_ids: list[str] = []
        with self.lock:
            for cid, c in list(self._clients.items()):
                if not c.get("revoked"):
                    continue
                ref_ts = float(c.get("revoked_at") or c.get("created_at") or 0)
                if cutoff is None or ref_ts < cutoff:
                    removed_ids.append(cid)
                    self._clients.pop(cid, None)
            if removed_ids:
                dead = set(removed_ids)
                for h, tok in list(self._tokens.items()):
                    if tok.get("client_id") in dead:
                        self._tokens.pop(h, None)
                self._save()
                audit.record("oauth_revoked_purged", who="owner", file=self.audit_file,
                             count=len(removed_ids), older_than_days=older_than_days)
        return len(removed_ids)

    def revoke_by_identity(self, identity_name: str) -> int:
        """Revoke all OAuth tokens & clients bound to a removed identity."""
        n = 0
        with self.lock:
            for c in self._clients.values():
                if c.get("identity") == identity_name:
                    c["revoked"] = True
                    c["revoked_at"] = time.time()
                    c["identity"] = None
                    n += 1
            for tok in self._tokens.values():
                if tok.get("identity") == identity_name and not tok.get("revoked"):
                    tok["revoked"] = True
                    n += 1
            if n:
                self._save()
        return n

    # ------------------------------------------------------------ the same AI coming back
    def _known_client(self, name: str, ident: dict) -> tuple[str, set[str]]:
        """(client name, origins) an identity was connected with. Older identities
        carry neither, so they are read from their last registered client."""
        if ident.get("client_name"):
            return ident["client_name"], set(ident.get("client_origins") or [])
        mine = [c for c in self._clients.values()
                if c.get("identity") == name or c["client_id"] == ident.get("client_id")]
        if mine:
            last = max(mine, key=lambda c: float(c.get("created_at") or 0))
            return last["client_name"], _origins(last["redirect_uris"])
        return str(ident.get("label") or ""), set()

    def match_identity(self, client: dict) -> dict:
        """Which identity this client is. kind: new | same | other_origin | revoked.
        Only `same` is reused without asking, and only a client_id already bound to the
        identity is `same`: the name and the addresses of a new client are what it says about
        itself, so even when both coincide the owner is the one who chooses."""
        origins = _origins(client["redirect_uris"])
        res = {"kind": "new", "identity": None, "label": "", "from": _hosts(origins), "known_from": "",
               "registered_at": client.get("created_at")}
        own = client.get("identity")
        idents = {n: i for n, i in self.store.identities().items() if i.get("kind") == "oauth"}
        found = []
        for name, ident in idents.items():
            known_name, known = self._known_client(name, ident)
            if name != own and not _same_name(known_name, client["client_name"]):
                continue
            kind = "revoked" if ident.get("revoked") else "same" if name == own else "other_origin"
            # the client's own identity first, then the same origin, then the latest connected
            found.append((name == own, bool(known) and origins <= known, not ident.get("revoked"),
                          float(ident.get("connected_at") or ident.get("created_at") or 0), name, kind, known))
        if found:
            *_, name, kind, known = max(found, key=lambda f: f[:5])
            res.update(kind=kind, identity=name, label=idents[name].get("label") or name, known_from=_hosts(known))
        return res

    def _retire_previous(self, identity: str, client: dict) -> None:
        """New tokens replace the old ones: one identity, one live connection."""
        tokens = clients = 0
        for tok in self._tokens.values():
            if tok.get("identity") == identity and not tok.get("revoked"):
                tok["revoked"] = True
                tokens += 1
        for c in self._clients.values():
            if c is not client and c.get("identity") == identity:
                c["identity"] = None
                c["replaced_by"] = client["client_id"]
                if not c.get("revoked"):
                    c["revoked"] = True
                    c["revoked_at"] = time.time()
                    clients += 1
        if tokens or clients:
            audit.record("oauth_previous_access_replaced", who=identity, file=self.audit_file,
                         client_id=client["client_id"], access_ended=tokens, clients_ended=clients)

    # ------------------------------------------------------------ authorization (in-app approval)
    def start_authorize(self, params: dict, *, now: float | None = None, bases=()) -> dict:
        now = now if now is not None else time.time()
        client_id = str(params.get("client_id") or "")
        redirect_uri = str(params.get("redirect_uri") or "")
        response_type = str(params.get("response_type") or "")
        challenge = str(params.get("code_challenge") or "")
        challenge_method = str(params.get("code_challenge_method") or "")
        state = str(params.get("state") or "")
        asked = str(params.get("scope") or " ".join(SCOPES)).split()
        scope = " ".join(s for s in SCOPES if s in asked)
        resource = str(params.get("resource") or "")

        with self.lock:
            self._purge(now)
            c = self._clients.get(client_id)
            if not c or c.get("revoked"):
                raise OAuthError("unauthorized_client", "Cliente desconhecido, vencido ou revogado. Próximo passo: conecte de "
                                                        "novo pela IA, para ela se registrar outra vez.")
            # Exact string comparison with a registered redirect_uri
            # (no prefix, no host+path family). A new variant must be registered.
            if redirect_uri not in c["redirect_uris"]:
                raise OAuthError("invalid_request",
                                 "redirect_uri não corresponde exatamente a nenhum endereço cadastrado deste cliente. "
                                 "Próximo passo: cadastre esse endereço exato no cliente (Configurações → Clientes OAuth) "
                                 "ou reconecte a IA para que ela se registre de novo.")
            if response_type != "code":
                raise OAuthError("unsupported_response_type", "Apenas response_type=code é suportado.")
            # PKCE S256 is mandatory for EVERY client, confidential ones included.
            if challenge_method != "S256" or not _valid_s256_challenge(challenge):
                raise OAuthError("invalid_request",
                                 "PKCE S256 é obrigatório para todos os clientes (code_challenge de 43 caracteres "
                                 "base64url e code_challenge_method=S256). Próximo passo: atualize o cliente OAuth "
                                 "para enviar PKCE S256.")

            if "mcp" not in asked:
                raise OAuthError("invalid_scope", "O pedido não inclui o escopo mcp, o único que dá acesso às ferramentas. "
                                                  "Próximo passo: peça os escopos mcp e offline_access.")
            if resource:
                self._check_resource(resource, bases)
            mine = [r for r in self._auth_requests.values() if r["client_id"] == client_id and r["status"] == "pending"]
            for old in mine[:max(0, len(mine) - MAX_PENDING_PER_CLIENT + 1)]:
                old["expires_at"] = min(old["expires_at"], now)  # the owner sees the latest ones

            req_id = "oa_" + secrets.token_hex(8)
            req = {
                "id": req_id,
                "client_id": client_id,
                "client_name": c["client_name"],
                "redirect_uri": redirect_uri,
                "state": state,
                "scope": scope,
                "resource": resource,
                "code_challenge": challenge,
                "status": "pending",
                "redirect_url": None,
                "created_at": round(now, 3),
                "expires_at": round(now + AUTH_REQ_TTL, 3),
            }
            self._auth_requests[req_id] = req

        audit.record("oauth_authorize_requested", who=c["client_name"], file=self.audit_file,
                     request_id=req_id, client_id=client_id)
        if self.on_auth_request:
            try:
                self.on_auth_request(self._public_auth_req(req))
            except Exception:
                pass
        return self._public_auth_req(req)

    @staticmethod
    def _check_resource(resource: str, bases) -> None:
        if not _is_own_resource(resource, bases):
            raise OAuthError("invalid_target", "O pedido é para outro endereço, não para este Gatehouse. "
                                               "Próximo passo: use na IA o endereço que o painel mostra, terminado em /mcp.")

    def _public_auth_req(self, r: dict) -> dict:
        c = self._clients.get(r["client_id"])
        return {
            "match": self.match_identity(c) if c else None,
            "id": r["id"],
            "client_id": r["client_id"],
            "client_name": r["client_name"],
            "scope": r["scope"],
            "status": r["status"],
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
        }

    def pending_auth_requests(self, *, now: float | None = None) -> list[dict]:
        now = now if now is not None else time.time()
        with self.lock:
            out = []
            for r in self._auth_requests.values():
                if r["status"] == "pending" and now < r["expires_at"]:
                    out.append(self._public_auth_req(r))
            return out

    def auth_request_status(self, req_id: str, *, now: float | None = None) -> dict | None:
        now = now if now is not None else time.time()
        with self.lock:
            r = self._auth_requests.get(req_id)
            if not r:
                return None
            if r["status"] == "pending" and now >= r["expires_at"]:
                r["status"] = "expired"
                q = {"error": "access_denied", "error_description": "Tempo esgotado."}
                if r["state"]:
                    q["state"] = r["state"]
                sep = "&" if "?" in r["redirect_uri"] else "?"
                r["redirect_url"] = r["redirect_uri"] + sep + urllib.parse.urlencode(q)
            return {"id": r["id"], "status": r["status"], "redirect_url": r["redirect_url"]}

    def decide_auth_request(self, req_id: str, *, approved: bool, choice: str = "",
                            now: float | None = None) -> dict | None:
        """choice: "reuse" (the AI that already exists) or "new". Empty means the obvious one,
        and is refused when the name is known but the client is not (the owner must choose)."""
        now = now if now is not None else time.time()
        with self.lock:
            r = self._auth_requests.get(req_id)
            if not r or r["status"] != "pending":
                return None
            if now >= r["expires_at"]:
                r["status"] = "expired"
                return None
            c = self._clients.get(r["client_id"])
            if not c or c.get("revoked"):
                approved = False

            sep = "&" if "?" in r["redirect_uri"] else "?"
            if not approved:
                r["status"] = "denied"
                q = {"error": "access_denied", "error_description": "Negado pelo dono no Gatehouse."}
                if r["state"]:
                    q["state"] = r["state"]
                r["redirect_url"] = r["redirect_uri"] + sep + urllib.parse.urlencode(q)
                audit.record("oauth_authorize_denied", who="owner", result="denied",
                             file=self.audit_file, client_id=r["client_id"])
                return {"id": r["id"], "status": "denied", "redirect_url": r["redirect_url"]}

            match = self.match_identity(c)
            if match["kind"] in ("other_origin", "revoked") and choice not in ("reuse", "new"):
                raise OAuthError("identity_choice_required",
                                 f"Já existe uma IA com o nome {c['client_name']}, e este cliente ainda não está ligado a ela. "
                                 "Próximo passo: no cartão do pedido, escolha Usar a existente ou Criar nova.", status=409)
            reuse = match["identity"] if match["kind"] != "new" and choice != "new" else None

            # Do NOT create an active identity in Store yet! Only create it when
            # /oauth/token succeeds, so aborted flows (e.g. Gemini) never leave ghost AIs.
            code = "ghac_" + secrets.token_urlsafe(32)
            self._codes[keys.hash_key(code)] = {
                "client_id": c["client_id"],
                "client_name": c["client_name"],
                "identity": reuse,
                "restore": match["kind"] == "revoked",
                "redirect_uri": r["redirect_uri"],
                "code_challenge": r["code_challenge"],
                "scope": r["scope"],
                "resource": r.get("resource", ""),
                "expires_at": now + CODE_TTL,
            }
            r["status"] = "approved"
            q = {"code": code}
            if r["state"]:
                q["state"] = r["state"]
            r["redirect_url"] = r["redirect_uri"] + sep + urllib.parse.urlencode(q)
            audit.record("oauth_authorize_approved", who="owner", file=self.audit_file,
                         client_id=c["client_id"], client_name=c["client_name"],
                         match=match["kind"], identity=reuse or "")
            return {"id": r["id"], "status": "approved", "identity": reuse,
                    "redirect_url": r["redirect_url"], "code": code}

    # ------------------------------------------------------------ token endpoint
    def _authenticate_client(self, params: dict, auth_header: str | None) -> dict:
        basic_id = basic_secret = None
        if auth_header and auth_header.lower().startswith("basic "):
            try:
                raw = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
                if ":" in raw:
                    basic_id, basic_secret = raw.split(":", 1)
                    basic_id = urllib.parse.unquote(basic_id)
                    basic_secret = urllib.parse.unquote(basic_secret)
            except Exception:
                raise OAuthError("invalid_client", "Cabeçalho Basic inválido.", status=401)

        client_id = basic_id or str(params.get("client_id") or "")
        client_secret = basic_secret if basic_secret is not None else params.get("client_secret")
        c = self._clients.get(client_id)
        if not c or c.get("revoked"):
            raise OAuthError("invalid_client", "Cliente inválido ou revogado.", status=401)

        method = c["token_endpoint_auth_method"]
        if method == "none":
            return c
        if method == "client_secret_basic" and basic_secret is None and not client_secret:
            raise OAuthError("invalid_client", "Segredo do cliente obrigatório.", status=401)
        if not client_secret or not keys.verify(str(client_secret), c.get("secret_hash")):
            raise OAuthError("invalid_client", "Credenciais do cliente inválidas.", status=401)
        return c

    def token(self, params: dict, *, auth_header: str | None = None, now: float | None = None, bases=()) -> dict:
        now = now if now is not None else time.time()
        grant = str(params.get("grant_type") or "")
        with self.lock:
            self._purge(now)
            c = self._authenticate_client(params, auth_header)
            if params.get("resource"):
                self._check_resource(str(params["resource"]), bases)
            if grant == "authorization_code":
                return self._exchange_code(c, params, now)
            if grant == "refresh_token":
                return self._refresh(c, params, now)
            raise OAuthError("unsupported_grant_type", f"grant_type não suportado: {grant}")

    def _issue_tokens(self, client: dict, identity: str, scope: str, family_id: str, now: float,
                      resource: str = "") -> dict:
        tid = "tok_" + secrets.token_hex(8)
        access = "gho_" + secrets.token_urlsafe(32)
        # Without offline_access the AI asked for this hour only: no refresh token.
        refresh = "ghr_" + secrets.token_urlsafe(32) if "offline_access" in scope.split() else ""
        self._tokens[tid] = {
            "id": tid,
            "family_id": family_id,
            "client_id": client["client_id"],
            "identity": identity,
            "access_hash": keys.hash_key(access),
            "access_expires": now + ACCESS_TTL,
            "refresh_hash": keys.hash_key(refresh) if refresh else "",
            "refresh_used": False,
            "refresh_expires": now + REFRESH_TTL,
            "scope": scope,
            "resource": resource,
            "created_at": round(now, 3),
            "revoked": False,
        }
        self._save()
        res = {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL, "scope": scope}
        return {**res, "refresh_token": refresh} if refresh else res

    def _exchange_code(self, client: dict, params: dict, now: float) -> dict:
        code = str(params.get("code") or "")
        verifier = str(params.get("code_verifier") or "")
        redirect_uri = str(params.get("redirect_uri") or "")
        rec = self._codes.pop(keys.hash_key(code), None)
        if not rec or now >= rec["expires_at"]:
            raise OAuthError("invalid_grant", "Código de autorização inválido ou expirado.")
        if rec["client_id"] != client["client_id"]:
            raise OAuthError("invalid_grant", "Código pertence a outro cliente.")
        if redirect_uri != rec["redirect_uri"]:
            raise OAuthError("invalid_grant", "redirect_uri ausente ou diferente da usada na autorização.")
        if not rec.get("code_challenge") or not verify_pkce_s256(verifier, rec["code_challenge"]):
            raise OAuthError("invalid_grant", "Falha na verificação PKCE S256 (code_verifier ausente ou incorreto).")

        # Create the Store identity ONLY now that the token exchange succeeded!
        # The same AI coming back keeps its identity (permissions, folder, limits, history).
        ident_name = rec.get("identity")
        known = self.store.identity(ident_name) if ident_name else None
        if known and known.get("revoked") and not rec.get("restore"):
            raise OAuthError("invalid_grant", "O dono revogou esta IA depois de aprovar o pedido.")
        if known:
            self._retire_previous(ident_name, client)
        else:
            existing = set(self.store.identities())
            ident_name = _friendly_identity_name(client["client_name"], existing)
            self.store.create_identity(ident_name, preset=policy.DEFAULT_PRESET, kind="oauth",
                                       label=client["client_name"], client_id=client["client_id"])
        self.store.bind_oauth_client(ident_name, client_id=client["client_id"], client_name=client["client_name"],
                                     origins=sorted(_origins(client["redirect_uris"])), now=now)
        client["identity"] = ident_name
        self._save()
        rec["identity"] = ident_name
        req_resource = str(params.get("resource") or rec.get("resource") or "")
        family_id = "fam_" + secrets.token_hex(8)
        audit.record("oauth_token_issued", who=rec["identity"], file=self.audit_file,
                     client_id=client["client_id"], grant="authorization_code")
        return self._issue_tokens(client, rec["identity"], rec["scope"], family_id, now, resource=req_resource)

    def _refresh(self, client: dict, params: dict, now: float) -> dict:
        raw_rt = str(params.get("refresh_token") or "")
        if not raw_rt:
            raise OAuthError("invalid_request", "refresh_token obrigatório.")
        cand = keys.hash_key(raw_rt)
        found = None
        for rec in self._tokens.values():
            if hmac.compare_digest(cand, rec["refresh_hash"]):
                found = rec
                break
        if not found or found["client_id"] != client["client_id"]:
            raise OAuthError("invalid_grant", "refresh_token inválido.")
        if found["refresh_used"]:
            # Replay detected! Revoke the ENTIRE token family immediately.
            fam = found["family_id"]
            for rec in self._tokens.values():
                if rec["family_id"] == fam:
                    rec["revoked"] = True
            self._save()
            audit.record("oauth_refresh_replay_detected", who=found["identity"], result="denied",
                         file=self.audit_file, client_id=client["client_id"], family=fam)
            raise OAuthError("invalid_grant", "Replay de refresh_token detectado; sessão revogada.")
        if found["revoked"] or now >= found["refresh_expires"]:
            raise OAuthError("invalid_grant", "refresh_token expirado ou revogado.")

        found["refresh_used"] = True
        found["revoked"] = True  # old access token also superseded on rotation
        audit.record("oauth_token_rotated", who=found["identity"], file=self.audit_file,
                     client_id=client["client_id"])
        return self._issue_tokens(client, found["identity"], found["scope"], found["family_id"], now,
                                   resource=found.get("resource", ""))

    def revoke_token_raw(self, raw_token: str) -> None:
        if not raw_token:
            return
        cand = keys.hash_key(raw_token)
        with self.lock:
            changed = False
            for rec in self._tokens.values():
                if hmac.compare_digest(cand, rec["access_hash"]) or hmac.compare_digest(cand, rec["refresh_hash"]):
                    rec["revoked"] = True
                    changed = True
            if changed:
                self._save()
                audit.record("oauth_token_revoked", who="owner", file=self.audit_file)

    def authenticate_access_token_verbose(self, raw_token: str, *, now: float | None = None) -> tuple[str | None, str]:
        """Validate Bearer access token, returning (identity, reason) without rejecting Gemini resource format."""
        if not raw_token:
            return None, "missing_token"
        if not raw_token.startswith("gho_"):
            return None, "invalid_prefix"
        now = now if now is not None else time.time()
        cand = keys.hash_key(raw_token)
        with self.lock:
            for rec in self._tokens.values():
                if hmac.compare_digest(cand, rec["access_hash"]):
                    if rec["revoked"]:
                        return None, "token_revoked"
                    if now >= rec["access_expires"]:
                        return None, "token_expired"
                    c = self._clients.get(rec["client_id"])
                    if not c or c.get("revoked"):
                        return None, "client_revoked"
                    if "mcp" not in str(rec.get("scope") or "").split():
                        return None, "insufficient_scope"
                    return rec["identity"], "ok"
        return None, "token_not_found"

    def authenticate_access_token(self, raw_token: str, *, now: float | None = None) -> str | None:
        ident, _ = self.authenticate_access_token_verbose(raw_token, now=now)
        return ident

    @staticmethod
    def authorize_waiting_html(req_id: str, client_name: str) -> str:
        safe_name = (client_name or "IA web").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        safe_id = urllib.parse.quote(req_id, safe="")
        return f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gatehouse — Aprovação</title>
<style>
body{{margin:0;background:#070708;color:#f2f2f5;font:15px/1.5 Inter,system-ui,sans-serif;display:grid;place-items:center;min-height:100vh}}
.card{{background:#161618;border:1px solid #26262b;border-radius:14px;padding:28px;max-width:400px;text-align:center}}
h1{{margin:0 0 8px;font-size:20px;font-weight:600}}p{{margin:8px 0;color:#b4b4c0;font-size:14px}}
.dot{{display:inline-block;width:10px;height:10px;border-radius:999px;background:#ff8d3b;margin-right:8px}}
</style></head><body><div class="card">
<h1><span class="dot"></span>Aprovar no Gatehouse</h1>
<p><strong>{safe_name}</strong> quer se conectar ao seu PC.</p>
<p>Abra a janela do aplicativo Gatehouse para aprovar ou negar. Nenhuma senha é digitada aqui.</p>
<p id="st">Aguardando sua decisão…</p>
</div><script>
const id="{safe_id}";
async function poll(){{
  try{{
    const r=await fetch("/oauth/authorize/status?id="+id,{{cache:"no-store"}});
    const d=await r.json();
    if(d.redirect_url){{location.replace(d.redirect_url);return;}}
  }}catch(e){{}}
  setTimeout(poll,1200);
}}
setTimeout(poll,800);
</script></body></html>"""
