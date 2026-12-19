"""Self-test ('Verificar instalação') and session replay (spec 4.7)."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import audit, keys, store


def _http_probe(url: str, *, headers: dict | None = None, timeout: float = 3.0) -> tuple[int, bytes, float]:
    t0 = time.monotonic()
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(65536)
            return r.status, body, round((time.monotonic() - t0) * 1000, 1)
    except urllib.error.HTTPError as e:
        return e.code, e.read(4096), round((time.monotonic() - t0) * 1000, 1)
    except Exception:
        return 0, b"", round((time.monotonic() - t0) * 1000, 1)


def run_selftest(base_url: str, st: store.Store, *, agg=None, net=None) -> dict:
    """Run real end-to-end installation verification checks."""
    base = base_url.rstrip("/")
    checks = []

    # 1. Local HTTP server health + measured latency
    code, _, ms = _http_probe(base + "/health")
    checks.append({
        "id": "server",
        "title": "Servidor local",
        "ok": code == 200,
        "detail": f"respondendo em {ms} ms" if code == 200 else "servidor não respondeu",
        "latency_ms": ms if code == 200 else None,
    })

    # 2. Keys consistency (chaves.txt vs config.json)
    fk = keys.read_keys_file(st.keys_path)
    admin_ok = "admin" in fk and keys.verify(fk["admin"], st.config["admin"].get("key_hash"))
    desynced = []
    for name, ident in st.config["identities"].items():
        if ident.get("kind", "key") == "key" and name in fk:
            if not keys.verify(fk[name], ident.get("key_hash")):
                desynced.append(name)
    checks.append({
        "id": "keys_sync",
        "title": "Consistência de chaves",
        "ok": admin_ok and not desynced,
        "detail": "chaves.txt e config.json sincronizados" if (admin_ok and not desynced)
                  else f"divergência detectada ({len(desynced) + (0 if admin_ok else 1)})",
        "fix": None if (admin_ok and not desynced) else "resync_keys",
        "fix_label": None if (admin_ok and not desynced) else "Sincronizar chaves",
    })

    # 3. Approved root folder
    root_ok = bool(st.root) and Path(st.root).is_dir()
    checks.append({
        "id": "root_folder",
        "title": "Pasta raiz aprovada",
        "ok": root_ok,
        "detail": st.root if root_ok else "nenhuma pasta configurada",
        "fix": None if root_ok else "set_root",
        "fix_label": None if root_ok else "Escolher pasta",
    })

    # 4. OAuth 2.1 discovery
    c1, b1, _ = _http_probe(base + "/.well-known/oauth-protected-resource")
    c2, b2, _ = _http_probe(base + "/.well-known/oauth-authorization-server")
    disc_ok = c1 == 200 and c2 == 200 and b"authorization_endpoint" in b2
    checks.append({
        "id": "oauth_discovery",
        "title": "Discovery OAuth 2.1",
        "ok": disc_ok,
        "detail": "endpoints prontos para Claude, ChatGPT e Gemini" if disc_ok else f"falha ({c1}/{c2})",
    })

    # 5. App closed to public internet (404 by construction)
    cp1, _, _ = _http_probe(base + "/", headers={"X-Gatehouse-Port": "public"})
    cp2, _, _ = _http_probe(base + "/api/state", headers={"X-Gatehouse-Port": "public"})
    pub_closed = (cp1 == 404 and cp2 == 404)
    checks.append({
        "id": "public_port_closed",
        "title": "App fechado para a internet pública",
        "ok": pub_closed,
        "detail": "porta pública retorna 404 para o app" if pub_closed else f"ALERTA: retornou {cp1}/{cp2}",
    })

    # 6. Network transport
    if net is not None:
        ns = net.status()
        net_ok = bool(ns.get("running") or ns.get("complete") or ns.get("transport") == "local")
        net_fix = "repair_routes" if ns.get("partial") else (None if net_ok else "open_network")
        net_fix_lbl = "Corrigir rotas" if ns.get("partial") else (None if net_ok else "Conectar rede")
        checks.append({
            "id": "network",
            "title": f"Rede ({ns.get('transport', 'tsnet')})",
            "ok": net_ok,
            "detail": ns.get("public_url") or ns.get("status_explanation") or ns.get("backend_state") or "local",
            "fix": net_fix,
            "fix_label": net_fix_lbl,
        })

    # 7. Memory gate (OpenViking)
    if agg is not None:
        ms_mem = agg.memory_status()
        checks.append({
            "id": "memory",
            "title": "Portão de memória (OpenViking)",
            "ok": bool(ms_mem.get("online")),
            "detail": f"online ({ms_mem.get('tools_count')} ferramentas · {ms_mem.get('latency_ms')} ms)"
                      if ms_mem.get("online") else "offline (arquivos continuam ativos)",
            "optional": True,
        })

    critical_ok = all(c["ok"] for c in checks if not c.get("optional"))
    return {"ok": critical_ok, "checks": checks, "ts": round(time.time(), 3)}


def session_replay(home: Path, *, who: str | None = None, limit: int = 100) -> list[dict]:
    """Chronological timeline of an AI session from the append-only audit log."""
    entries = audit.read_all(home / "audit" / "audit.jsonl")
    if who:
        entries = [e for e in entries if e.get("who") == who or (e.get("details") or {}).get("identity") == who]
    return entries[-limit:]
