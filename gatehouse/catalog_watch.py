"""Live tool catalog.

Web clients keep the tool list they fetched when they connected. This module knows, per
AI, which catalog exists now and which one the client last listed, so the server can
announce a change and the panel can show the exact fix when a client ignores it.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from . import envelope

GRACE_SECONDS = 20.0   # time a client gets to refresh by itself after a change
IDLE_SECONDS = 120.0   # a tool looked up and still not used after this is worth a hint

CLIENTS = {
    "claude": ("Claude", "https://claude.ai/customize/connectors", "Personalizar → Conectores → Gatehouse"),
    "chatgpt": ("ChatGPT", "https://chatgpt.com/plugins", "Plugins → Gatehouse"),
    "gemini": ("Gemini", "https://gemini.google.com/", "Configurações → Apps conectados → Gatehouse"),
}


def tools_etag(tools: list[dict]) -> str:
    return envelope.sha256_short(json.dumps(tools, sort_keys=True, ensure_ascii=False))


def client_kind(*hints: str) -> str:
    text = " ".join(str(h or "") for h in hints).lower()
    for kind, words in (("claude", ("claude", "anthropic")), ("chatgpt", ("chatgpt", "openai", "gpt")),
                        ("gemini", ("gemini", "google"))):
        if any(w in text for w in words):
            return kind
    return ""


class CatalogWatch:
    def __init__(self, home: Path) -> None:
        self.path = home / "cache" / "catalog_seen.json"
        self._lock = threading.RLock()
        self._started = time.time()
        self._now: dict[str, dict] = {}   # identity -> {"sig", "etag", "names"}
        self._use: dict[str, dict] = {}   # identity -> signals since the last change
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self._seen: dict[str, dict] = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            self._seen = {}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._seen, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.path)
        except OSError:
            pass  # only a hint for the panel; the next listing writes it again

    def _signals(self, identity: str) -> dict:
        return self._use.setdefault(identity, {
            "changed_at": self._started, "added": set(), "used": set(), "looked_up": {},
            "asked_config_at": 0.0, "last_call_at": 0.0})

    def update(self, identity: str, tools: list[dict], *, state: str = "") -> bool:
        """Record the catalog of now. True when it changed since the last time."""
        etag = tools_etag(tools)
        sig = f"{etag}:{state}"
        names = [t["name"] for t in tools]
        with self._lock:
            before = self._now.get(identity)
            self._now[identity] = {"sig": sig, "etag": etag, "names": names}
            if before is None or before["sig"] == sig:
                return False
            use = self._signals(identity)
            use["changed_at"] = time.time()
            use["added"] = set(names) - set(before["names"])
            use["used"] -= use["added"]
            return True

    def forget_missing(self, alive: set[str]) -> list[str]:
        """Drop identities that no longer exist; returns the ones dropped."""
        with self._lock:
            gone = [n for n in self._now if n not in alive]
            for name in gone:
                self._now.pop(name, None)
                self._use.pop(name, None)
                if self._seen.pop(name, None):
                    self._save()
            return gone

    def listed(self, identity: str, tools: list[dict]) -> None:
        """The client fetched tools/list: it now holds this catalog."""
        etag = tools_etag(tools)
        with self._lock:
            if (self._seen.get(identity) or {}).get("etag") != etag:
                self._seen[identity] = {"etag": etag, "names": [t["name"] for t in tools], "ts": round(time.time(), 3)}
                self._save()

    def called(self, identity: str, tool: str, args: dict) -> None:
        now = time.time()
        with self._lock:
            use = self._signals(identity)
            use["last_call_at"] = now
            use["used"].add(tool)
            use["looked_up"].pop(tool, None)
            if tool == "tool_describe":
                name = str((args or {}).get("name") or "")
                if name and name not in use["used"]:
                    use["looked_up"].setdefault(name, now)
            elif tool == "get_config":
                use["asked_config_at"] = now

    def dismiss(self, identity: str) -> None:
        """The owner says it is solved: trust the current catalog until the next change."""
        with self._lock:
            cur = self._now.get(identity)
            if cur:
                self._seen[identity] = {"etag": cur["etag"], "names": list(cur["names"]), "ts": round(time.time(), 3)}
                self._save()
            use = self._signals(identity)
            use["added"], use["looked_up"] = set(), {}

    def not_listed(self, identity: str) -> list[str]:
        """Tools of the current catalog that the client has never seen."""
        with self._lock:
            cur, seen = self._now.get(identity), self._seen.get(identity)
            if not cur or not seen:
                return []
            return [n for n in cur["names"] if n not in set(seen["names"])]

    def problem(self, identity: str, *, now: float | None = None) -> tuple[str, list[str]] | None:
        """("old_list" | "tool_off", tools) when the client looks out of date."""
        now = time.time() if now is None else now
        with self._lock:
            cur = self._now.get(identity)
            if not cur:
                return None
            use = self._signals(identity)
            missing = self.not_listed(identity)
            if missing and use["last_call_at"] - use["changed_at"] >= GRACE_SECONDS:
                return "old_list", missing
            names = set(cur["names"])
            idle = [t for t, ts in use["looked_up"].items() if t in names and now - ts >= IDLE_SECONDS]
            if use["asked_config_at"] > use["changed_at"] and now - use["asked_config_at"] >= IDLE_SECONDS:
                idle += [t for t in use["added"] if t in names and t not in use["used"] and t not in idle]
            return ("tool_off", sorted(idle)) if idle else None

    def advice(self, identity: str, *hints: str, now: float | None = None) -> dict | None:
        """The guided fix the panel shows on the AI's page, or None."""
        found = self.problem(identity, now=now)
        if not found:
            return None
        reason, tools = found
        kind = client_kind(identity, *hints)
        label = CLIENTS[kind][0] if kind else next((h for h in hints if h), identity)
        shown = ", ".join(tools[:4]) + (f" +{len(tools) - 4}" if len(tools) > 4 else "")
        if reason == "old_list":
            title = f"{label} ainda não viu as ferramentas novas"
            text = f"{label} continua com a lista antiga e não enxerga: {shown}."
        else:
            title = f"{label} pode estar com uma ferramenta desligada"
            text = f"{label} consultou, mas não usou: {shown}. Se disser que não consegue, o interruptor do lado de lá está desligado."
        steps = [{"claude": "Abra Personalizar → Conectores → Gatehouse.",
                  "chatgpt": "Abra Plugins → Gatehouse.",
                  "gemini": "Abra Configurações → Apps conectados → Gatehouse."}.get(
                      kind, "Abra as configurações de conectores do seu aplicativo e escolha Gatehouse.")]
        steps.append("Clique em Atualizar, se houver, e ligue as ferramentas citadas acima.")
        steps.append("Volte à conversa e peça de novo. Se continuar igual, comece uma conversa nova.")
        return {"reason": reason, "client": kind, "client_label": label, "title": title, "text": text,
                "steps": steps, "tools": tools, "can_open": bool(kind)}

    def notice_for_model(self, identity: str, *hints: str) -> str:
        """What the AI should tell the owner instead of just declaring it cannot."""
        kind = client_kind(identity, *hints)
        where = CLIENTS[kind][2] if kind else "nas configurações de conectores do seu aplicativo"
        unseen = self.not_listed(identity)
        new = f"Ferramentas liberadas que seu aplicativo ainda não listou: {', '.join(unseen)}. " if unseen else ""
        return (f"{new}Se faltar uma ferramenta na sua lista, não diga só que não consegue: "
                f"peça ao dono \"ligue <ferramenta> nas configurações do conector\" ({where}).")
