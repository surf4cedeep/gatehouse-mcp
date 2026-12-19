"""Permission engine: scopes, presets, session profiles, approval modes,
rate limits and the human-language simulator.

decide() is the single source of truth. The simulator is derived from
decide() over the action catalog, so what it says is what the gate does.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass

SCOPES = ("read", "write", "terminal", "screen", "control")
APPROVAL_MODES = ("always", "sensitive", "none")
MEMORY_MODES = ("none", "read", "readwrite")

ALLOW, PAUSE, DENY = "allow", "pause", "deny"

# action -> (required scope or None, class)
#   free: always runs
#   flow: runs without pause, except in mode "always"
#   sensitive: pauses in modes "always" and "sensitive"
#   floor: destructive, elevation and forget. Pauses in every mode except "none"
# Mode "none" is the owner saying "do not ask me": only elevation
# (run_terminal_elevated) still pauses. The audit log keeps running, and so do undo copies where they are on.
# A mode outside APPROVAL_MODES (old or hand-edited config) counts as "sensitive".
ACTIONS: dict[str, tuple[str | None, str]] = {
    "get_config": (None, "free"),
    "tool_describe": (None, "free"),
    "skill_list": (None, "free"),
    "skill_load": (None, "free"),
    "skill_run": ("terminal", "sensitive"),
    "list_directory": ("read", "flow"),
    "read_file": ("read", "flow"),
    "read_outline": ("read", "flow"),
    "read_lines": ("read", "flow"),
    "search_code": ("read", "flow"),
    "read_chunk": ("read", "flow"),
    "query_context": ("read", "flow"),
    "context_query": ("read", "flow"),
    "create_file": ("write", "flow"),
    "append_file": ("write", "flow"),
    "edit_file": ("write", "flow"),
    "rename_file": ("write", "flow"),          # never overwrites the target
    "overwrite_file": ("write", "sensitive"),
    "delete_file": ("write", "floor"),
    "run_terminal": ("terminal", "sensitive"),
    "read_terminal_log": ("read", "flow"),
    "run_job": ("terminal", "sensitive"),
    "job_status": ("terminal", "flow"),
    "job_cancel": ("terminal", "flow"),
    "run_terminal_elevated": ("terminal", "floor"),
    "screenshot": ("screen", "sensitive"),
    "mouse_click": ("control", "sensitive"),
    "mouse_move": ("control", "sensitive"),
    "key_press": ("control", "sensitive"),
    "type_text": ("control", "sensitive"),
    "memory_read": (None, "flow"),
    "memory_write": (None, "flow"),
    "memory_forget": (None, "floor"),
    "external_tool": (None, "flow"),
    "external_tool_sensitive": (None, "sensitive"),
}

DEFAULT_LIMITS = {"per_minute": 60, "per_hour": 1200, "max_file_bytes": 1 << 20, "terminal_timeout": 120}
TERMINAL_TIMEOUT_MAX = 600

PRESETS: dict[str, dict] = {
    "leitura": {"scopes": ["read"], "memory": "read", "approval": "sensitive"},
    "web": {"scopes": ["read", "write"], "memory": "readwrite", "approval": "sensitive"},
    "dev": {"scopes": ["read", "write", "terminal"], "memory": "readwrite", "approval": "sensitive"},
    "total": {"scopes": list(SCOPES), "memory": "readwrite", "approval": "always"},
    "memoria": {"scopes": [], "memory": "readwrite", "approval": "sensitive"},
}
DEFAULT_PRESET = "web"
PRESET_LABELS = {
    "pt": {"leitura": "Só leitura", "web": "Web trabalhando", "dev": "Programador",
           "total": "Total (com aprovação)", "memoria": "Só memória", "custom": "Personalizado"},
    "en": {"leitura": "Read only", "web": "Web working", "dev": "Developer",
           "total": "Full (with approval)", "memoria": "Memory only", "custom": "Custom"},
}

# session profile = a cap applied instantly to every AI
SESSION_PROFILES = {
    "leitura": {"read"},
    "escrita": {"read", "write"},
    "total": set(SCOPES),
}
DEFAULT_SESSION_PROFILE = "total"


def keeps_undo(identity: dict | None) -> bool:
    """Does this AI's change keep an undo copy? New AIs are created with it off. A record
    without the field is from before the switch existed, when the copy was always made."""
    return bool(identity) and identity.get("undo_copies", True) is not False


def identity_from_preset(preset: str) -> dict:
    p = PRESETS[preset]
    return {
        "preset": preset,
        "scopes": list(p["scopes"]),
        "approval": p["approval"],
        "memory": {"mode": p["memory"], "namespaces": []},
        "limits": dict(DEFAULT_LIMITS),
        "subfolder": "",
        "paused": False,
        "revoked": False,
        "expires_at": None,
        "allowlist": [],
    }


RATE_LIMIT_TIERS: dict[str, dict[str, int]] = {
    "contido": {"per_minute": 10, "per_hour": 200},
    "padrao": {"per_minute": 60, "per_hour": 1200},
    "alto": {"per_minute": 300, "per_hour": 6000},
    "sem_limite": {"per_minute": 0, "per_hour": 0},
}


@dataclass(frozen=True)
class Decision:
    verdict: str
    reason: str  # stable code; humanized by the UI / simulator
    retry_after: int = 0

    @property
    def allowed(self) -> bool:
        return self.verdict == ALLOW


def effective_scopes(identity: dict, session_profile: str) -> set[str]:
    cap = SESSION_PROFILES.get(session_profile, SESSION_PROFILES["leitura"])
    return set(identity.get("scopes", [])) & cap


def allowed_namespace(identity: dict) -> str | None:
    """A namespace this AI may use, for asking decide() about the action alone (is memory
    open to this AI at all?) when the call's own namespaces are checked one by one."""
    ns = (identity.get("memory") or {}).get("namespaces") or []
    return str(ns[0]) if ns else None


def decide(identity: dict, action: str, *, session_profile: str = DEFAULT_SESSION_PROFILE,
           namespace: str | None = None, now: float | None = None) -> Decision:
    if action not in ACTIONS:
        return Decision(DENY, "unknown_action")
    if identity.get("revoked"):
        return Decision(DENY, "revoked")
    exp = identity.get("expires_at")
    if exp and (now or time.time()) >= exp:
        return Decision(DENY, "expired")
    if identity.get("paused"):
        return Decision(DENY, "paused")

    scope, klass = ACTIONS[action]
    if scope and scope not in effective_scopes(identity, session_profile):
        if scope in identity.get("scopes", []):
            return Decision(DENY, "session_profile")
        return Decision(DENY, f"no_scope_{scope}")

    if action.startswith("memory_"):
        mem = identity.get("memory", {}) or {}
        mode = mem.get("mode", "none")
        if mode == "none":
            return Decision(DENY, "no_memory")
        if action in ("memory_write", "memory_forget") and mode != "readwrite":
            return Decision(DENY, "memory_read_only")
        allowed_ns = mem.get("namespaces") or []
        if allowed_ns and namespace is None:
            return Decision(DENY, "memory_namespace_missing")  # unknown place: closed
        if allowed_ns and not any(
                namespace == ns or namespace.startswith(ns.rstrip("/") + "/") for ns in allowed_ns):
            return Decision(DENY, "memory_namespace")

    if action == "run_terminal_elevated" and session_profile != "total":
        return Decision(DENY, "elevated_needs_total")

    mode = identity.get("approval")
    if mode not in APPROVAL_MODES:
        mode = "sensitive"
    if klass == "free":
        return Decision(ALLOW, "ok")
    if mode == "none":
        if action == "run_terminal_elevated":
            return Decision(PAUSE, "floor")
        return Decision(ALLOW, "ok")
    if klass == "floor":
        return Decision(PAUSE, "floor")
    if mode == "always":
        return Decision(PAUSE, "mode_always")
    if klass == "sensitive" and mode == "sensitive":
        return Decision(PAUSE, "sensitive")
    return Decision(ALLOW, "ok")


class RateLimiter:
    """Sliding windows per identity (minute + hour)."""

    def __init__(self) -> None:
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def check(self, name: str, limits: dict, now: float | None = None) -> Decision:
        now = now if now is not None else time.monotonic()
        per_min = int(limits.get("per_minute", DEFAULT_LIMITS["per_minute"]))
        per_hour = int(limits.get("per_hour", DEFAULT_LIMITS["per_hour"]))
        with self._lock:
            q = self._hits.setdefault(name, deque())
            while q and now - q[0] >= 3600:
                q.popleft()
            if per_min > 0:
                min_hits = [t for t in q if now - t < 60]
                if len(min_hits) >= per_min:
                    wait_s = max(1, int(60 - (now - min_hits[0])) + 1)
                    return Decision(DENY, "rate_minute", retry_after=wait_s)
            if per_hour > 0 and len(q) >= per_hour:
                wait_s = max(1, int(3600 - (now - q[0])) + 1)
                return Decision(DENY, "rate_hour", retry_after=wait_s)
            q.append(now)
        return Decision(ALLOW, "ok")


# ---------------------------------------------------------------- simulator

ACTION_TEXT = {
    "pt": {
        "list_directory": "ver pastas", "read_file": "ler arquivos", "create_file": "criar arquivos",
        "append_file": "acrescentar a arquivos", "edit_file": "editar arquivos (com cópia antes)",
        "rename_file": "renomear sem sobrescrever", "overwrite_file": "sobrescrever arquivos",
        "delete_file": "apagar arquivos", "run_terminal": "usar o terminal",
        "run_job": "rodar tarefas longas", "run_terminal_elevated": "rodar como administrador (UAC)",
        "screenshot": "ver a tela", "mouse_click": "controlar mouse e teclado",
        "memory_read": "ler sua memória", "memory_write": "escrever na sua memória",
        "memory_forget": "esquecer memórias", "external_tool_sensitive": "ferramentas sensíveis",
    },
    "en": {
        "list_directory": "browse folders", "read_file": "read files", "create_file": "create files",
        "append_file": "append to files", "edit_file": "edit files (with a copy first)",
        "rename_file": "rename without overwriting", "overwrite_file": "overwrite files",
        "delete_file": "delete files", "run_terminal": "use the terminal",
        "run_job": "run long tasks", "run_terminal_elevated": "run as administrator (UAC)",
        "screenshot": "see the screen", "mouse_click": "control mouse and keyboard",
        "memory_read": "read your memory", "memory_write": "write to your memory",
        "memory_forget": "forget memories", "external_tool_sensitive": "sensitive tools",
    },
}
SIM_HEAD = {
    "pt": {"allow": "Faz sozinha: ", "pause": "Pede sua aprovação para: ", "deny": "Não pode: ",
           "paused": "Está pausada: não faz nada até você retomar.",
           "revoked": "Acesso revogado: não faz nada.", "expired": "A chave expirou: não faz nada.",
           "where": "Trabalha só dentro de: ", "edit": "editar arquivos (sem cópia antes)",
           "no_undo": "Sem desfazer: as alterações desta IA não podem ser revertidas."},
    "en": {"allow": "Does on its own: ", "pause": "Asks your approval to: ", "deny": "Cannot: ",
           "paused": "Paused: does nothing until you resume.",
           "revoked": "Access revoked: does nothing.", "expired": "Key expired: does nothing.",
           "where": "Works only inside: ", "edit": "edit files (no copy first)",
           "no_undo": "No undo: this AI's changes cannot be reverted."},
}


def simulate(identity: dict, *, session_profile: str = DEFAULT_SESSION_PROFILE,
             root: str | None = None, lang: str = "pt") -> dict:
    """Human answer to 'What can this AI do?', derived from decide()."""
    lang = lang if lang in ACTION_TEXT else "pt"
    texts, head = ACTION_TEXT[lang], SIM_HEAD[lang]
    if not keeps_undo(identity):
        texts = {**texts, "edit_file": head["edit"]}
    groups = {ALLOW: [], PAUSE: [], DENY: []}
    ns = allowed_namespace(identity)
    for action, text in texts.items():
        groups[decide(identity, action, session_profile=session_profile, namespace=ns).verdict].append(text)
    lines = []
    d = decide(identity, "read_file", session_profile=session_profile)
    if d.reason in ("revoked", "expired", "paused"):
        return {"lines": [head[d.reason]], "groups": groups}
    if root:
        sub = identity.get("subfolder") or ""
        lines.append(head["where"] + (root.rstrip("\\/") + ("\\" + sub if sub else "")))
    for verdict in (ALLOW, PAUSE, DENY):
        if groups[verdict]:
            lines.append(head[verdict] + ", ".join(groups[verdict]) + ".")
    if not keeps_undo(identity):
        lines.append(head["no_undo"])
    return {"lines": lines, "groups": groups}
