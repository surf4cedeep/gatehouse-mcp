"""Real-time human approval queue.

Sensitive and safety-floor actions pause the AI's tool call and create a compact
pending request for the owner. The owner approves or denies in the app; timeout
always defaults to denied.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from pathlib import Path

from . import audit, call_link, command_scripts

DEFAULT_APPROVAL_TIMEOUT = 120.0
MAX_HISTORY = 100
CARD_PAGE_CHARS = 64 * 1024            # the card shows one page at a time, every page reachable
MAX_INDENTED_CHARS = 4 * 1024 * 1024   # above this the text is shown without indentation
MAX_CARD_CHARS = 16 * 1024 * 1024      # above this nothing is shown, so nothing can be approved
TOO_BIG_CAUSE = "Os argumentos deste pedido são grandes demais para mostrar por inteiro, então não dá para aprovar."
TOO_BIG_NEXT = "Negue e peça à IA para dividir a ação em partes menores."
LATE_NOTE = "decidida após o cliente desistir"
LATE_REASON = ("A IA desistiu de esperar antes da decisão do dono, e a ação não foi executada. "
               "Próximo passo: peça de novo, se ainda precisar.")


def args_digest(tool: str, args, seals: list | None = None) -> str:
    """Binding hash of exactly what the owner sees: tool + full arguments (canonical JSON), and
    the content of the scripts shown on the card when the command runs any."""
    seen = {"tool": str(tool or ""), "args": args if args is not None else {}}
    if seals:
        seen["scripts"] = seals
    blob = json.dumps(seen,
                      sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def card_text(args) -> str | None:
    """The full arguments as the owner reads them, or None when they cannot be shown.
    Indentation is dropped when it would blow the text up (deep nesting)."""
    opts = {"ensure_ascii": False, "sort_keys": True, "default": str}
    parts, size = [], 0
    try:
        for chunk in json.JSONEncoder(indent=1, **opts).iterencode(args):
            parts.append(chunk)
            size += len(chunk)
            if size > MAX_INDENTED_CHARS:
                break
        else:
            return "".join(parts)
        text = json.dumps(args, **opts)
    except (TypeError, ValueError, RecursionError):
        return None
    return text if len(text) <= MAX_CARD_CHARS else None


def _pages(text: str) -> int:
    return max(1, -(-len(text) // CARD_PAGE_CHARS))


def script_block(script: dict) -> str:
    """Why this script cannot be shown, as the owner reads it ('' when it can)."""
    return " ".join(script["why"]) if script.get("why") else ""


class ApprovalRefused(Exception):
    """decide() refused: expired, already decided, or the hash does not match the card."""

    def __init__(self, code: str, message: str, next_step: str) -> None:
        super().__init__(message)
        self.code = code
        self.next_step = next_step


class ApprovalQueue:
    def __init__(self, home: Path, *, default_timeout: float = DEFAULT_APPROVAL_TIMEOUT,
                 on_new=None) -> None:
        self.home = home
        self.default_timeout = default_timeout
        self.on_new = on_new
        self.audit_file = home / "audit" / "audit.jsonl"
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._pending: dict[str, dict] = {}
        self._history: list[dict] = []

    @staticmethod
    def _public(item: dict) -> dict:
        return {
            "id": item["id"],
            "who": item["who"],
            "action": item["action"],
            "summary": item["summary"],
            "details": item["details"],
            "status": item["status"],
            "created_at": item["created_at"],
            "expires_at": item["expires_at"],
            "decided_at": item.get("decided_at"),
            "args_hash": item.get("args_hash", ""),
            "client_gone": bool(item.get("late") or (item.get("link") and item["link"].gone())),
        }

    def _mark_late(self, item: dict, by: str) -> None:
        """The client gave up before the decision: it is recorded and nothing runs, because
        nobody is left to receive the result and the AI may already have asked again.
        The status says so: a request that did not run is never left as "approved"."""
        decision = "approved" if item["approved"] else "denied"
        item["late"] = True
        item["status"] = "late"
        item["approved"] = False
        item["reason"] = LATE_REASON
        audit.record("approval_decided_late", who=by, result=item["status"], file=self.audit_file,
                     request_id=item["id"], target=item["who"], args_hash=item["args_hash"][:16], action=item["action"],
                     decision=decision, note=LATE_NOTE, executed=False)

    def request(self, who: str, action: str, summary: str, details: dict | None = None,
                *, timeout: float | None = None) -> tuple[bool, str]:
        """Pause the caller until the owner approves/denies or timeout expires."""
        wait = self.default_timeout if timeout is None else float(timeout)
        now = time.time()
        req_id = f"apr_{int(now)}_{secrets.token_hex(4)}"
        ev = threading.Event()
        det = dict(details or {})
        # Informed approval: the card carries identity, server, tool,
        # FULL arguments and real reversibility; the decision binds to their exact hash.
        bound_args = det.pop("args", {})
        scripts = det.pop("scripts", None) or []
        a_hash = args_digest(det.get("tool", action), bound_args, command_scripts.seals(scripts))
        if scripts:
            det["scripts"] = [{"path": s["path"], "size": s["size"], "hash": s["sha"][:12], "blocked": script_block(s),
                               "text": "" if s["why"] else s["text"][:CARD_PAGE_CHARS], "pages": 1 if s["why"] else _pages(s["text"])}
                              for s in scripts]
        full = card_text(bound_args)
        det["args_text"] = (full or "")[:CARD_PAGE_CHARS]
        det["args_pages"] = _pages(full or "")
        if full is None:
            det["args_blocked"] = f"{TOO_BIG_CAUSE} {TOO_BIG_NEXT}"
        det.setdefault("server", "Gatehouse")
        det.setdefault("rollback_supported", False)
        item = {
            "id": req_id,
            "who": who,
            "action": action,
            "summary": summary,
            "details": det,
            "args_hash": a_hash,
            "args_full": full,
            "scripts": scripts,
            "status": "pending",
            "approved": False,
            "reason": "acao negada pelo dono",
            "created_at": round(now, 3),
            "expires_at": round(now + wait, 3),
            "decided_at": None,
            "event": ev,
            "link": call_link.current(),
        }
        with self._lock:
            self._pending[req_id] = item
        audit.record("approval_requested", who=who, file=self.audit_file,
                     request_id=req_id, args_hash=a_hash[:16], action=action)
        if self.on_new:
            try:
                self.on_new(self._public(item))
            except Exception as exc:
                # The request stays pending and visible in the app; only the notice failed.
                audit.record("approval_notice_failed", who=who, result="error", file=self.audit_file,
                             request_id=req_id, action=action, error=type(exc).__name__)

        link = item["link"]
        if link:
            link.wait_for_owner()
        ev.wait(timeout=wait)
        if link:
            link.resume()
        with self._lock:
            self._pending.pop(req_id, None)
            if item["approved"] and link and link.gone():  # left in the instant of the decision
                self._mark_late(item, "owner")
            if item["status"] == "pending":
                item["status"] = "timeout"
                item["approved"] = False
                item["reason"] = "tempo esgotado — acao negada"
                item["decided_at"] = round(time.time(), 3)
                audit.record("approval_timeout", who=who, result="denied",
                             file=self.audit_file, request_id=req_id, action=action,
                             client_gone=bool(link and link.gone()))
            done = self._public(item)
            if scripts:  # the record keeps which scripts, not their content
                done["details"] = {**det, "scripts": [{**s, "text": ""} for s in det["scripts"]]}
            self._history.append(done)
            if len(self._history) > MAX_HISTORY:
                self._history = self._history[-MAX_HISTORY:]
            return bool(item["approved"]), str(item["reason"])

    def decide(self, req_id: str, *, approved: bool, by: str = "owner", args_hash: str = "",
               now: float | None = None) -> dict | None:
        """Owner decision. Returns None when the request is unknown. An APPROVAL is valid
        only before expires_at and only for the exact args hash shown on the card
        (ApprovalRefused otherwise). A denial always goes through while pending."""
        with self._lock:
            item = self._pending.get(req_id)
            if not item:
                return None
            if item["status"] != "pending":
                raise ApprovalRefused("approval_already_decided",
                                      "Este pedido já foi decidido ou expirou.",
                                      "Atualize a tela; se a IA ainda precisar, ela fará um novo pedido.")
            t_now = time.time() if now is None else float(now)
            if approved and t_now >= float(item["expires_at"]):
                item["status"] = "timeout"
                item["approved"] = False
                item["reason"] = "tempo esgotado — acao negada"
                item["decided_at"] = round(t_now, 3)
                item["event"].set()
                audit.record("approval_refused_expired", who=by, file=self.audit_file,
                             request_id=req_id, target=item["who"], args_hash=item["args_hash"][:16], action=item["action"])
                raise ApprovalRefused("approval_expired",
                                      "O pedido expirou antes da aprovação; nada foi executado.",
                                      "Peça à IA para tentar de novo; um novo pedido aparecerá para você decidir.")
            if approved and str(args_hash or "") != item["args_hash"]:
                audit.record("approval_refused_hash", who=by, file=self.audit_file,
                             request_id=req_id, target=item["who"], args_hash=item["args_hash"][:16], action=item["action"])
                raise ApprovalRefused("approval_args_mismatch",
                                      "A aprovação não corresponde aos argumentos deste pedido; nada foi executado.",
                                      "Atualize a tela e confira os argumentos mostrados antes de aprovar.")
            if approved and item["args_full"] is None:
                audit.record("approval_refused_unshown", who=by, file=self.audit_file,
                             request_id=req_id, target=item["who"], args_hash=item["args_hash"][:16], action=item["action"])
                raise ApprovalRefused("approval_args_not_shown", TOO_BIG_CAUSE, TOO_BIG_NEXT)
            hidden = next((s for s in item["scripts"] if s["why"]), None)
            if approved and hidden:
                audit.record("approval_refused_unshown", who=by, file=self.audit_file,
                             request_id=req_id, target=item["who"], args_hash=item["args_hash"][:16], action=item["action"])
                raise ApprovalRefused("approval_script_not_shown", *hidden["why"])
            item["approved"] = bool(approved)
            item["decided_at"] = round(time.time(), 3)
            if item["link"] and item["link"].gone():
                self._mark_late(item, by)
            else:
                item["status"] = "approved" if approved else "denied"
                item["reason"] = "ok" if approved else "acao negada pelo dono"
                audit.record("approval_decided", who=by, result=item["status"],
                             file=self.audit_file, request_id=req_id,
                             target=item["who"], args_hash=item["args_hash"][:16], action=item["action"])
            res = self._public(item)
            item["event"].set()
            return res

    def args_page(self, req_id: str, page: int, part: int = 0) -> dict | None:
        """One page of the full arguments (part 0) or of a script (part 1, 2…) of a pending
        request. None: not pending or no such page."""
        with self._lock:
            item = self._pending.get(req_id)
            full = item["args_full"] if item and item["status"] == "pending" else None
            if full is not None and part:
                script = item["scripts"][part - 1] if 0 < part <= len(item["scripts"]) else None
                full = script["text"] if script and not script["why"] else None
        pages = _pages(full or "")
        if full is None or not 0 <= page < pages:
            return None
        return {"id": req_id, "page": page, "pages": pages,
                "text": full[page * CARD_PAGE_CHARS:(page + 1) * CARD_PAGE_CHARS]}

    def pending(self) -> list[dict]:
        with self._lock:
            return [self._public(it) for it in self._pending.values() if it["status"] == "pending"]

    def recent(self, limit: int = 30) -> list[dict]:
        with self._lock:
            return list(reversed(self._history[-limit:]))

    def deny_all(self) -> None:
        with self._lock:
            for item in list(self._pending.values()):
                if item["status"] == "pending":
                    item["approved"] = False
                    item["status"] = "denied"
                    item["reason"] = "servidor encerrado"
                    item["decided_at"] = round(time.time(), 3)
                    audit.record("approval_decided", who="system", result="denied",
                                 file=self.audit_file, request_id=item["id"], target=item["who"], args_hash=item["args_hash"][:16],
                                 action=item["action"], note="servidor encerrado")
                    item["event"].set()
