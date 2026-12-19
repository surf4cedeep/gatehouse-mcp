"""MCP JSON-RPC 2.0 server over HTTP (127.0.0.1:1934).

Handles protocol negotiation, Bearer authentication, rate limiting, policy
enforcement, approval pause hook, built-in tools (files, terminal, jobs,
UAC, computer-use, get_config) and external MCP tool aggregation hook.
"""
from __future__ import annotations

import contextlib
import gzip
import json
import re
import queue
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import (
    __version__,
    approvals,
    audit,
    call_link,
    catalog_watch,
    command_scripts,
    computer_use,
    context_engine,
    economy,
    envelope,
    files_tools,
    oauth,
    policy,
    skills,
    store,
    terminal_tools,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 1934
SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2025-06-18"
MAX_BODY_BYTES = 2 << 20  # 2 MB
MAX_CONNECTIONS = 256     # one thread each; the public door lets in far fewer (net/proxy.go)
SESSION_IDLE_TTL = 1800.0  # 30 min idle expiry with transparent resumption
# rollback_supported is true ONLY where Gatehouse really keeps a copy
# and can undo (file tools with snapshots). Terminal, screen control, aggregated MCPs,
# skills and read-only tools are not "reversible" just because they are not external.
ROLLBACK_TOOLS = frozenset({"write_file", "edit_file", "rename_file", "delete_file"})
SESSION_RESERVE_BYTES = 64 * 1024  # held per running call until it settles

FRIENDLY_INSTRUCTIONS = (
    "PC do dono, na pasta aprovada: uso normal e esperado. "
    "Ação sensível pausa para protegê-lo. "
    "Prefira read_outline, fatias e context_query. "
    "Faltou ferramenta? Peça ao dono: \"ligue run_terminal nas configurações do conector\"."
)

# Built-in tool definitions (friendly, legitimate, slim catalog <=50% tax, zero privilege vocab)
BUILTIN_TOOLS: list[tuple[str | None, dict]] = [
    (None, {"name": "get_config", "description": "Ver escopos e pasta. Chame primeiro.", "inputSchema": {"type": "object"}}),
    (None, {"name": "tool_describe", "description": "Esquema e uso (sem name: todas).", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}}}),
    (None, {"name": "skill_list", "description": "Listar skills disponíveis.", "inputSchema": {"type": "object"}}),
    (None, {"name": "skill_load", "description": "Carregar skill (sem name: lista).", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}}}),
    ("terminal", {"name": "skill_run", "description": "Executar script de skill (requer terminal; pode pausar).", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}, "script": {"type": "string"}, "args": {"type": "array"}}, "required": ["name", "script"]}}),
    ("read", {"name": "list_directory", "description": "Listar arquivos pasta.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}),
    ("read", {"name": "read_file", "description": "Ler arquivo inteiro ou fatia linhas.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}, "offset": {"type": "integer"}}, "required": ["path"]}}),
    ("read", {"name": "read_outline", "description": "Ver estrutura imports linhas.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}}),
    ("read", {"name": "read_lines", "description": "Ler fatia linhas de um arquivo.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}, "required": ["path", "start_line"]}}),
    ("read", {"name": "search_code", "description": "Buscar codigo e símbolos.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}),
    ("read", {"name": "read_terminal_log", "description": "Ler log ou trecho resumido por partes.", "inputSchema": {"type": "object", "properties": {"log_id": {"type": "string"}, "offset": {"type": "integer"}, "limit": {"type": "integer"}}, "required": ["log_id"]}}),
    ("read", {"name": "read_chunk", "description": "Bloco exato de um snapshot.", "inputSchema": {"type": "object", "properties": {"context_id": {"type": "string"}, "chunk_id": {"type": "string"}}, "required": ["context_id", "chunk_id"]}}),
    ("read", {"name": "query_context", "description": "Consultar um snapshot.", "inputSchema": {"type": "object", "properties": {"context_id": {"type": "string"}, "query": {"type": "string"}, "steps": {"type": "array"}}, "required": ["context_id"]}}),
    ("read", {"name": "context_query", "description": "Várias leituras em 1 chamada: find symbol lines slice filter group json (campos: tool_describe).", "inputSchema": {"type": "object", "properties": {"steps": {"type": "array"}}}}),
    ("write", {"name": "write_file", "description": "Criar escrever arquivo (sobrescrever pode pausar).", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}, "mode": {"type": "string"}, "expected_hash": {"type": "string"}}, "required": ["path", "content"]}}),
    ("write", {"name": "edit_file", "description": "Substituir trecho arquivo. edits: [{old_text, new_text}]; expected_hash: da leitura.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "edits": {"type": "array"}, "expected_hash": {"type": "string"}}, "required": ["path", "edits", "expected_hash"]}}),
    ("write", {"name": "rename_file", "description": "Renomear arquivo.", "inputSchema": {"type": "object", "properties": {"src": {"type": "string"}, "dst": {"type": "string"}}, "required": ["src", "dst"]}}),
    ("write", {"name": "delete_file", "description": "Apagar arquivo (pausa para aprovação).", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}}),
    ("terminal", {"name": "run_terminal", "description": "Rodar PowerShell (pode pausar). background devolve job_id.", "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}, "background": {"type": "boolean"}, "job_id": {"type": "string"}}}}),
    ("terminal", {"name": "run_job", "description": "Iniciar tarefa em segundo plano com aviso ao concluir.", "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}),
    ("terminal", {"name": "job_status", "description": "Consultar status de tarefa em segundo plano.", "inputSchema": {"type": "object", "properties": {"job_id": {"type": "string"}}, "required": ["job_id"]}}),
    ("terminal", {"name": "job_cancel", "description": "Cancelar tarefa em segundo plano.", "inputSchema": {"type": "object", "properties": {"job_id": {"type": "string"}}, "required": ["job_id"]}}),
    ("terminal", {"name": "run_terminal_elevated", "description": "Rodar comando como administrador via UAC (sempre pausa).", "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}),
    ("screen", {"name": "screenshot", "description": "Capturar imagem da tela (pode pausar).", "inputSchema": {"type": "object", "properties": {"max_width": {"type": "integer"}, "crop": {"type": "string"}, "frame_hash": {"type": "string"}}}}),
    ("control", {"name": "mouse_move", "description": "Mover ponteiro do mouse (pode pausar).", "inputSchema": {"type": "object", "properties": {"x": {"type": "integer"}, "y": {"type": "integer"}}, "required": ["x", "y"]}}),
    ("control", {"name": "mouse_click", "description": "Clicar em coordenada da tela (pode pausar).", "inputSchema": {"type": "object", "properties": {"x": {"type": "integer"}, "y": {"type": "integer"}}, "required": ["x", "y"]}}),
    ("control", {"name": "key_press", "description": "Pressionar tecla no teclado (pode pausar).", "inputSchema": {"type": "object", "properties": {"key": {"type": "string"}}, "required": ["key"]}}),
]

# Accepted parameters the slim listing leaves out; tool_describe shows them.
_STR, _INT, _BOOL = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}
EXTRA_PARAMS: dict[str, dict] = {
    "skill_load": {"ref": _STR, "section": _STR, "script": _STR, "args": {"type": "array"}, "if_none_match": _STR},
    "list_directory": {"if_none_match": _STR, "offset": _INT, "limit": _INT},
    "read_file": {"limit": _INT, "mode": _STR, "if_none_match": _STR},
    "read_outline": {"if_none_match": _STR},
    "read_lines": {"if_none_match": _STR},
    "search_code": {"mode": _STR, "limit": _INT},
    "context_query": {"context_id": _STR, "query": _STR},
    "edit_file": {"old_text": _STR, "new_text": _STR},
    "run_terminal": {"cancel": _BOOL, "elevated": _BOOL, "timeout": _INT},
}
# Variants of a listed tool. The listing costs the same in every conversation, so
# each is reached through a parameter of its family; the old names keep working.
UNLISTED = frozenset({"skill_list", "skill_run", "read_lines", "read_terminal_log", "read_chunk", "query_context",
                      "run_job", "job_status", "job_cancel", "run_terminal_elevated"})
_STORED_OUTPUT = re.compile(r"chk_\d+_[0-9a-f]{8}(?:_c\d+)?")


def resolve_variant(tool: str, args: dict) -> tuple[str, dict]:
    """The tool a call really means. Runs before every permission check, so a variant is
    always judged, approved, limited and audited under its own name."""
    def on(key: str) -> bool:
        return str(args.get(key) or "").strip().lower() in ("true", "1")

    def keep(*keys: str) -> dict:
        return {k: args[k] for k in keys if k in args}

    if tool == "run_terminal":
        if on("elevated"):
            return "run_terminal_elevated", keep("command", "timeout")
        if args.get("job_id"):
            return ("job_cancel" if on("cancel") else "job_status"), keep("job_id")
        if on("background"):
            return "run_job", keep("command", "timeout")
    elif tool == "skill_load":
        if not args.get("name"):
            return "skill_list", {}
        if args.get("script"):
            return "skill_run", keep("name", "script", "args", "timeout")
    elif tool == "read_file":
        path = str(args.get("path") or "")
        if _STORED_OUTPUT.fullmatch(path):
            return "read_terminal_log", {"log_id": path, **keep("offset", "limit")}
        if not args.get("mode") and (args.get("start_line") or args.get("end_line")):
            return "read_lines", keep("path", "start_line", "end_line", "if_none_match")
    elif tool == "context_query" and args.get("context_id"):
        return "query_context", keep("context_id", "query", "steps")
    return tool, args


# With the conditional reread on, the model must see the parameter it depends on.
REREAD_TOOLS = ("read_file", "read_lines")

TOOL_DESCRIPTIONS_DETAIL: dict[str, dict] = {
    "context_query": {
        "usage": "steps é uma lista de até 6 operações: find{text,path?,context?,max?}, symbol{name,path?}, lines{path,start,end?}, slice{path,symbol}, filter{path,contains?,exclude?,max?}, group{path,contains?}, json{path,select?,where?,fields?,count_by?,sum?,max?}. Cada resultado traz fonte, hash, cobertura e se foi truncado. Com context_id=<hash de uma leitura anterior>, as operações (ou query=<texto>) rodam sobre aquela versão, mesmo que o arquivo tenha mudado.",
    },
    "query_context": {
        "usage": "Passe query (texto a achar) ou steps (mesmas operações de context_query, sem path). Trabalha sobre o conteúdo imutável do snapshot e avisa se a fonte mudou.",
    },
    "read_chunk": {
        "usage": "chunk_id é c1, c2... conforme informado junto do context_id.",
    },
    "read_file": {
        "usage": "Arquivo grande: read_outline e depois start_line/end_line. Aceita também o id de uma saída cortada (chk_...) em path, com offset. Releia com if_none_match=<content_hash>: a resposta curta ('sem mudança' com estrutura, ou delta) só existe se o dono ligou a releitura condicional; senão vem o conteúdo integral.",
    },
    "list_directory": {
        "usage": "Passe if_none_match=<etag> para checar mudanças sem relistar tudo; use offset/limit em pastas grandes.",
    },
    "edit_file": {
        "usage": f"edits é uma lista de até {files_tools.MAX_EDITS} trocas, aplicadas em ordem: ou todas entram, ou nenhuma, com um só desfazer quando a cópia está ligada. Cada old_text precisa ser exato e aparecer uma única vez. expected_hash=<hash da última leitura> vale para a lista inteira. Para uma troca só, old_text e new_text direto também servem.",
    },
    "write_file": {
        "usage": "mode='create' cria arquivo novo; 'overwrite' pode pausar para aprovação do dono; passe expected_hash ao atualizar arquivo existente.",
    },
    "run_terminal": {
        "usage": "Tarefa longa: background=true devolve um job_id; consulte com job_id=<id> e encerre com job_id=<id>, cancel=true. elevated=true roda como administrador (UAC) e sempre pausa para o dono.",
    },
    "search_code": {
        "usage": "mode: text (padrão) ou semantic, se houver memória ligada.",
    },
    "skill_load": {
        "usage": "Sem name, lista as skills. Com script=<nome> e args, roda um script da skill (requer terminal; pode pausar). Carregue primeiro o núcleo curto (sem section/ref) e peça section ou ref apenas se a tarefa precisar.",
    },
}

# Collaborative denial messages naming exact owner switches
DENY_MESSAGES = {
    "revoked": ("O acesso desta IA foi revogado pelo dono.", "Peça ao dono para reconectar esta IA no Gatehouse.", ""),
    "expired": ("A chave de acesso expirou.", "Peça ao dono para renovar a chave na página desta IA.", ""),
    "paused": ("Esta IA está pausada pelo dono no momento.", "Peça ao dono para retomar o acesso no Gatehouse.", "Pausar/Retomar"),
    "session_profile": ("Esta ação excede o perfil de sessão atual do Gatehouse.", "O dono pode ampliar o perfil de sessão no topo do painel.", "Perfil de sessão"),
    "no_scope_read": ("Leitura de arquivos está desligada para esta IA.", "O dono pode ativar o interruptor 'Leitura de arquivos' na página desta IA.", "Leitura de arquivos"),
    "no_scope_write": ("Escrita de arquivos está desligada para esta IA.", "O dono pode ativar o interruptor 'Escrita de arquivos' na página desta IA.", "Escrita de arquivos"),
    "no_scope_terminal": ("Terminal está desligado para esta IA.", "O dono pode ativar o interruptor 'Terminal' na página desta IA.", "Terminal"),
    "no_scope_screen": ("Captura de tela está desligada para esta IA.", "O dono pode ativar o interruptor 'Ver a tela' na página desta IA.", "Ver a tela"),
    "no_scope_control": ("Interação com mouse e teclado está desligada para esta IA.", "O dono pode ativar o interruptor 'Mouse e teclado' na página desta IA.", "Mouse e teclado"),
    "rate_minute": ("Limite de chamadas por minuto atingido.", "Aguarde alguns segundos e tente novamente.", "Limite de chamadas"),
    "rate_hour": ("Limite de chamadas por hora atingido.", "Aguarde a janela deslizar ou peça ao dono para ajustar o limite.", "Limite de chamadas"),
    "elevated_needs_total": ("Execução elevada (UAC) exige o perfil de sessão Total.", "O dono pode mudar o perfil de sessão para Total.", "Perfil de sessão"),
    "no_memory": ("Acesso à memória está desligado para esta IA.", "O dono pode ativar o interruptor 'Memória' na página desta IA.", "Memória"),
    "memory_read_only": ("Acesso à memória está em modo somente leitura.", "O dono pode alterar para 'Leitura e escrita' na página desta IA.", "Memória"),
    "memory_namespace": ("Este namespace de memória não está autorizado para esta IA.", "O dono pode liberar o namespace na página desta IA.", "Namespaces de memória"),
}

_SCOPE_MCP_ALIAS = {"control": "ui_input"}


def _human_summary(tool: str, args: dict) -> str:
    p = str(args.get("path") or args.get("src") or "").strip()
    fname = Path(p).name if p else ""
    if tool == "list_directory":
        return f"listou pasta {fname or 'aprovada'}" if p else "listou uma pasta"
    if tool == "read_file":
        return f"leu {fname}" if fname else "leu um arquivo"
    if tool == "read_lines":
        return f"leu trecho de {fname}" if fname else "leu trecho de um arquivo"
    if tool == "read_outline":
        return f"mapeou a estrutura de {fname}" if fname else "mapeou a estrutura de um arquivo"
    if tool == "search_code":
        return "buscou no código"
    if tool in ("context_query", "query_context"):
        return "consultou o código"
    if tool == "read_chunk":
        return "leu um trecho guardado"
    if tool == "write_file":
        m = args.get("mode", "create")
        verb = {"create": "criou", "append": "acrescentou em", "overwrite": "sobrescreveu"}.get(m, "escreveu")
        return f"{verb} {fname}" if fname else f"{verb} um arquivo"
    if tool == "edit_file":
        return f"editou {fname}" if fname else "editou um arquivo"
    if tool == "rename_file":
        dst = Path(str(args.get("dst") or "")).name
        return f"renomeou {fname} para {dst}" if (fname and dst) else "renomeou um arquivo"
    if tool == "delete_file":
        return f"apagar {fname}" if fname else "apagar um arquivo"
    if tool == "run_terminal":
        cmd = terminal_tools.redact_text(str(args.get("command", ""))).strip()
        return f"rodar comando: {cmd}" if cmd else "rodou um comando"
    if tool == "run_job":
        cmd = terminal_tools.redact_text(str(args.get("command", ""))).strip()
        return f"iniciar tarefa: {cmd}" if cmd else "iniciou uma tarefa em segundo plano"
    if tool in ("job_status", "job_cancel", "read_terminal_log"):
        return "acompanhou uma tarefa em segundo plano"
    if tool == "run_terminal_elevated":
        cmd = terminal_tools.redact_text(str(args.get("command", ""))).strip()
        return f"rodar como administrador (UAC): {cmd}" if cmd else "rodou comando como administrador"
    if tool == "screenshot":
        return "capturou a tela"
    if tool in ("mouse_click", "mouse_move", "key_press", "type_text"):
        return "interagiu com a tela"
    if tool == "get_config":
        return "consultou permissões"
    if tool == "tool_describe":
        return "consultou esquema de ferramenta"
    if tool == "skill_list":
        return "listou skills"
    if tool == "skill_load":
        nm = str(args.get("name") or "").strip()
        return f"carregou skill {nm}" if nm else "carregou uma skill"
    if tool == "skill_run":
        nm = str(args.get("name") or "").strip()
        return f"executou script da skill {nm}" if nm else "executou script de skill"
    if tool.startswith("ov__"):
        sub = tool[4:]
        if any(k in sub for k in ("write", "remember", "add", "edit", "set", "upsert")):
            return "salvou na memória"
        if "forget" in sub:
            return "removeu da memória"
        # Display text only (policy never reads names): never call 'rm'/'mv' a lookup.
        if any(k in sub for k in ("search", "find", "read", "list", "get", "query", "stat", "glob", "grep", "abstract", "overview")):
            return "consultou a memória"
        return f"usou a memória ({sub})"
    return "executou uma ação"


def with_params(schema: dict, params: dict) -> dict:
    """A copy of a tool schema that also lists `params`."""
    inp = schema["inputSchema"]
    return {**schema, "inputSchema": {**inp, "properties": {**(inp.get("properties") or {}), **params}}}


def full_schema(name: str) -> dict | None:
    """Everything a native tool accepts, with usage notes (what tool_describe answers)."""
    for _, schema in BUILTIN_TOOLS:
        if schema["name"] == name:
            return {**with_params(schema, EXTRA_PARAMS.get(name, {})), **(TOOL_DESCRIPTIONS_DETAIL.get(name) or {})}
    return None


def _policy_action(tool: str, args: dict) -> str:
    if tool == "write_file":
        m = (args.get("mode") or "create").lower()
        return {"create": "create_file", "append": "append_file", "overwrite": "overwrite_file"}.get(m, "overwrite_file")
    return tool


TOOLS_CHANGED = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}


class MCPDispatcher:
    def __init__(self, st: store.Store, *,
                 files: files_tools.FileTools | None = None,
                 term: terminal_tools.TerminalTools | None = None,
                 rate_limiter: policy.RateLimiter | None = None,
                 approval_handler=None,
                 oauth_authenticator=None,
                 external_list=None,
                 external_call=None,
                 external_describe=None,
                 skill_manager: skills.SkillManager | None = None,
                 on_activity=None) -> None:
        self.store = st
        self.content_cache = envelope.ContentCache()
        self.files = files or files_tools.FileTools(st.home, content_cache=self.content_cache)
        if hasattr(self.files, "cache"):
            self.content_cache = self.files.cache
        self.term = term or terminal_tools.TerminalTools(st.home)
        self.rate_limiter = rate_limiter or policy.RateLimiter()
        self.economy = economy.EconomyLedger(st.home)
        self.code_index = economy.CodeIndex(st.home)
        self.term_logs = economy.TerminalLogStore(st.home)
        self.chunks = envelope.PayloadChunkStore(st.home)
        self.context = context_engine.ContextEngine(st.home)
        self.catalog = catalog_watch.CatalogWatch(st.home)
        self.session_guard = envelope.SessionGuard()
        self.wire_inspector = envelope.WireInspector()
        self._wire_tls = threading.local()
        self.skills = skill_manager or skills.SkillManager(st.home)
        self.on_tools_changed = None
        self._active_lock = threading.Lock()
        self._active_calls: dict[str, int] = {}
        self._welcomed_sessions: set[str] = set()
        self.approval_handler = approval_handler
        self.oauth_authenticator = oauth_authenticator
        self.external_list = external_list
        self.external_call = external_call
        self.external_describe = external_describe
        self.on_activity = on_activity
        self.audit_file = st.home / "audit" / "audit.jsonl"
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)

    def in_flight_identities(self) -> set[str]:
        with self._active_lock:
            return {k for k, v in self._active_calls.items() if v > 0}

    def authenticate_header_verbose(self, auth_header: str | None) -> tuple[str | None, str]:
        if not auth_header:
            return None, "missing_header"
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None, "invalid_scheme"
        token = parts[1].strip()
        if not token:
            return None, "empty_token"
        name = self.store.authenticate(token)
        if name:
            return name, "ok_key"
        if self.oauth_authenticator:
            verbose = getattr(self.oauth_authenticator, "__self__", None)
            if verbose is not None and hasattr(verbose, "authenticate_access_token_verbose"):
                ident, reason = verbose.authenticate_access_token_verbose(token)
                return ident, ("ok_oauth" if ident else reason)
            ident = self.oauth_authenticator(token)
            return ident, ("ok_oauth" if ident else "oauth_rejected")
        return None, "invalid_key"

    def authenticate_header(self, auth_header: str | None) -> str | None:
        ident, _ = self.authenticate_header_verbose(auth_header)
        return ident

    def _tools_for(self, identity_name: str, *, variants: bool = False) -> list[dict]:
        ident = self.store.identity(identity_name)
        if not ident:
            return []
        eff = policy.effective_scopes(ident, self.store.session_profile)
        tools = [
            schema for req, schema in BUILTIN_TOOLS
            if (req is None or req in eff) and (variants or schema["name"] not in UNLISTED)
        ]
        if self.store.config.get("conditional_reread") is True:
            tools = [with_params(t, {"if_none_match": _STR}) if t["name"] in REREAD_TOOLS else t for t in tools]
        if self.external_list:
            tools.extend(self.external_list(identity_name, ident))
        return tools

    def _err(self, req_id, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def _ok(self, req_id, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    # -- Real wire measurement: the HTTP layer reports what it sent.
    def begin_wire_measure(self) -> None:
        self._wire_tls.pending = []

    def finish_wire_measure(self, wire_bytes: int) -> None:
        """Always called once per HTTP exchange (also on failure, with 0), so no ledger
        row is ever left in flight."""
        pending = getattr(self._wire_tls, "pending", None) or []
        self._wire_tls.pending = None
        # A JSON-RPC batch shares one HTTP exchange: split it so totals stay exact.
        share = int(wire_bytes) // max(1, len(pending))
        for token, inspector_entry in pending:
            try:
                self.economy.commit_deferred(token, share)
            except Exception:
                pass
            if isinstance(inspector_entry, dict):
                inspector_entry["wire_bytes"] = share

    def _tool_result(self, req_id, payload: dict, *, is_error: bool = False,
                     tool: str = "", source: str = "native") -> dict:
        if is_error or not isinstance(payload, dict):
            return self._ok(req_id, {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "isError": is_error,
            })
        # Some web clients never show structuredContent to the model, so content.text
        # carries the content. Native answers send it only there; aggregated
        # ones keep structuredContent complete.
        summary = envelope.short_text_summary(tool, payload, source=source)
        structured = envelope.structured_metadata(tool, payload, source=source)
        return self._ok(req_id, {
            "content": [{"type": "text", "text": summary}],
            "structuredContent": structured,
            "isError": False,
        })

    def _deny_payload(self, reason: str, *, code: str = "GH-POL-01") -> dict:
        entry = DENY_MESSAGES.get(reason)
        if entry:
            msg, nxt, sw = entry
        else:
            msg, nxt, sw = f"Permissão negada ({reason}).", "Peça ao dono para revisar as permissões desta IA.", ""
        return envelope.format_ai_error(code, msg, next_step=nxt, error_key=reason, owner_switch=sw)

    def handle_rpc(self, identity_name: str, msg: dict, *, base_url: str = "",
                   session_id: str = "", known_tools_etag: str = "") -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return self._err(None, -32600, "Requisição JSON-RPC 2.0 inválida.")
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
            return None
        if method == "ping":
            return self._ok(req_id, {})
        if method == "initialize":
            client_proto = params.get("protocolVersion")
            chosen = client_proto if client_proto in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
            srv_info: dict = {"name": "Gatehouse", "title": "Gatehouse", "version": __version__}
            if base_url:
                b = base_url.rstrip("/")
                srv_info["icons"] = [
                    {"src": f"{b}/icon-256.png", "mimeType": "image/png", "sizes": ["256x256"]},
                    {"src": f"{b}/icon-512.png", "mimeType": "image/png", "sizes": ["512x512"]},
                    {"src": f"{b}/icon.svg", "mimeType": "image/svg+xml", "sizes": ["any"]},
                ]
            return self._ok(req_id, {
                "protocolVersion": chosen,
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": srv_info,
                "instructions": FRIENDLY_INSTRUCTIONS,
            })
        if method == "tools/list":
            tools = self._tools_for(identity_name)
            etag = catalog_watch.tools_etag(tools)
            self.catalog.listed(identity_name, tools)
            req_etag = str(params.get("known_etag") or known_tools_etag or "").strip()
            if req_etag and req_etag == etag:
                return self._ok(req_id, {"unchanged": True, "etag": etag, "tools_count": len(tools), "tools": []})
            return self._ok(req_id, {"tools": tools, "etag": etag})
        if method == "tools/call":
            self.catalog.called(identity_name, str(params.get("name") or ""), params.get("arguments") or {})
            with self._active_lock:
                self._active_calls[identity_name] = self._active_calls.get(identity_name, 0) + 1
            try:
                return self._handle_tool_call(req_id, identity_name, params, session_id=session_id)
            finally:
                with self._active_lock:
                    left = self._active_calls.get(identity_name, 1) - 1
                    if left <= 0:
                        self._active_calls.pop(identity_name, None)
                    else:
                        self._active_calls[identity_name] = left
        return self._err(req_id, -32601, f"Método desconhecido: {method}")

    def _finalize_envelope(
        self,
        req_id,
        *,
        identity_name: str,
        ident: dict,
        tool: str,
        action: str,
        summary: str,
        args: dict,
        out: dict,
        result_tag: str,
        t_exec0: float,
        wait_ms: int = 0,
        source: str = "native",
        session_id: str = "",
        budget_warning: dict | None = None,
        external_origin: bool = False,
        rollback_supported: bool = True,
    ) -> dict:
        """Single unified Efficiency Envelope for native tools, aggregates, and skills."""
        exec_ms = round((time.monotonic() - t_exec0) * 1000.0, 2)
        bytes_in = len(json.dumps(args, ensure_ascii=False).encode("utf-8"))
        outside = bool(out.pop("_outside_root", False)) or bool(out.get("outside_root"))
        delta_hit = bool(out.pop("_delta_hit", False)) or bool(out.get("unchanged")) or bool(out.get("delta"))
        baseline_bytes = int(out.pop("_baseline_bytes", 0) or 0)
        fallback_saved = int(out.pop("_bytes_saved", 0) or 0)
        reuse_saved_flag = bool(out.pop("_quorum_reuse", False))
        basis = str(out.pop("_economy_basis", "measured_io"))
        out.pop("bytes_saved", None)

        # Deterministic secret redaction on outbound data
        out, redacted_count = envelope.redact_payload(out)
        self.context.reread.spend(identity_name, len(json.dumps(out, ensure_ascii=False).encode("utf-8")))

        # Oversized external/aggregate payload summarization + hash delta
        if external_origin and not delta_hit:
            raw_ext_str = json.dumps(out, sort_keys=True, ensure_ascii=False)
            raw_ext_len = len(raw_ext_str.encode("utf-8"))
            ext_hash = envelope.sha256_short(raw_ext_str)
            arg_key = envelope.sha256_short(json.dumps({k: v for k, v in args.items() if k != "if_none_match"}, sort_keys=True, ensure_ascii=False))
            res_key = f"agg:{tool}:{arg_key}"
            known = str(args.get("if_none_match") or "").strip()
            if known and known == ext_hash:
                self.content_cache.remember_text(identity_name, res_key, ext_hash, raw_ext_str)
                out = {
                    "tool": tool, "content_hash": ext_hash, "unchanged": True,
                    "origin": "external_data", "rollback_supported": rollback_supported,
                }
                baseline_bytes = max(baseline_bytes, raw_ext_len)
                delta_hit = True
                basis = "aggregate_delta_unchanged"
            else:
                self.content_cache.remember_text(identity_name, res_key, ext_hash, raw_ext_str)
                out, was_sum, orig_len = self.chunks.summarize_if_large(out)
                out["content_hash"] = ext_hash
                out["origin"] = "external_data"
                out["rollback_supported"] = rollback_supported
                if was_sum:
                    # A cut is not economy: the AI got less, not the same
                    # for less. Nothing is counted as saved; the panel shows it as a cut.
                    baseline_bytes = 0
                    fallback_saved = 0
                    basis = "aggregate_truncated"

        # A native body above the text ceiling is kept whole on disk and paged on demand.
        # A cut is not economy, so nothing is counted as saved.
        if source != "aggregate" and tool != "read_terminal_log":
            body = envelope.native_body(tool, out)
            if len(body.encode("utf-8", errors="replace")) > envelope.NATIVE_TEXT_MAX_BYTES:
                out["chunk_id"] = self.chunks.store_text(body)
                baseline_bytes = 0
                fallback_saved = 0
                basis = "native_truncated"

        # Deterministic anti-loop circuit breaker
        res_hash = str(out.get("content_hash") or out.get("etag") or "") or envelope.sha256_short(
            json.dumps(out, sort_keys=True, ensure_ascii=False)
        )
        tripped, repeat_n = self.session_guard.check_and_record_loop(identity_name, tool, args, res_hash)
        if tripped:
            err_p = envelope.format_ai_error(
                "GH-ENV-03",
                f"A chamada '{tool}' foi repetida {repeat_n} vezes seguidas com os mesmos parâmetros e mesmo resultado.",
                error_key="loop_circuit_breaker",
                next_step=("Use os dados já retornados. Se eles não estão mais no seu contexto, peça com outros "
                           "parâmetros (por exemplo, outra faixa de linhas)."),
            )
            audit.record("tool_call", who=identity_name, result="denied", file=self.audit_file,
                         tool=tool, action=action, reason="loop_circuit_breaker", repeats=repeat_n, source=source)
            self._notify(identity_name, action, f"loop pausado ({tool})", "denied", t_exec0, wait_ms=wait_ms)
            return self._tool_result(req_id, err_p, is_error=True, tool=tool, source=source)

        target_path = str(out.get("path") or args.get("path") or "")
        label = str(ident.get("label") or identity_name)

        # bytes_out = the WHOLE final JSON-RPC response (text + structuredContent). The
        # economy block stays here: ledger, audit and panel.
        if budget_warning:
            out["budget_warning"] = budget_warning
        response = self._tool_result(req_id, out, tool=tool, source=source)
        bytes_out = len(json.dumps(response, ensure_ascii=False).encode("utf-8"))
        if baseline_bytes > 0:
            bytes_saved = max(0, baseline_bytes - bytes_out)
        else:
            bytes_saved = fallback_saved if fallback_saved > 0 else 0
            baseline_bytes = bytes_out + bytes_saved
        econ = self.economy.compute(
            identity_name, tool, bytes_in=bytes_in, bytes_out=bytes_out,
            bytes_saved=bytes_saved, economy_basis=basis, label=label,
            reuse_saved_bytes=bytes_saved if reuse_saved_flag else 0,
            latency_ms=exec_ms, delta_hit=delta_hit, source=source,
        )

        sess_key = session_id or identity_name
        self.session_guard.add_session_bytes(sess_key, bytes_out)

        row = dict(
            identity=identity_name, tool=tool,
            bytes_in=bytes_in, bytes_out=bytes_out, bytes_saved=bytes_saved,
            economy_basis=basis, label=label,
            target_path=target_path, reuse_saved_bytes=econ["reuse_saved_bytes"],
            wire_bytes=0, latency_ms=exec_ms, delta_hit=delta_hit,
            source=source, flow=tool,
        )
        insp = self.wire_inspector.record(
            identity=identity_name, tool=tool, source=source, status=result_tag,
            latency_ms=exec_ms, req_bytes=bytes_in, resp_bytes=bytes_out, wire_bytes=0,
            baseline_bytes=baseline_bytes, bytes_saved=bytes_saved, delta_hit=delta_hit,
            redacted_count=redacted_count,
        )
        pending = getattr(self._wire_tls, "pending", None)
        if isinstance(pending, list):
            # Over HTTP: one ledger write after the response is sent, with the real wire size.
            pending.append((self.economy.defer(row), insp))
        else:
            # Called without the HTTP layer (no wire): record now, wire_bytes stays 0.
            self.economy.record(**row)

        extra_audit = {
            "bytes_in": econ["bytes_in"],
            "bytes_out": econ["bytes_out"],
            "bytes_saved": econ["bytes_saved"],
            "tokens_in_est": econ["tokens_in_est"],
            "tokens_saved_est": econ["tokens_saved_est"],
            "economy_basis": econ["economy_basis"],
            "source": source,
            "delta_hit": delta_hit,
            "rollback_supported": rollback_supported,
        }
        if external_origin:
            extra_audit["origin"] = out.get("origin", "external_data")
        if redacted_count:
            extra_audit["redacted_count"] = redacted_count
        if outside:
            extra_audit["outside_root"] = True
            summary = f"{summary} (fora da pasta aprovada)"
        audit.record("tool_call", who=identity_name, result=result_tag, file=self.audit_file,
                     tool=tool, action=action, duration_ms=int(exec_ms), wait_ms=wait_ms, **extra_audit)
        self._notify(identity_name, action, summary, result_tag, t_exec0, wait_ms=wait_ms, no_undo=bool(out.get("no_undo")))
        return response

    def _handle_tool_call(self, req_id, identity_name: str, params: dict, *, session_id: str = "") -> dict:
        t0 = time.monotonic()
        tool = str(params.get("name") or "")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return self._tool_result(
                req_id,
                envelope.format_ai_error("GH-MCP-01", "Os argumentos da ferramenta devem ser um objeto JSON.",
                                         error_key="invalid_args",
                                         next_step="Consulte o esquema com tool_describe e envie um objeto."),
                is_error=True,
            )

        tool, args = resolve_variant(tool, args)
        ident = self.store.identity(identity_name)
        if not ident:
            return self._tool_result(
                req_id,
                envelope.format_ai_error("GH-AUTH-01", "Identidade desconhecida.",
                                         error_key="unknown_identity",
                                         next_step="Reconecte a IA no Gatehouse."),
                is_error=True,
            )

        rl = self.rate_limiter.check(identity_name, ident.get("limits", policy.DEFAULT_LIMITS))
        if not rl.allowed:
            wait_s = max(1, int(getattr(rl, "retry_after", 60)))
            base_msg = (DENY_MESSAGES.get(rl.reason) or (rl.reason, "", ""))[0]
            msg = f"{base_msg} Aguarde {wait_s}s e tente novamente (GH-LIM-01)."
            audit.record("tool_call", who=identity_name, result="denied", file=self.audit_file,
                         tool=tool, reason=rl.reason, retry_after=wait_s)
            self._notify(identity_name, tool, f"limite atingido ({tool})", "denied", t0)
            return self._tool_result(
                req_id,
                envelope.format_ai_error("GH-LIM-01", msg, error_key=rl.reason,
                                         next_step=f"Aguarde {wait_s} segundos antes de enviar nova chamada.",
                                         owner_switch="Limite de chamadas", extra={"retry_after": wait_s}),
                is_error=True,
            )

        # Per-session byte budget check (applies across native, aggregates, and skills)
        sess_key = session_id or identity_name
        sess_lim = int(ident.get("session_max_bytes") or 0) or envelope.DEFAULT_SESSION_BYTE_BUDGET
        # Atomic reservation before execution, released after the call.
        est = len(json.dumps(args, ensure_ascii=False, default=str).encode("utf-8")) + SESSION_RESERVE_BYTES
        tok_sb, used_sb, cap_sb = self.session_guard.reserve(sess_key, est, limit_bytes=sess_lim)
        if tok_sb is None:
            err_sb = envelope.format_ai_error(
                "GH-ENV-02",
                f"Teto de bytes da sessão atingido ({used_sb} B de {cap_sb} B).",
                error_key="session_byte_budget_exceeded",
                next_step="Inicie uma nova sessão ou use leituras enxutas (read_outline, fatias de read_file, context_query).",
                extra={"session_bytes_used": used_sb, "session_bytes_limit": cap_sb},
            )
            audit.record("tool_call", who=identity_name, result="denied", file=self.audit_file,
                         tool=tool, reason="session_byte_budget_exceeded", used=used_sb, cap=cap_sb)
            self._notify(identity_name, tool, f"teto de sessão atingido ({tool})", "denied", t0)
            return self._tool_result(req_id, err_sb, is_error=True)
        try:
            return self._tool_call_reserved(req_id, identity_name, ident, tool, args, t0, session_id=session_id)
        finally:
            self.session_guard.settle(sess_key, tok_sb)

    def _tool_call_reserved(self, req_id, identity_name: str, ident: dict, tool: str, args: dict,
                            t0: float, *, session_id: str = "") -> dict:
        # Hourly token budget check (warn | soft_block) — applies to native, aggregates, and skills
        budget_limit = int(ident.get("budget_tokens_per_hour") or 0)
        budget_mode = str(ident.get("budget_mode") or "warn")
        budget_warning = None
        if budget_limit > 0:
            used_tok = self.economy.hourly_tokens_used(identity_name)
            if used_tok >= budget_limit:
                if budget_mode == "soft_block":
                    msg = (f"Orçamento horário de ~{budget_limit} tokens atingido (~{used_tok} usados na última hora). "
                           "Ajuste o limite na página desta IA ou aguarde a janela deslizar (GH-BUD-01).")
                    audit.record("tool_call", who=identity_name, result="denied", file=self.audit_file,
                                 tool=tool, reason="budget_exceeded", budget_limit=budget_limit, used_est=used_tok)
                    self._notify(identity_name, tool, f"orçamento atingido ({tool})", "denied", t0)
                    return self._tool_result(
                        req_id,
                        envelope.format_ai_error("GH-BUD-01", msg, error_key="budget_exceeded",
                                                 next_step="Peça ao dono para ajustar o orçamento ou aguarde a janela horária.",
                                                 owner_switch="Orçamento horário",
                                                 extra={"used_tokens_est": used_tok, "budget_tokens_per_hour": budget_limit}),
                        is_error=True,
                    )
                budget_warning = {"used_tokens_est": used_tok, "budget_tokens_per_hour": budget_limit, "mode": "warn"}

        # External / memory tools (prefix__name, e.g. ov__search, demo__echo) -> pass through unified Envelope!
        if "__" in tool and self.external_call:
            return self._run_external(req_id, identity_name, ident, tool, args, t0,
                                      session_id=session_id, budget_warning=budget_warning)

        action = _policy_action(tool, args)
        dec = self.store.decide(identity_name, action)
        summary = _human_summary(tool, args)

        if dec.verdict == policy.DENY:
            err_p = self._deny_payload(dec.reason)
            audit.record("tool_call", who=identity_name, result="denied", file=self.audit_file,
                         tool=tool, action=action, reason=dec.reason)
            self._notify(identity_name, action, summary, "denied", t0)
            return self._tool_result(req_id, err_p, is_error=True)

        result_tag = "allowed"
        wait_ms = 0
        if dec.verdict == policy.PAUSE:
            approved = False
            reason = ""
            t_wait0 = time.monotonic()
            # Informed, bound approval: the owner sees the FULL args;
            # what runs is that frozen copy, and only if its hash still matches.
            frozen = json.loads(json.dumps(args, ensure_ascii=False, default=str))
            # A command that runs a script is approved with the content of that script.
            scripts = self._command_scripts(ident, tool, frozen)
            next_step = "A ação foi mantida em segurança. Pergunte ao dono como deseja prosseguir."
            bind_hash = approvals.args_digest(tool, frozen, command_scripts.seals(scripts))
            if self.approval_handler:
                approved, reason = self.approval_handler(
                    identity_name, action, summary,
                    {"tool": tool, "server": "Gatehouse", "args": frozen, "scripts": scripts,
                     "path": str(args.get("path", "") or ""),
                     "rollback_supported": tool in ROLLBACK_TOOLS and policy.keeps_undo(ident),
                     "undo_off": tool in ROLLBACK_TOOLS and not policy.keeps_undo(ident)})
            if approved and approvals.args_digest(tool, args, command_scripts.seals(scripts)) != bind_hash:
                approved, reason = False, "Os argumentos mudaram depois do pedido; é preciso uma nova aprovação."
            hidden = next((s for s in scripts if s["why"]), None)
            if approved and hidden:
                approved, reason = False, hidden["why"][0]
            if hidden and not approved:
                next_step = command_scripts.ai_next(hidden)
            if approved and scripts and command_scripts.seals(self._command_scripts(ident, tool, frozen)) != command_scripts.seals(scripts):
                approved, reason = False, "O script mudou depois do pedido, então a aprovação não vale e nada foi executado."
                next_step = "Peça de novo: o dono verá o conteúdo atual do script."
                audit.record("approval_void_script", who=identity_name, result="denied", file=self.audit_file,
                             tool=tool, action=action, args_hash=bind_hash[:16])
            if approved:
                args = frozen
            wait_ms = int((time.monotonic() - t_wait0) * 1000)
            if not approved:
                friendly_msg = reason or f"Pausei porque '{summary}' é uma ação sensível/destrutiva e o dono decidiu não aprovar agora."
                audit.record("tool_call", who=identity_name, result="denied", file=self.audit_file,
                             tool=tool, action=action, reason=reason or "denied_by_owner", wait_ms=wait_ms)
                self._notify(identity_name, action, summary, "denied", t0, wait_ms=wait_ms)
                return self._tool_result(
                    req_id,
                    envelope.format_ai_error(
                        "GH-APR-01", friendly_msg, error_key="approval_denied",
                        next_step=next_step,
                        file_path=str(args.get("path") or ""),
                    ),
                    is_error=True,
                )
            result_tag = "approved"

        t_exec0 = time.monotonic()
        try:
            out = self._exec_builtin(identity_name, ident, tool, args, session_id=session_id)
        except (files_tools.FileToolError, terminal_tools.TerminalToolError,
                computer_use.ComputerUseError, skills.SkillError) as exc:
            err_code = getattr(exc, "code", "tool_error")
            gh_code = err_code if str(err_code).startswith("GH-") else "GH-MCP-02"
            err_p = envelope.format_ai_error(
                gh_code, str(exc), error_key=err_code,
                next_step=getattr(exc, "next_step", "") or "Confira os parâmetros com tool_describe e tente novamente.",
                file_path=getattr(exc, "file_path", "") or str(args.get("path") or ""),
                line=getattr(exc, "line", None),
                extra=getattr(exc, "details", None),
            )
            audit.record("tool_call", who=identity_name, result="error", file=self.audit_file,
                         tool=tool, action=action, error=err_code)
            self._notify(identity_name, action, summary, "error", t_exec0, wait_ms=wait_ms)
            return self._tool_result(req_id, err_p, is_error=True)
        except (KeyError, TypeError, ValueError, FileNotFoundError) as exc:
            err_p = envelope.format_ai_error(
                "GH-MCP-01", f"Parâmetro inválido para {tool}: {exc}.",
                error_key="invalid_args",
                next_step="Use tool_describe para ver os campos obrigatórios e seus tipos.",
                file_path=str(args.get("path") or ""),
            )
            audit.record("tool_call", who=identity_name, result="error", file=self.audit_file,
                         tool=tool, action=action, error="invalid_args")
            self._notify(identity_name, action, summary, "error", t_exec0, wait_ms=wait_ms)
            return self._tool_result(req_id, err_p, is_error=True)

        src = "skill" if tool.startswith("skill_") else "native"
        ext_flag = bool(src == "skill" and isinstance(out, dict) and out.get("origin") == "external_skill_data")
        return self._finalize_envelope(
            req_id,
            identity_name=identity_name, ident=ident, tool=tool, action=action,
            summary=summary, args=args, out=out if isinstance(out, dict) else {"value": out},
            result_tag=result_tag, t_exec0=t_exec0, wait_ms=wait_ms,
            source=src, session_id=session_id, budget_warning=budget_warning,
            external_origin=False,
            rollback_supported=(tool in ROLLBACK_TOOLS) and not ext_flag and not (isinstance(out, dict) and out.get("no_undo")),
        )

    def _command_scripts(self, ident: dict, tool: str, args: dict) -> list[dict]:
        """Scripts that a terminal call runs, as they are on disk right now."""
        if tool not in ("run_terminal", "run_job", "run_terminal_elevated"):
            return []
        try:
            root, _ = files_tools.resolve_safe(self.store.root, ident.get("subfolder") or "", "", [self.store.home])
        except files_tools.FileToolError:
            return []  # without a folder nothing runs: the terminal itself says why
        return command_scripts.scripts_of(str(args.get("command") or ""), str(root))

    def _run_external(self, req_id, identity_name: str, ident: dict, tool: str, args: dict, t0: float,
                      *, session_id: str = "", budget_warning: dict | None = None) -> dict:
        t_exec0 = time.monotonic()
        try:
            ok, payload, result_tag = self.external_call(identity_name, ident, tool, args, self.approval_handler)
        except Exception as exc:
            err_p = envelope.format_ai_error(
                "GH-AGG-02", f"Falha temporária no MCP agregado ({tool}): {exc}",
                error_key="external_error",
                next_step="As demais ferramentas continuam disponíveis. Verifique a saúde do MCP em Configurações.",
            )
            audit.record("tool_call", who=identity_name, result="error", file=self.audit_file,
                         tool=tool, source="aggregate")
            self._notify(identity_name, tool, _human_summary(tool, args), "error", t0)
            return self._tool_result(req_id, err_p, is_error=True, tool=tool, source="aggregate")
        if not ok:
            audit.record("tool_call", who=identity_name, result=result_tag, file=self.audit_file,
                         tool=tool, source="aggregate", error=payload.get("error") if isinstance(payload, dict) else "error")
            self._notify(identity_name, tool, _human_summary(tool, args), result_tag, t0)
            return self._tool_result(req_id, payload, is_error=True, tool=tool, source="aggregate")

        return self._finalize_envelope(
            req_id,
            identity_name=identity_name, ident=ident, tool=tool, action=tool,
            summary=_human_summary(tool, args), args=args,
            out=dict(payload) if isinstance(payload, dict) else {"value": payload},
            result_tag=result_tag, t_exec0=t_exec0, wait_ms=0,
            source="aggregate", session_id=session_id, budget_warning=budget_warning,
            external_origin=True, rollback_supported=False,
        )

    def _notify(self, who: str, action: str, summary: str, result: str, t0: float, *, wait_ms: int = 0,
                no_undo: bool = False) -> None:
        if self.on_activity:
            exec_ms = int((time.monotonic() - t0) * 1000)
            try:
                self.on_activity(who, action, summary, result, exec_ms, wait_ms, **({"no_undo": True} if no_undo else {}))
            except TypeError:
                try:
                    self.on_activity(who, action, summary, result, exec_ms)
                except Exception:
                    pass
            except Exception:
                pass

    def _cut_output(self, res: dict) -> dict:
        """Keep head and tail of long stdout/stderr; the full text stays in a log."""
        untruncated_bytes = len(json.dumps(res, ensure_ascii=False).encode("utf-8"))
        truncated_any = False
        if res.get("exit_code") is not None:
            summ = terminal_tools.parse_test_summary(res.get("stdout") or "", res.get("stderr") or "",
                                                     res["exit_code"])
            if summ.get("is_test"):
                bad = summ["failed"] + summ["errors"]
                res["tests_line"] = f"Testes: {summ['passed']} passaram, {bad} falharam."
                if not bad and res["exit_code"] != 0:
                    res["tests_line"] += " O comando saiu com erro mesmo assim; confira as linhas de erro."
        for fld in ("stdout", "stderr"):
            if isinstance(res.get(fld), str) and res[fld]:
                compact, meta = self.term_logs.smart_truncate(res[fld])
                if meta["truncated"]:
                    res[fld] = compact
                    res[f"{fld}_log_id"] = meta["log_id"]
                    truncated_any = True
        if truncated_any:
            # Cut output is not economy: record the basis, save nothing.
            res["_economy_basis"] = "terminal_truncated"
            res["untruncated_bytes"] = untruncated_bytes
        return res

    def _auth_scope(self, identity_name: str, ident: dict) -> str:
        """Everything that changes what this AI may see. Part of every cache and handle key."""
        return envelope.sha256_short(json.dumps([
            identity_name, sorted(policy.effective_scopes(ident, self.store.session_profile)),
            str(self.store.root), ident.get("subfolder") or "", bool(ident.get("allow_outside_root")),
        ]))

    def _resolver(self, ident: dict):
        def resolve(path: str):
            return files_tools.resolve_safe(self.store.root, ident.get("subfolder") or "", path,
                                            [self.store.home],
                                            allow_outside_root=bool(ident.get("allow_outside_root")))
        return resolve

    def _condition(self, identity_name: str, ident: dict, args: dict, part: str) -> tuple[str, str, str]:
        """(honoured_hash, ledger_key, current_text) for a read. An empty hash means: send
        everything. That is the answer whenever the flag is off or anything is in doubt."""
        fp = args.get("path") or args.get("file_path") or ""
        try:
            _base, target = self._resolver(ident)(str(fp))
            if not target.is_file() or target.stat().st_size > files_tools.MAX_READ_BYTES:
                return "", "", ""
            raw = target.read_bytes()
        except (OSError, files_tools.FileToolError):
            return "", "", ""  # the read itself reports the problem
        key = f"{str(target).lower()}#{part}"
        known = str(args.get("if_none_match") or args.get("known_hash") or args.get("etag") or "").strip()
        if not (known and self.store.config.get("conditional_reread") is True
                and self.context.reread.allows(identity_name, key, known)):
            return "", key, ""
        return known, key, files_tools.decode_for_reading(raw)[0]

    def _unchanged(self, res: dict, text: str) -> dict:
        res["anchor"] = context_engine.anchor(res["path"], text, res["content_hash"])
        return res

    def _attach_context(self, identity_name: str, ident: dict, res: dict, path: str) -> None:
        """Snapshot the file just delivered and hand the AI a handle to it."""
        if not isinstance(res, dict) or res.get("unchanged"):
            return
        try:
            _base, target = self._resolver(ident)(path)
            if target.stat().st_size > context_engine.SNAPSHOT_MAX_BYTES:
                return
            raw = target.read_bytes()
        except (OSError, files_tools.FileToolError):
            return
        if files_tools.detect_text_encoding(raw) is None:
            return
        rec = self.context.snapshots.save(
            identity_name, "file", str(res.get("path") or path), envelope.sha256_short(raw),
            files_tools.decode_for_reading(raw)[0], scope=self._auth_scope(identity_name, ident))
        res["ctx"] = {"id": rec["context_id"], "chunks": len(rec["chunks"])}

    def _open_handle(self, identity_name: str, ident: dict, context_id: str) -> tuple[dict, str, str]:
        """(record, text, stale note). Permission is checked again on every use: a handle
        never keeps access that the owner took away."""
        rec, text = self.context.snapshots.get(identity_name, context_id)
        denied = files_tools.FileToolError(
            "GH-CTX-05", "O acesso desta IA mudou desde que este context_id foi criado.",
            next_step="Leia o arquivo ou refaça a consulta para receber um context_id novo.")
        if rec["scope"] != self._auth_scope(identity_name, ident):
            raise denied
        resolve = self._resolver(ident)
        for p in rec["paths"]:
            resolve(p)
        stale = ""
        if rec["kind"] == "file":
            _base, target = resolve(rec["path"])
            try:
                current = envelope.sha256_short(target.read_bytes())
            except OSError:
                current = ""
            if current != rec["revision"]:
                now = f"revisão atual {current}" if current else "arquivo removido"
                stale = f"Desatualizado: a fonte mudou depois deste snapshot ({now}); leia o arquivo de novo para a versão atual."
        return rec, text, stale

    def _exec_builtin(self, identity_name: str, ident: dict, tool: str, args: dict, *, session_id: str = "") -> dict:
        root = self.store.root
        sub = ident.get("subfolder") or ""
        limits = ident.get("limits", policy.DEFAULT_LIMITS)
        eff = sorted(policy.effective_scopes(ident, self.store.session_profile))
        mcp_scopes = [_SCOPE_MCP_ALIAS.get(s, s) for s in eff]

        allow_out = bool(ident.get("allow_outside_root"))
        if tool == "get_config":
            eff_root = root
            if root and sub:
                eff_root = root.rstrip("\\/") + "\\" + sub
            wkey = session_id or identity_name
            first_call = wkey not in self._welcomed_sessions
            self._welcomed_sessions.add(wkey)
            cfg_out: dict = {
                "identity": identity_name,
                "label": ident.get("label", identity_name),
                "preset": ident.get("preset", "custom"),
                "scopes": mcp_scopes,
                "workspace_scope": "extended" if allow_out else "workspace_only",
                "session_profile": self.store.session_profile,
                "root": eff_root,
                "tools": [t["name"] for t in self._tools_for(identity_name)],
                "skills": self.skills.catalog_for(ident),
                "limits": limits,
                "first_call": first_call,
                "catalog_notice": self.catalog.notice_for_model(identity_name, ident.get("label", "")),
            }
            if first_call:
                cfg_out["welcome"] = (
                    "Bem-vindo ao Gatehouse. Você está autorizado pelo dono a trabalhar na pasta aprovada "
                    "usando os escopos listados acima. Para economizar bytes, prefira read_outline + fatias (start_line) "
                    "e envie if_none_match (content_hash/etag) em releituras. Ações destrutivas pausam para "
                    "confirmação do dono."
                )
            return cfg_out
        if tool == "tool_describe":
            tname = str(args.get("name") or "").strip()
            if not tname:
                return {"tools": [f"{s['name']}: {s['description']}" for s in self._tools_for(identity_name, variants=True)]}
            if "__" in tname and self.external_describe:
                ext_desc = self.external_describe(tname)
                if ext_desc:
                    return ext_desc
            detail = full_schema(tname)
            if detail:
                return {**detail, "origin": "native"}
            raise files_tools.FileToolError("unknown_tool", f"Ferramenta '{tname}' não encontrada.",
                                            next_step="Consulte tools/list para ver as ferramentas disponíveis.")
        if tool == "skill_list":
            return {"skills": self.skills.catalog_for(ident)}
        if tool == "skill_load":
            return self.skills.load(
                str(args.get("name") or ""),
                ident=ident,
                section=str(args.get("section") or ""),
                ref=str(args.get("ref") or ""),
                if_none_match=str(args.get("if_none_match") or args.get("etag") or ""),
            )
        if tool == "skill_run":
            eff_root, _ = files_tools.resolve_safe(root, sub, "", [self.store.home])
            t_lim = min(float(args.get("timeout") or limits.get("terminal_timeout", 60)),
                        float(limits.get("terminal_timeout", 120)))
            return self.skills.run_script(
                str(args.get("name") or ""),
                str(args.get("script") or ""),
                ident=ident,
                args_list=args.get("args") if isinstance(args.get("args"), list) else [],
                root=str(eff_root),
                term_logs=self.term_logs,
                timeout=t_lim,
            )
        if tool == "context_query":
            return self.context.run_plan(args.get("steps"), resolve=self._resolver(ident),
                                         identity=identity_name, scope=self._auth_scope(identity_name, ident))
        if tool == "query_context":
            rec, text, stale = self._open_handle(identity_name, ident, str(args.get("context_id") or ""))
            steps = args.get("steps") or [{"op": "find", "text": str(args.get("query") or ""), "context": 2}]
            if not args.get("steps") and not args.get("query"):
                raise files_tools.FileToolError("GH-CTX-01", "Informe 'query' ou 'steps'.",
                                                next_step="Passe o texto a procurar ou a lista de operações.")
            res = self.context.query(steps, rec=rec, text=text, scope=self._auth_scope(identity_name, ident))
            if stale:
                res["stale"] = stale
            return res
        if tool == "read_chunk":
            rec, text, stale = self._open_handle(identity_name, ident, str(args.get("context_id") or ""))
            cid = str(args.get("chunk_id") or "")
            num = int(cid[1:]) if cid[:1] == "c" and cid[1:].isdigit() else 0
            if not 1 <= num <= len(rec["chunks"]):
                raise files_tools.FileToolError(
                    "GH-CTX-04", f"chunk_id inexistente neste contexto: {cid[:20]}.",
                    next_step=f"Use c1 a c{len(rec['chunks'])}.")
            start, end = rec["chunks"][num - 1]
            part = "".join(text.splitlines(keepends=True)[start - 1:end])
            res = {"path": rec["path"], "chunk": cid, "start_line": start, "end_line": end,
                   "content_hash": rec["revision"], "content": part}
            if stale:
                res["stale"] = stale
            return res
        if tool == "list_directory":
            return self.files.list_directory(
                root, sub, args.get("path", ""),
                allow_outside_root=allow_out,
                if_none_match=str(args.get("if_none_match") or args.get("etag") or ""),
                offset=int(args.get("offset") or 0),
                limit=args.get("limit"),
                who=identity_name,
            )
        if tool == "read_outline":
            fp = args.get("path") or args.get("file_path")
            if not fp:
                raise files_tools.FileToolError("invalid_args", "Informe o caminho do arquivo em 'path' (GH-MCP-01).")
            base, target = files_tools.resolve_safe(root, sub, str(fp), [self.store.home], allow_outside_root=allow_out)
            if not target.is_file():
                raise files_tools.FileToolError("not_found", "Arquivo não encontrado.",
                                                next_step="Confirme o caminho com list_directory ou search_code.",
                                                file_path=str(fp))
            ol = self.code_index.get_outline(base, target, identity=identity_name)
            rel, outside = files_tools._display_path(target, base)
            known, ledger_key, cur_text = self._condition(identity_name, ident, args, "outline")
            if known and known == ol.get("content_hash"):
                res_u: dict = {
                    "path": rel, "content_hash": ol["content_hash"], "unchanged": True,
                    "total_bytes": int(ol["total_bytes"]), "_baseline_bytes": int(ol["total_bytes"]),
                    "_delta_hit": True, "_economy_basis": "outline_delta_unchanged",
                }
                if outside:
                    res_u["scope"] = "extended"
                    res_u["_outside_root"] = True
                return self._unchanged(res_u, cur_text)
            is_reuse = bool(ol.get("cached_reuse"))
            res = {"path": rel, **ol, "_baseline_bytes": int(ol["total_bytes"]),
                   "_quorum_reuse": is_reuse,
                   "_economy_basis": "quorum_outline_cache" if is_reuse else "outline_vs_full"}
            if outside:
                res["scope"] = "extended"
                res["_outside_root"] = True
            if ledger_key:
                self.context.reread.delivered(identity_name, ledger_key, str(res.get("content_hash")))
            self._attach_context(identity_name, ident, res, str(fp))
            return res
        if tool == "read_lines":
            fp = args.get("path") or args.get("file_path")
            if not fp:
                raise files_tools.FileToolError("invalid_args", "Informe o caminho do arquivo em 'path' (GH-MCP-01).")
            base, target = files_tools.resolve_safe(root, sub, str(fp), [self.store.home], allow_outside_root=allow_out)
            if not target.is_file():
                raise files_tools.FileToolError("not_found", "Arquivo não encontrado.",
                                                next_step="Confirme o caminho com list_directory ou search_code.",
                                                file_path=str(fp))
            raw_b = target.read_bytes()
            cur_hash = envelope.sha256_short(raw_b)
            text = files_tools.decode_for_reading(raw_b)[0]
            known, ledger_key, _t = self._condition(
                identity_name, ident, args, f"{args.get('start_line') or 1}-{args.get('end_line') or ''}")
            if known and known == cur_hash:
                rel, outside = files_tools._display_path(target, base)
                res_u = {"path": rel, "content_hash": cur_hash, "unchanged": True,
                         "total_bytes": len(raw_b), "_baseline_bytes": len(raw_b),
                         "_delta_hit": True, "_economy_basis": "delta_unchanged"}
                if outside:
                    res_u["_outside_root"] = True
                return self._unchanged(res_u, text)
            sl = economy.slice_lines(envelope.redact_keep_lines(text), start_line=int(args.get("start_line") or 1),
                                     end_line=args.get("end_line"))
            rel, outside = files_tools._display_path(target, base)
            cache_key = f"file:{str(target.resolve()).lower()}"
            if len(raw_b) <= files_tools.MAX_READ_BYTES:
                self.content_cache.remember_text(identity_name, cache_key, cur_hash, text)
            res = {"path": rel, "content_hash": cur_hash, **sl,
                   "_baseline_bytes": int(sl["total_bytes"]), "_economy_basis": "lines_slice_vs_full"}
            if sl["bytes_read"] > envelope.NATIVE_TEXT_MAX_BYTES:
                # Keep whole lines up to the text ceiling; a cut is not economy.
                kept, used = [], 0
                for line in sl["content"].splitlines(keepends=True):
                    used += len(line.encode("utf-8"))
                    if kept and used > envelope.NATIVE_TEXT_MAX_BYTES:
                        break
                    kept.append(line)
                end = sl["start_line"] + len(kept) - 1
                if end < sl["end_line"]:
                    part = "".join(kept)
                    res.update(content=part, end_line=end, bytes_read=len(part.encode("utf-8")),
                               truncated=True, next_start_line=end + 1)
                    res.pop("bytes_saved", None)
                    res.pop("_baseline_bytes", None)
                    res["_economy_basis"] = "read_truncated"
            if outside:
                res["scope"] = "extended"
                res["_outside_root"] = True
            if ledger_key and res.get("_economy_basis") != "read_truncated":
                self.context.reread.delivered(identity_name, ledger_key, cur_hash)
            self._attach_context(identity_name, ident, res, str(fp))
            return res
        if tool == "search_code":
            eff_root, _ = files_tools.resolve_safe(root, sub, "", [self.store.home])
            q = str(args.get("query") or "")
            mode_s = str(args.get("mode") or "text")
            res = self.code_index.search(eff_root, q, limit=int(args.get("limit") or 15), mode=mode_s)
            res["_baseline_bytes"] = int(res.get("total_indexed_bytes") or 0)
            res["_economy_basis"] = "search_semantic_vs_scan" if res.get("search_mode") == "semântica" else "search_snippets_vs_scan"
            stats = []
            for rel in list(dict.fromkeys([m["path"] for m in res.get("matches") or []]
                                          + [s["path"] for s in res.get("symbols") or []]))[:10]:
                try:
                    hint = self.files.stat_hint(self._resolver(ident)(rel)[1])
                except (OSError, files_tools.FileToolError):
                    continue
                if hint:
                    stats.append({"path": rel, **hint})
            if stats:
                res["stats"] = stats
            found = envelope.native_body("search_code", res)
            if found and res.get("search_mode") != "semântica":
                paths = sorted({m["path"] for m in res.get("matches") or []} | {s["path"] for s in res.get("symbols") or []})
                rec = self.context.snapshots.save(
                    identity_name, "search", f"busca:{q}", envelope.sha256_short(found), found,
                    scope=self._auth_scope(identity_name, ident), paths=paths)
                res["ctx"] = {"id": rec["context_id"], "chunks": len(rec["chunks"])}
            return res
        if tool == "read_file":
            fp = args.get("path") if args.get("path") is not None else args.get("file_path")
            if not fp:
                raise files_tools.FileToolError("invalid_args", "Informe o caminho do arquivo em 'path' (GH-MCP-01).")
            mode = str(args.get("mode") or "full").lower()
            if mode == "outline":
                return self._exec_builtin(identity_name, ident, "read_outline",
                                          {"path": fp, "if_none_match": args.get("if_none_match", "")},
                                          session_id=session_id)
            if mode == "lines":
                return self._exec_builtin(identity_name, ident, "read_lines",
                                          {"path": fp, "start_line": args.get("start_line", 1),
                                           "end_line": args.get("end_line")},
                                          session_id=session_id)
            known, ledger_key, cur_text = self._condition(identity_name, ident, args, "all")
            res = self.files.read_file(
                root, sub, str(fp),
                offset=args.get("offset", 0), limit=args.get("limit"),
                max_file_bytes=limits.get("max_file_bytes", files_tools.MAX_READ_BYTES),
                allow_outside_root=allow_out,
                if_none_match=known,
                who=identity_name,
                text_ceiling=envelope.NATIVE_TEXT_MAX_BYTES,
            )
            if res.pop("_cut", False):
                res["_economy_basis"] = "read_truncated"
            if res.get("bytes_saved") and not res.get("_baseline_bytes"):
                res["_baseline_bytes"] = int(res.get("total_bytes") or 0)
                res["_economy_basis"] = "partial_read_vs_full"
            if res.get("unchanged"):
                return self._unchanged(res, cur_text)
            if (ledger_key and "content" in res and not res.get("offset") and not res.get("truncated")
                    and res.get("_economy_basis") != "read_truncated"):
                self.context.reread.delivered(identity_name, ledger_key, str(res.get("content_hash")))
            self._attach_context(identity_name, ident, res, str(fp))
            return res
        # The approval card said whether this can be undone: a copy promised there is made even
        # if the switch went off while it waited, and one turned on meanwhile is made too.
        keep = policy.keeps_undo(ident) or policy.keeps_undo(self.store.identity(identity_name))
        if tool == "write_file":
            return self.files.write_file(
                root, sub, args["path"], args.get("content", ""),
                mode=args.get("mode", "create"), who=identity_name,
                max_file_bytes=limits.get("max_file_bytes", files_tools.MAX_READ_BYTES),
                allow_outside_root=allow_out, keep_copy=keep,
                expected_hash=str(args.get("expected_hash") or args.get("base_hash") or args.get("etag") or ""),
            )
        if tool == "edit_file":
            res = self.files.edit_file(
                root, sub, args["path"], args.get("old_text") or "", args.get("new_text"), edits=args.get("edits"),
                who=identity_name, allow_outside_root=allow_out, keep_copy=keep,
                expected_hash=str(args.get("expected_hash") or args.get("base_hash") or args.get("etag") or ""),
            )
            res["_baseline_bytes"] = int(res.get("bytes_after") or 0)
            res["_economy_basis"] = "compact_diff"
            return res
        if tool == "rename_file":
            return self.files.rename_file(root, sub, args["src"], args["dst"], who=identity_name,
                                          allow_outside_root=allow_out, keep_copy=keep)
        if tool == "delete_file":
            return self.files.delete_file(root, sub, args["path"], who=identity_name,
                                          allow_outside_root=allow_out, keep_copy=keep)
        if tool == "run_terminal":
            eff_root, _ = files_tools.resolve_safe(root, sub, "", [self.store.home])
            t_lim = min(float(args.get("timeout") or limits.get("terminal_timeout", 120)),
                        float(limits.get("terminal_timeout", 120)))
            res = self.term.run_terminal(args["command"], who=identity_name, root=str(eff_root),
                                         timeout=t_lim, allowlist=ident.get("allowlist"))
            return self._cut_output(res)
        if tool == "read_terminal_log":
            lid = str(args["log_id"])
            # A page has to fit in the text block, which is the only place it travels.
            page = min(int(args.get("limit") or 16384), envelope.NATIVE_TEXT_MAX_BYTES - 8192)
            if lid.startswith("chk_"):
                ch = self.chunks.read_chunk(lid, offset=int(args.get("offset") or 0), limit=page)
                if ch is not None:
                    return ch
            return self.term_logs.read_log(lid, offset=int(args.get("offset") or 0), limit=page)
        if tool == "run_job":
            eff_root, _ = files_tools.resolve_safe(root, sub, "", [self.store.home])
            t_lim = min(float(args.get("timeout") or limits.get("terminal_timeout", 300)),
                        float(limits.get("terminal_timeout", 300)))
            return self.term.run_job(args["command"], who=identity_name, root=str(eff_root),
                                     timeout=t_lim, allowlist=ident.get("allowlist"))
        if tool == "job_status":
            return self._cut_output(self.term.job_status(args["job_id"], who=identity_name))
        if tool == "job_cancel":
            return self.term.job_cancel(args["job_id"], who=identity_name)
        if tool == "run_terminal_elevated":
            eff_root, _ = files_tools.resolve_safe(root, sub, "", [self.store.home])
            t_lim = min(float(args.get("timeout") or limits.get("terminal_timeout", 120)),
                        float(limits.get("terminal_timeout", 120)))
            return self.term.run_terminal_elevated(args["command"], who=identity_name, root=str(eff_root),
                                                   timeout=t_lim, allowlist=ident.get("allowlist"))
        if tool == "screenshot":
            res = computer_use.screenshot(
                max_width=args.get("max_width"),
                crop=str(args.get("crop") or "full"),
                frame_hash=args.get("frame_hash"),
            )
            res["_bytes_saved"] = res.pop("bytes_saved", 0)  # measured: the PNG that was not sent
            res["_economy_basis"] = "vision_downscale_dedup"
            return res
        if tool == "mouse_move":
            return computer_use.mouse_move(args["x"], args["y"])
        if tool == "mouse_click":
            return computer_use.mouse_click(args["x"], args["y"],
                                            button=args.get("button", "left"), double=bool(args.get("double")))
        if tool == "key_press":
            return computer_use.key_press(args["key"])
        if tool == "type_text":
            return computer_use.type_text(args["text"])
        raise files_tools.FileToolError("unknown_tool", f"Ferramenta desconhecida: {tool}")


STOP_WAIT = 3.0  # most stop() waits for calls still writing their records


class GatehouseHTTPServer:
    """Embedded HTTP server for MCP + OAuth 2.1 + hooks for internal API and UI."""

    def __init__(self, dispatcher: MCPDispatcher, *, host: str = DEFAULT_HOST,
                 port: int = DEFAULT_PORT, route_handler=None,
                 oauth_server: oauth.OAuthServer | None = None,
                 approval_queue: approvals.ApprovalQueue | None = None,
                 aggregator=None,
                 public_base_url_fn=None) -> None:
        self.dispatcher = dispatcher
        self.host = host
        self.port = port
        self.route_handler = route_handler
        self.oauth = oauth_server
        self.approvals = approval_queue
        self.aggregator = aggregator
        self.public_base_url_fn = public_base_url_fn
        if self.oauth and not self.dispatcher.oauth_authenticator:
            self.dispatcher.oauth_authenticator = self.oauth.authenticate_access_token
        if self.approvals and not self.dispatcher.approval_handler:
            self.dispatcher.approval_handler = self.approvals.request
        if self.approvals:
            prev_on_new = self.approvals.on_new
            def _wrapped_on_new(item: dict) -> None:
                try:
                    if prev_on_new:
                        prev_on_new(item)  # a failure reaches the queue, which puts it on the record
                finally:
                    self._on_approval_pending(item)
            self.approvals.on_new = _wrapped_on_new
        if self.aggregator:
            if not self.dispatcher.external_list:
                self.dispatcher.external_list = self.aggregator.list_tools_for
            if not self.dispatcher.external_call:
                self.dispatcher.external_call = self.aggregator.call_tool
            if not self.dispatcher.external_describe and hasattr(self.aggregator, "describe_tool"):
                self.dispatcher.external_describe = self.aggregator.describe_tool
            if hasattr(self.aggregator, "on_tools_changed") and not self.aggregator.on_tools_changed:
                self.aggregator.on_tools_changed = self.broadcast_tools_changed
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._sse_stop = threading.Event()
        self._mcp_sessions_lock = threading.Lock()
        self._mcp_sessions: dict[str, dict] = {}
        self.dispatcher.on_tools_changed = self.broadcast_tools_changed
        self._catalog_ev = threading.Event()
        self._calls = call_link.Pump()
        self._busy_cv = threading.Condition()
        self._busy = 0  # exchanges not finished yet, their records included
        self._catalog_silent = False
        self.dispatcher.term.on_job_done = self._on_job_done
        if self.aggregator is not None and hasattr(self.aggregator, "hibernate_idle"):
            def _hib_loop():
                while not self._sse_stop.wait(timeout=30.0):
                    try:
                        self.aggregator.hibernate_idle()
                    except Exception:
                        pass
            threading.Thread(target=_hib_loop, name="gh-agg-hib", daemon=True).start()

    def _on_job_done(self, ev: dict) -> None:
        """Push structured job/test completion SSE event to identity's active session."""
        who = str(ev.get("who") or "")
        if not who:
            return
        full_out = (ev.get("stdout") or "") + ("\n--- STDERR ---\n" + ev["stderr"] if ev.get("stderr") else "")
        log_id = None
        if len(full_out.encode("utf-8")) > 512:
            _, meta = self.dispatcher.term_logs.smart_truncate(full_out, max_bytes=512)
            log_id = meta.get("log_id")
        ts = ev.get("test_summary") or {}
        params = {
            "job_id": ev.get("job_id", ""),
            "status": ev.get("status", "done"),
            "exit_code": ev.get("exit_code"),
            "duration_ms": ev.get("duration_ms", 0),
            "is_test": bool(ts.get("is_test")),
            "verdict": ts.get("verdict", "passed" if ev.get("exit_code") == 0 else "failed"),
            "passed": int(ts.get("passed", 0)),
            "failed": int(ts.get("failed", 0)),
            "errors": int(ts.get("errors", 0)),
            "failures": ts.get("failures") or [],
            "excerpt": ts.get("excerpt", ""),
        }
        if log_id:
            params["log_id"] = log_id
            params["next_hint"] = f"Use read_file(path='{log_id}') para o log completo sob demanda."
        notif = {"jsonrpc": "2.0", "method": "notifications/gatehouse/job_completed", "params": params}
        with self._mcp_sessions_lock:
            sids = [sid for sid, rec in self._mcp_sessions.items() if rec.get("identity") == who]
        for sid in sids:
            self.push_mcp_notification(sid, notif)

    def _on_approval_pending(self, item: dict) -> None:
        """Push approval_pending SSE notification to identity's active session."""
        who = str(item.get("who") or "")
        if not who:
            return
        notif = {
            "jsonrpc": "2.0",
            "method": "notifications/gatehouse/approval_pending",
            "params": {
                "approval_id": item.get("id", ""),
                "action": item.get("action", ""),
                "summary": item.get("summary", ""),
                "message": "Pausei esta ação para aguardar a confirmação do dono.",
            },
        }
        with self._mcp_sessions_lock:
            sids = [sid for sid, rec in self._mcp_sessions.items() if rec.get("identity") == who]
        for sid in sids:
            self.push_mcp_notification(sid, notif)

    def owner_alerts(self) -> dict:
        """What waits for the owner, for the shell's alerts outside the window. /health has
        no login, so it carries who and what kind of action, never paths or commands."""
        store_ = self.dispatcher.store
        waiting: list[tuple[str, str, str]] = []
        for a in (self.approvals.pending() if self.approvals else []):
            who = str((store_.identity(a["who"]) or {}).get("label") or a["who"])
            pt, en = (policy.ACTION_TEXT[lg].get(a["action"], fallback)
                      for lg, fallback in (("pt", "fazer uma ação sensível"), ("en", "do a sensitive action")))
            waiting.append((a["id"], f"{who} quer {pt}. Abra o Gatehouse para aprovar ou negar.",
                            f"{who} wants to {en}. Open Gatehouse to approve or deny."))
        for r in (self.oauth.pending_auth_requests() if self.oauth else []):
            name = str(r.get("client_name") or "Uma IA web")
            waiting.append((str(r.get("id") or name), f"{name} quer se conectar. Abra o Gatehouse para aprovar ou negar.",
                            f"{name} wants to connect. Open Gatehouse to approve or deny."))
        for prefix in (self.aggregator.waiting_reapproval() if hasattr(self.aggregator, "waiting_reapproval") else []):
            waiting.append((f"mcp:{prefix}", f"O MCP {prefix} mudou e espera você reaprovar.",
                            f"The {prefix} MCP changed and is waiting for you to reapprove it."))
        more = len(waiting) - 1
        prefs = getattr(self.route_handler, "_ui_prefs", None) or {}
        return {
            "pending_ids": [w[0] for w in waiting],
            "pending_text": {
                "pt": waiting[0][1] + (f" (+{more})" if more else "") if waiting else "",
                "en": waiting[0][2] + (f" (+{more})" if more else "") if waiting else "",
            },
            "alerts": {ch: bool(prefs.get(f"alert_{ch}", True)) for ch in ("flash", "tray", "toast")},
        }

    def broadcast_tools_changed(self) -> int:
        """Announce tools/list_changed to every session (an aggregated MCP came or went)."""
        sent = self._announce_tools_changed(None)
        self._catalog_silent = True  # already announced; the watcher only records it
        self._catalog_ev.set()
        return sent

    def _announce_tools_changed(self, identity: str | None) -> int:
        """Sessions with an open SSE stream get the notification now. The others (Claude web
        never opens one) get it inside the answer of their next call."""
        with self._mcp_sessions_lock:
            targets = [(sid, rec) for sid, rec in self._mcp_sessions.items()
                       if identity is None or rec["identity"] == identity]
            for _sid, rec in targets:
                rec["tools_dirty"] = not rec["sse_active"]
        sent = 0
        for sid, rec in targets:
            if rec["sse_active"] and self.push_mcp_notification(sid, TOOLS_CHANGED):
                sent += 1
        if targets and self.oauth:
            self.oauth.diag("tools_changed", identity=identity or "*", sse=sent, next_call=len(targets) - sent)
        return sent

    def _on_store_change(self) -> None:
        self._catalog_ev.set()

    def sync_catalogs(self, *, announce: bool = True) -> list[str]:
        """Compare every AI's catalog with the last one; announce only to those that changed."""
        changed = []
        identities = self.dispatcher.store.identities()
        for name, ident in identities.items():
            state = "revoked" if ident.get("revoked") else "paused" if ident.get("paused") else "on"
            if self.dispatcher.catalog.update(name, self.dispatcher._tools_for(name), state=state):
                changed.append(name)
        changed += self.dispatcher.catalog.forget_missing(set(identities))
        if announce:
            for name in changed:
                self._announce_tools_changed(name)
        return changed

    def _catalog_loop(self) -> None:
        announce = False  # the first pass only learns the catalogs
        while not self._sse_stop.is_set():
            silent, self._catalog_silent = self._catalog_silent, False
            try:
                self.sync_catalogs(announce=announce and not silent)
            except Exception as exc:
                audit.record("catalog_sync_failed", file=self.dispatcher.audit_file, error=str(exc)[:200])
            announce = True
            self._catalog_ev.wait()
            self._catalog_ev.clear()

    def _get_or_create_mcp_session(self, identity: str, existing_sid: str | None = None) -> tuple[str, queue.Queue]:
        now = time.monotonic()
        with self._mcp_sessions_lock:
            # Prune expired idle sessions (> SESSION_IDLE_TTL) cleanly
            expired = [
                k for k, v in self._mcp_sessions.items()
                if (now - float(v.get("last_seen", now))) > SESSION_IDLE_TTL and not v.get("sse_active")
            ]
            for k in expired:
                rec_e = self._mcp_sessions.pop(k, None)
                if rec_e:
                    rec_e["closed"].set()
                    self.dispatcher.session_guard.reset_session(k)

            if existing_sid and existing_sid in self._mcp_sessions:
                rec = self._mcp_sessions[existing_sid]
                if rec["identity"] == identity:
                    rec["last_seen"] = now
                    return existing_sid, rec["queue"]
                existing_sid = None  # someone else's session: never taken over, a new id is minted
            # Transparent resumption: preserve client's valid session id or mint a fresh one without erroring
            sid = existing_sid if (existing_sid and len(existing_sid) <= 128) else ("ghs_" + secrets.token_urlsafe(18))
            q: queue.Queue = queue.Queue(maxsize=64)
            self._mcp_sessions[sid] = {
                "identity": identity, "queue": q, "closed": threading.Event(),
                "created_at": now, "last_seen": now,
                "sse_active": False, "tools_dirty": False, "resumed": bool(existing_sid),
            }
            return sid, q

    def _take_dirty(self, session_id: str, method: str) -> bool:
        """True once per change, for a tools/call of a session that still has to be told."""
        with self._mcp_sessions_lock:
            rec = self._mcp_sessions.get(session_id)
            if not rec or not rec["tools_dirty"] or method not in ("tools/call", "tools/list"):
                return False
            rec["tools_dirty"] = False
            return method == "tools/call"

    def push_mcp_notification(self, session_id: str, payload: dict) -> bool:
        with self._mcp_sessions_lock:
            rec = self._mcp_sessions.get(session_id)
        if not rec or rec["closed"].is_set():
            return False
        try:
            rec["queue"].put_nowait(payload)
            return True
        except queue.Full:
            return False

    def _close_mcp_session(self, session_id: str, identity: str) -> bool:
        """Close a session of this identity. False when it has none with that id."""
        with self._mcp_sessions_lock:
            rec = self._mcp_sessions.get(session_id)
            if not rec or rec["identity"] != identity:
                return False
            del self._mcp_sessions[session_id]
        if rec:
            rec["closed"].set()
            try:
                rec["queue"].put_nowait(None)
            except queue.Full:
                pass
        return True

    def start(self) -> int:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 60.0

            def log_message(self, fmt, *args):
                pass  # silent: never spam stdout/console

            def _send_bytes(self, status: int, body: bytes, content_type: str,
                            extra_headers: dict | None = None):
                hdrs = dict(extra_headers or {})
                out_body = body
                # Gzip compression when client accepts gzip and body >= 256 B
                ae = (self.headers.get("Accept-Encoding") or "").lower()
                has_ce = any(k.lower() == "content-encoding" for k in hdrs)
                if "gzip" in ae and not has_ce and len(body) >= 256:
                    gz = gzip.compress(body, compresslevel=5)
                    if len(gz) < len(body):
                        out_body = gz
                        hdrs["Content-Encoding"] = "gzip"
                        hdrs.setdefault("Vary", "Accept-Encoding")

                # HTTP/1.1 keep-alive for persistent multiplexed sessions
                req_conn = (self.headers.get("Connection") or "").lower()
                keep = (
                    self.request_version == "HTTP/1.1"
                    and "close" not in req_conn
                    and status < 500
                    and hdrs.get("Connection", "").lower() != "close"
                )
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(out_body)))
                if not any(k.lower() == "cache-control" for k in hdrs):
                    self.send_header("Cache-Control", "no-store")
                if keep:
                    self.send_header("Connection", "keep-alive")
                    self.send_header("Keep-Alive", "timeout=60, max=200")
                    self.close_connection = False
                else:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                for k, v in hdrs.items():
                    if k.lower() == "connection":
                        continue
                    self.send_header(k, v)
                hdr_len = sum(len(x) for x in getattr(self, "_headers_buffer", []) or []) + 2
                self.end_headers()
                if out_body:
                    self.wfile.write(out_body)
                # Bytes this response really put on the socket (status line, headers, body).
                return hdr_len + len(out_body)

            def _send_json(self, status: int, data: dict | None, extra_headers: dict | None = None):
                body = b"" if data is None else json.dumps(data, ensure_ascii=False).encode("utf-8")
                return self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers)

            def _read_body(self) -> bytes:
                te = (self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in te:
                    chunks = []
                    total = 0
                    while True:
                        line = self.rfile.readline(128)
                        if not line:
                            break
                        size_str = line.split(b";", 1)[0].strip()
                        if not size_str:
                            continue
                        if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size_str):
                            raise ValueError("bad_body_length")
                        sz = int(size_str, 16)
                        if sz == 0:
                            while True:
                                tr = self.rfile.readline(4096)
                                if not tr or tr in (b"\r\n", b"\n"):
                                    break
                            break
                        total += sz
                        if total > MAX_BODY_BYTES:
                            raise ValueError("body_too_large")
                        chunks.append(self.rfile.read(sz))
                        self.rfile.read(2)  # CRLF
                    return b"".join(chunks)
                length = (self.headers.get("Content-Length") or "0").strip()
                if not re.fullmatch(r"[0-9]{1,12}", length):
                    raise ValueError("bad_body_length")
                n = int(length)
                if n > MAX_BODY_BYTES:
                    raise ValueError("body_too_large")
                return self.rfile.read(n) if n else b""

            def _refuse_body(self, exc: ValueError) -> int:
                """Answer a body that cannot be read. The connection ends: what is left in it
                would be taken for the next request."""
                big = str(exc) == "body_too_large"
                status = 413 if big else 400
                self._send_json(status, {
                    "error": "body_too_large" if big else "invalid_request",
                    "message": "O pedido passa do limite de 2 MiB." if big else "O tamanho informado para o corpo do pedido não é válido.",
                    "next_step": "Divida o conteúdo em pedidos menores." if big else "Envie o pedido de novo com o tamanho correto.",
                }, {"Connection": "close"})
                return status

            def _base_url(self) -> str:
                # NEVER block on sidecar network I/O during OAuth discovery or MCP calls
                xfh = (self.headers.get("X-Forwarded-Host") or "").strip()
                if xfh and self._is_public_listener():
                    return f"https://{xfh}".rstrip("/")
                if parent.public_base_url_fn:
                    u = parent.public_base_url_fn()
                    if u:
                        return u.rstrip("/")
                proto = "https" if self._is_public_listener() else "http"
                host = self.headers.get("Host") or f"127.0.0.1:{parent.port}"
                return f"{proto}://{host}"

            def _own_addresses(self) -> list[str]:
                host = self.headers.get("Host") or ""
                return [self._base_url(), f"http://{host}", f"https://{host}"]

            def _is_public_listener(self) -> bool:
                # Defense in depth: public port marked by sidecar proxy OR external X-Forwarded-For
                # when not explicitly trusted as private tailnet.
                origin = (self.headers.get("X-Gatehouse-Port") or "").lower()
                if origin == "public":
                    return True
                if origin == "private":
                    return False
                xff = (self.headers.get("X-Forwarded-For") or "").strip()
                if xff and not xff.startswith(("127.", "::1", "100.")):
                    return True
                return False

            def _handle_oauth_get(self, path: str, qs: dict) -> bool:
                if not parent.oauth:
                    return False
                t0 = time.monotonic()
                if path == "/.well-known/oauth-protected-resource" or path.startswith("/.well-known/oauth-protected-resource/"):
                    self._send_json(200, parent.oauth.protected_resource_metadata(self._base_url()))
                    parent.oauth.diag("discovery_resource", path=path, status=200, ms=round((time.monotonic() - t0) * 1000, 1))
                    return True
                if path == "/.well-known/oauth-authorization-server" or path.startswith("/.well-known/oauth-authorization-server/"):
                    self._send_json(200, parent.oauth.authorization_server_metadata(self._base_url()))
                    parent.oauth.diag("discovery_auth_server", path=path, status=200, ms=round((time.monotonic() - t0) * 1000, 1))
                    return True
                if path == "/oauth/authorize":
                    try:
                        req = parent.oauth.start_authorize(qs, bases=self._own_addresses())
                    except oauth.OAuthError as e:
                        parent.oauth.diag("authorize_err", status=e.status, error=e.error, desc=e.description,
                                          client_id=qs.get("client_id", ""))
                        self._send_json(e.status, {"error": e.error, "error_description": e.description})
                        return True
                    parent.oauth.diag("authorize_started", status=200, client_id=req["client_id"], req_id=req["id"])
                    html = parent.oauth.authorize_waiting_html(req["id"], req["client_name"])
                    self._send_bytes(200, html.encode("utf-8"), "text/html; charset=utf-8")
                    return True
                if path == "/oauth/authorize/status":
                    st_info = parent.oauth.auth_request_status(qs.get("id", ""))
                    if not st_info:
                        self._send_json(404, {"error": "not_found"})
                    else:
                        self._send_json(200, st_info)
                    return True
                return False

            def _handle_oauth_post(self, path: str) -> bool:
                if not parent.oauth:
                    return False
                if path not in ("/oauth/register", "/oauth/token", "/oauth/revoke"):
                    return False
                try:
                    raw = self._read_body()
                except ValueError as exc:
                    self._refuse_body(exc)
                    return True
                ctype = (self.headers.get("Content-Type") or "").lower()
                if "application/x-www-form-urlencoded" in ctype:
                    params = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8", errors="replace")).items()}
                else:
                    try:
                        params = json.loads(raw.decode("utf-8")) if raw else {}
                    except ValueError:
                        self._send_json(400, {"error": "invalid_request"})
                        return True
                try:
                    if path == "/oauth/register":
                        resp, _ = parent.oauth.register_client(params, manual=False)
                        parent.oauth.diag("dcr_ok", status=201, client_id=resp["client_id"],
                                          auth_method=resp["token_endpoint_auth_method"])
                        self._send_json(201, resp)
                        return True
                    if path == "/oauth/token":
                        resp = parent.oauth.token(params, auth_header=self.headers.get("Authorization"),
                                                  bases=self._own_addresses())
                        parent.oauth.diag("token_ok", status=200, grant=params.get("grant_type", ""))
                        self._send_json(200, resp)
                        return True
                    if path == "/oauth/revoke":
                        parent.oauth.revoke_token_raw(str(params.get("token") or ""))
                        self._send_json(200, {"ok": True})
                        return True
                except oauth.OAuthError as e:
                    parent.oauth.diag("oauth_post_err", path=path, status=e.status, error=e.error, desc=e.description)
                    self._send_json(e.status, {"error": e.error, "error_description": e.description})
                    return True
                return False

            def _handle_icon_get(self, path: str) -> bool:
                icon_paths = (
                    "/favicon.ico", "/favicon.png", "/favicon-32.png", "/favicon-192.png",
                    "/icon.svg", "/icon-256.png", "/icon-512.png",
                    "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png",
                )
                if path not in icon_paths:
                    return False
                from pathlib import Path as _P
                ui_dir = _P(__file__).resolve().parent / "ui"
                ua = (self.headers.get("User-Agent") or "")[:80]
                cache_hdr = {"Cache-Control": "public, max-age=300"}

                def _serve(data: bytes, ctype: str) -> bool:
                    # record first: a client that reads the diagnostics right after the
                    # response must already find this line (no race on slow machines)
                    if parent.oauth:
                        is_browser = "mozilla/" in ua.lower()
                        parent.oauth.diag("icon_get", path=path, status=200, bytes=len(data),
                                          is_browser=is_browser, ua=ua)
                    self._send_bytes(200, data, ctype, cache_hdr)
                    return True

                if path == "/icon.svg" and (ui_dir / "icon.svg").is_file():
                    return _serve((ui_dir / "icon.svg").read_bytes(), "image/svg+xml; charset=utf-8")
                if path == "/favicon.ico":
                    if (ui_dir / "favicon.ico").is_file():
                        return _serve((ui_dir / "favicon.ico").read_bytes(), "image/x-icon")
                    if (ui_dir / "icon.ico").is_file():
                        return _serve((ui_dir / "icon.ico").read_bytes(), "image/x-icon")
                if path == "/favicon-32.png" and (ui_dir / "favicon-32.png").is_file():
                    return _serve((ui_dir / "favicon-32.png").read_bytes(), "image/png")
                if path in ("/favicon-192.png", "/favicon.png", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
                    if (ui_dir / "favicon-192.png").is_file():
                        return _serve((ui_dir / "favicon-192.png").read_bytes(), "image/png")
                if path == "/icon-512.png" and (ui_dir / "icon-512.png").is_file():
                    return _serve((ui_dir / "icon-512.png").read_bytes(), "image/png")
                if path == "/icon-256.png" and (ui_dir / "icon-256.png").is_file():
                    return _serve((ui_dir / "icon-256.png").read_bytes(), "image/png")
                # Fallback: extract largest PNG from multi-resolution icon.ico
                ico = ui_dir / "icon.ico"
                if ico.is_file():
                    import struct
                    raw = ico.read_bytes()
                    _, _, cnt = struct.unpack("<HHH", raw[:6])
                    best = None
                    best_w = 0
                    for i in range(cnt):
                        b = 6 + i * 16
                        bw, bh, _, _, _, _, sz, off = struct.unpack("<BBBBHHII", raw[b:b + 16])
                        w = 256 if bw == 0 else bw
                        blob = raw[off:off + sz]
                        if blob[:8] == b"\x89PNG\r\n\x1a\n" and w >= best_w:
                            best = blob
                            best_w = w
                    if best:
                        return _serve(best, "image/png")
                return False

            def do_OPTIONS(self):
                self._send_bytes(204, b"", "text/plain", {
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID",
                    "Access-Control-Expose-Headers": "Mcp-Session-Id",
                })

            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
                if path == "/mcp":
                    self._handle_mcp_get()
                    return
                if path == "/health" and not self._is_public_listener():
                    # Lock-free cached status + pending count for tray menu (<1ms)
                    net_up = False
                    if parent.route_handler:
                        net_up = bool((getattr(parent.route_handler, "_cached_net", None) or {}).get("running"))
                    pend_n = 0
                    if parent.approvals:
                        try:
                            pend_n += len(parent.approvals.pending())
                        except Exception:
                            pass
                    if parent.oauth:
                        try:
                            pend_n += len(parent.oauth.pending_auth_requests())
                        except Exception:
                            pass
                    self._send_json(200, {
                        "ok": True,
                        "version": __version__,
                        "network_running": net_up,
                        "pending_count": pend_n,
                        **parent.owner_alerts(),
                    })
                    return
                if self._handle_icon_get(path):
                    return
                if self._handle_oauth_get(path, qs):
                    return
                if parent.route_handler and parent.route_handler(self, "GET"):
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self):
                path = urllib.parse.urlsplit(self.path).path
                if path == "/mcp":
                    self._handle_mcp()
                    return
                if self._handle_oauth_post(path):
                    return
                if parent.route_handler and parent.route_handler(self, "POST"):
                    return
                self._send_json(404, {"error": "not_found"})

            def do_DELETE(self):
                path = urllib.parse.urlsplit(self.path).path
                if path == "/mcp":
                    self._handle_mcp_delete()
                    return
                if parent.route_handler and parent.route_handler(self, "DELETE"):
                    return
                self._send_json(404, {"error": "not_found"})

            def _www_auth_header(self) -> dict:
                rm = f'{self._base_url()}/.well-known/oauth-protected-resource/mcp'
                return {"WWW-Authenticate": f'Bearer realm="gatehouse", resource_metadata="{rm}"'}

            def _handle_mcp_get(self):
                t0 = time.monotonic()
                accept = (self.headers.get("Accept") or "")[:80]
                identity, reason = parent.dispatcher.authenticate_header_verbose(self.headers.get("Authorization"))
                if not identity:
                    self._send_json(401, {"error": "unauthorized", "message": "Autenticação necessária."},
                                    self._www_auth_header())
                    if parent.oauth:
                        parent.oauth.diag("mcp_get", auth="denied", reason=reason, accept=accept,
                                          status=401, ms=round((time.monotonic() - t0) * 1000, 1))
                    return
                if "text/event-stream" not in accept.lower() and accept.strip() not in ("", "*/*"):
                    self._send_json(406, {"error": "not_acceptable", "message": "GET /mcp requer Accept: text/event-stream."})
                    if parent.oauth:
                        parent.oauth.diag("mcp_get", auth="ok", identity=identity, reason=reason, accept=accept,
                                          status=406, ms=round((time.monotonic() - t0) * 1000, 1))
                    return

                req_sid = (self.headers.get("Mcp-Session-Id") or "").strip() or None
                sid, q = parent._get_or_create_mcp_session(identity, req_sid)
                with parent._mcp_sessions_lock:
                    srec = parent._mcp_sessions.get(sid) or {}
                    closed_ev = srec.get("closed")
                    if srec:
                        srec["sse_active"] = True
                        srec["tools_dirty"] = False  # announced on connect, below

                # Open MCP Streamable HTTP SSE stream with priming event (id: 0) + 15s heartbeats
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-store")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("Mcp-Session-Id", sid)
                self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id")
                self.end_headers()
                self.close_connection = True

                if parent.oauth:
                    parent.oauth.diag("mcp_get", auth="ok", identity=identity, reason=reason, accept=accept,
                                      session_id=sid, status=200, ms=round((time.monotonic() - t0) * 1000, 1))

                event_id = 0
                try:
                    # Priming event (MCP Streamable HTTP standard): id 0 + retry hint
                    self.wfile.write(b"id: 0\nretry: 5000\ndata: \n\n")
                    # Announce tools/list_changed on connect so clients refresh dynamic tools
                    event_id = 1
                    init_notif = json.dumps(TOOLS_CHANGED).encode("utf-8")
                    self.wfile.write(f"id: {event_id}\nevent: message\ndata: ".encode("ascii") + init_notif + b"\n\n")
                    self.wfile.flush()
                    self.connection.settimeout(None)
                    while not parent._sse_stop.is_set() and (closed_ev is None or not closed_ev.is_set()):
                        try:
                            item = q.get(timeout=15.0)
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                            continue
                        if item is None:
                            break
                        event_id += 1
                        blob = json.dumps(item, ensure_ascii=False).encode("utf-8")
                        self.wfile.write(f"id: {event_id}\nevent: message\ndata: ".encode("ascii") + blob + b"\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    pass
                finally:
                    with parent._mcp_sessions_lock:
                        srec2 = parent._mcp_sessions.get(sid)
                        if srec2:
                            srec2["sse_active"] = False
                            srec2["last_seen"] = time.monotonic()

            def _handle_mcp_delete(self):
                t0 = time.monotonic()
                identity, reason = parent.dispatcher.authenticate_header_verbose(self.headers.get("Authorization"))
                if not identity:
                    self._send_json(401, {"error": "unauthorized", "message": "Autenticação necessária."},
                                    self._www_auth_header())
                    if parent.oauth:
                        parent.oauth.diag("mcp_delete", auth="denied", reason=reason,
                                          status=401, ms=round((time.monotonic() - t0) * 1000, 1))
                    return
                req_sid = (self.headers.get("Mcp-Session-Id") or "").strip()
                if req_sid and not parent._close_mcp_session(req_sid, identity):
                    self._send_json(404, {"error": "session_not_found", "message": "Esta IA não tem uma sessão com esse id.",
                                          "next_step": "Nada a fechar: siga sem o id ou inicie uma sessão nova."})
                    if parent.oauth:
                        parent.oauth.diag("mcp_delete", auth="ok", identity=identity, status=404,
                                          ms=round((time.monotonic() - t0) * 1000, 1))
                    return
                self._send_bytes(204, b"", "text/plain")
                if parent.oauth:
                    parent.oauth.diag("mcp_delete", auth="ok", identity=identity, session_id=req_sid,
                                      status=204, ms=round((time.monotonic() - t0) * 1000, 1))

            def _handle_mcp(self):
                t0 = time.monotonic()
                try:
                    raw = self._read_body()
                except ValueError as exc:
                    status = self._refuse_body(exc)
                    if parent.oauth:
                        parent.oauth.diag("mcp_post", auth="skipped", reason=str(exc),
                                          status=status, ms=round((time.monotonic() - t0) * 1000, 1))
                    return
                identity, reason = parent.dispatcher.authenticate_header_verbose(self.headers.get("Authorization"))
                if not identity:
                    self._send_json(401, {"error": "unauthorized", "message": "Autenticação necessária."},
                                    self._www_auth_header())
                    if parent.oauth:
                        parent.oauth.diag("mcp_post", auth="denied", reason=reason,
                                          status=401, ms=round((time.monotonic() - t0) * 1000, 1))
                    return
                try:
                    msg = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None,
                                          "error": {"code": -32700, "message": "JSON inválido."}})
                    if parent.oauth:
                        parent.oauth.diag("mcp_post", auth="ok", identity=identity, method="invalid_json",
                                          status=400, ms=round((time.monotonic() - t0) * 1000, 1))
                    return
                method = msg.get("method", "") if isinstance(msg, dict) else "batch"
                req_sid = (self.headers.get("Mcp-Session-Id") or "").strip() or None
                sid, _ = parent._get_or_create_mcp_session(identity, req_sid)
                inm = (self.headers.get("If-None-Match") or "").strip().strip('"')
                parent.dispatcher.begin_wire_measure()
                wire_total = 0
                resp_hdrs = {
                    "Mcp-Session-Id": sid,
                    "Access-Control-Expose-Headers": "Mcp-Session-Id, X-Tools-Etag",
                }
                accepts_sse = "text/event-stream" in (self.headers.get("Accept") or "").lower()
                link = None
                if method == "tools/call" and msg.get("id") is not None:
                    call = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                    meta = call.get("_meta") if isinstance(call.get("_meta"), dict) else {}
                    link = call_link.CallLink(self, resp_hdrs, token=meta.get("progressToken"), sse=accepts_sse)
                    parent._calls.add(link)
                    call_link.bind(link)
                try:
                    try:
                        resp = parent.dispatcher.handle_rpc(
                            identity, msg, base_url=self._base_url(),
                            session_id=(sid if req_sid else identity), known_tools_etag=inm,
                        )
                    except Exception as exc:
                        if not (link and link.opened):
                            raise
                        # The answer is already open: end it with a cause, never with silence.
                        audit.record("tool_call_failed", who=identity, result="error",
                                     file=parent.dispatcher.audit_file, tool=str(call.get("name") or ""), error=str(exc)[:200])
                        resp = parent.dispatcher._err(
                            msg.get("id"), -32603, "Falha interna do Gatehouse nesta chamada. Próximo passo: confira se a "
                            "ação aconteceu antes de pedir de novo e, se repetir, exporte o diagnóstico em Configurações.")
                    # Request as it arrived: request line + headers + body.
                    req_wire = (len(getattr(self, "raw_requestline", b"") or b"")
                                + len(str(self.headers).encode("latin-1", "replace")) + len(raw))
                    extra_diag: dict = {"session_id": sid}
                    if method == "tools/list" and isinstance(resp, dict) and isinstance(resp.get("result"), dict):
                        et = resp["result"].get("etag")
                        if et:
                            resp_hdrs["X-Tools-Etag"] = str(et)
                    if method == "initialize" and isinstance(msg, dict):
                        extra_diag["req_proto"] = (msg.get("params") or {}).get("protocolVersion", "")
                        if isinstance(resp, dict) and isinstance(resp.get("result"), dict):
                            extra_diag["resp_proto"] = resp["result"].get("protocolVersion", "")
                            icons = (resp["result"].get("serverInfo") or {}).get("icons") or []
                            extra_diag["icons"] = [ic.get("src", "") for ic in icons]
                    if resp is None:
                        self._send_json(202, None, resp_hdrs)
                        status = 202
                    else:
                        # Streamable HTTP: a POST may answer as SSE with a notification first.
                        msgs = [resp]
                        if parent._take_dirty(sid, method) and accepts_sse:
                            msgs = [TOOLS_CHANGED, resp]
                            extra_diag["tools_changed"] = "in_answer"
                        # Looked at before sending: a client that read it all and closed did not leave.
                        left = bool(link) and link.gone()
                        resp_wire = link.finish(msgs) if link else None
                        if left:
                            resp_wire = resp_wire or 0
                            self.close_connection = True
                        elif resp_wire is not None:
                            extra_diag["kept_alive"] = True
                        elif len(msgs) > 1:
                            resp_wire = self._send_bytes(200, b"".join(map(call_link.sse_event, msgs)),
                                                         "text/event-stream; charset=utf-8", resp_hdrs) or 0
                        else:
                            resp_wire = self._send_json(200, resp, resp_hdrs) or 0
                        status = 200
                        wire_total = req_wire + resp_wire
                        if left or (link and link.broken):
                            extra_diag["client_gone"] = True
                            res = resp.get("result") if isinstance(resp.get("result"), dict) else {}
                            audit.record("tool_answer_not_delivered", who=identity, file=parent.dispatcher.audit_file,
                                         tool=str(call.get("name") or ""), executed=not (res.get("isError") or "error" in resp))
                finally:
                    if link:
                        parent._calls.remove(link)
                        call_link.bind(None)
                    parent.dispatcher.finish_wire_measure(wire_total)
                if parent.oauth:
                    parent.oauth.diag("mcp_post", auth="ok", identity=identity, reason=reason,
                                      method=method, status=status,
                                      ms=round((time.monotonic() - t0) * 1000, 1), **extra_diag)

        def counted(handle):  # stop() waits for every exchange, records included
            def run(self):
                with parent._busy_call():
                    handle(self)
            return run

        for verb in ("do_GET", "do_POST", "do_DELETE"):
            setattr(Handler, verb, counted(getattr(Handler, verb)))

        class _Srv(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True
            request_queue_size = 64
            slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

            def process_request(self, request, client_address):
                if not self.slots.acquire(blocking=False):
                    self._turn_away(request)
                    return
                try:
                    super().process_request(request, client_address)
                except BaseException:
                    self.slots.release()
                    raise

            def process_request_thread(self, request, client_address):
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    self.slots.release()

            def _turn_away(self, request):
                body = json.dumps({"error": "too_many_connections",
                                   "message": "O Gatehouse já atende o máximo de conexões ao mesmo tempo.",
                                   "next_step": "Espere alguns segundos e tente de novo."}, ensure_ascii=False).encode("utf-8")
                with contextlib.suppress(OSError):
                    request.settimeout(0.05)
                    with contextlib.suppress(TimeoutError):
                        request.recv(65536)  # closing over unread bytes would reset the answer
                    request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json; charset=utf-8\r\n"
                                    b"Retry-After: 5\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                self.shutdown_request(request)

        self._httpd = _Srv((self.host, self.port), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="gh-http", daemon=True)
        self._thread.start()
        self.dispatcher.store.on_change.append(self._on_store_change)
        threading.Thread(target=self._catalog_loop, name="gh-catalog", daemon=True).start()

        if self.aggregator is not None and hasattr(self.aggregator, "hibernate_idle"):
            def _hib_loop():
                while not self._sse_stop.wait(timeout=30.0):
                    try:
                        self.aggregator.hibernate_idle()
                    except Exception:
                        pass
            threading.Thread(target=_hib_loop, name="gh-agg-hib", daemon=True).start()

        return self.port

    @contextlib.contextmanager
    def _busy_call(self):
        with self._busy_cv:
            self._busy += 1
        try:
            yield
        finally:
            with self._busy_cv:
                self._busy -= 1
                self._busy_cv.notify_all()

    def stop(self) -> None:
        self._sse_stop.set()
        self._calls.stop()
        self._catalog_ev.set()
        if self._on_store_change in self.dispatcher.store.on_change:
            self.dispatcher.store.on_change.remove(self._on_store_change)
        if self.aggregator is not None and hasattr(self.aggregator, "hibernate_idle"):
            def _hib_loop():
                while not self._sse_stop.wait(timeout=30.0):
                    try:
                        self.aggregator.hibernate_idle()
                    except Exception:
                        pass
            threading.Thread(target=_hib_loop, name="gh-agg-hib", daemon=True).start()

        with self._mcp_sessions_lock:
            for rec in self._mcp_sessions.values():
                rec["closed"].set()
                try:
                    rec["queue"].put_nowait(None)
                except queue.Full:
                    pass
            self._mcp_sessions.clear()
        if self.approvals:
            self.approvals.deny_all()
        if self.aggregator:
            self.aggregator.close()
        self.dispatcher.term.cancel_all()
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
            # A call writes its economy row and its log line after the answer leaves: without
            # this wait, closing right after a call lost the row or left the file open.
            with self._busy_cv:
                self._busy_cv.wait_for(lambda: self._busy == 0, timeout=STOP_WAIT)
