"""Translation-key scan.

The Portuguese source text IS the key: the UI and the Python modules that reach the
owner's screen keep writing Portuguese, and `gatehouse/ui/i18n-en.json` maps every
such text to English. This module finds those texts so a test can fail on any key
without an English entry — and on any English entry left over without a key.

Dictionary format (`i18n-en.json`):
    {"exact": {"<pt>": "<en>", ...},
     "tpl":   [["<pt with {0} {1}>", "<en with {0} {1}>"], ...],
     "same":  ["<text that reads the same in both languages>", ...]}
`{n}` slots hold whatever was interpolated (numbers, names, paths). At runtime the
file drives the panel: `ui/i18n.js` translates the rendered DOM (toasts, guided errors
and the login pages included). The native shell (tray, dialogs, startup errors) keeps
its own pairs in `src-tauri/src/i18n.rs`, checked here too.
"""
from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "gatehouse" / "ui"
DICT_PATH = UI / "i18n-en.json"
RS_I18N = ROOT / "src-tauri" / "src" / "i18n.rs"


# Python modules whose strings reach the owner's screen (panel, toasts, cards,
# self-test, network, updater, backup, OAuth approval pages, approval summaries).
SCREEN_MODULES = (
    "web_api.py", "network.py", "selftest.py", "updater.py", "backup_archive.py",
    "backup_import.py", "approvals.py", "oauth.py", "economy.py", "sessions.py",
    "license_check.py", "skills.py", "aggregator.py", "procs.py",
    "app.py", "profile.py", "store.py",
)
# Modules that are mostly AI-facing: only these functions reach the owner's screen
# (approval card and activity feed summaries).
SCREEN_FUNCS = {
    "mcp_server.py": ("_human_summary",),
    "catalog_watch.py": ("advice",),
    # the panel shows file-tool errors only when an undo (restore) fails
    "files_tools.py": ("restore", "_restore_rename", "atomic_write_bytes", "_binary_refusal"),
}

_PT_HINT = re.compile(
    r"[áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ]|\b(?:de|do|da|dos|das|para|com|sem|não|nao|seu|sua|você|voce|"
    r"um|uma|na|no|ao|os|as|em|por|que|ou|já|mais|está|esta|pasta|arquivo|arquivos|rede|tente|"
    r"novamente|nenhum|nenhuma|aguarde|ativo|ativa|ligado|desligado|salvar|abrir|fechar|"
    r"conectar|aprovar|negar|desfazer|configurações|início|sair|copiar|endereço|chave|chaves|"
    r"pronto|pronta|erro|falha|limite|hoje|semana|agora|minutos|horas|dias|ontem|IAs|é|"
    r"ativas|ativos|pendentes|conectadas|negadas|chamadas|enviados|poupados)\b",
    re.I,
)
_CODEISH = re.compile(r"^[\w.\-/:#?&=%*+()\[\]{}$@!|<>,;'\"\\ ]*$")


_NOT_TEXT = re.compile(
    r"^(?:[\[.#]|.*\[data-|.*:checked|.*>\w)"           # CSS selectors
    r"|^[A-Z][a-z]+(?:-[A-Z][A-Za-z]*)+$"               # HTTP headers (Content-Type)
    r"|^X-[A-Za-z-]+$"
    r"|^(?:Arrow(?:Up|Down|Left|Right)|Enter|Escape|Tab|Backspace|GET|POST|PUT|DELETE)$"
    r"|^GH-[A-Z]{2,4}-\d+$"                              # error codes stay as they are
    r"|^[\w.\-]+__[\w*]+$"                               # MCP tool names
)


def looks_visible(s: str) -> bool:
    """Broad rule for UI sources: any human-looking text is a key (English look-alikes
    such as 'GitHub' map to themselves in the dictionary's `same` list)."""
    s = s.strip()
    core = re.sub(r"\{\d+\}", "X", s)
    if len(s) < 2 or not re.search(r"[A-Za-zÀ-ú]{2}", re.sub(r"\{\d+\}", "", s)):
        return False
    if re.fullmatch(r"[a-z0-9_\-./:#?&=%*\\]+", core) or re.fullmatch(r"[a-z][a-zA-Z0-9_]*", core):
        # lower-case single words are identifiers, unless they read as Portuguese ("ativas")
        if not (re.fullmatch(r"[a-zà-ú]+", core) and _PT_HINT.fullmatch(core)):
            return False
    if re.search(r";|\S=\S|=>|\|\||&&|\(\)|\bnot allowed\b|\.\w+\(", core) or _NOT_TEXT.search(s):
        return False
    return True


def looks_pt(s: str) -> bool:
    s = s.strip()
    if len(s) < 2 or not re.search(r"[A-Za-zÀ-ú]{2}", s):
        return False
    if re.fullmatch(r"[a-z0-9_\-./]+", s):  # identifiers, ids, css classes, routes
        return False
    return bool(_PT_HINT.search(s))


# --------------------------------------------------------------------------- JS/HTML
_TAG = re.compile(r"<[^<>]*>")
_INTERP = re.compile(r"\$\{(?:[^{}]|\{[^{}]*\})*\}")


def _js_literals(src: str):
    """Yield string-literal bodies of JS ('...', "...", `...` with ${} kept)."""
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in "'\"":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            yield src[i + 1:j]
            i = j + 1
            continue
        if c == "`":
            j, depth, buf = i + 1, 0, []
            while j < n:
                ch = src[j]
                if ch == "\\":
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                if ch == "`" and depth == 0:
                    break
                if src.startswith("${", j):
                    # keep the interpolation verbatim, scan nested literals separately
                    k, d = j + 2, 1
                    while k < n and d:
                        if src[k] == "{":
                            d += 1
                        elif src[k] == "}":
                            d -= 1
                        k += 1
                    inner = src[j + 2:k - 1]
                    yield from _js_literals(inner)
                    buf.append("${…}")
                    j = k
                    continue
                buf.append(ch)
                j += 1
            yield "".join(buf)
            i = j + 1
            continue
        i += 1


def _pieces(text: str):
    """Visible pieces of a literal: split on tags, interpolations stay as {n} slots."""
    for part in _TAG.split(text):
        part = part.replace("\\n", " ")
        for seg in re.split(r"\s+·\s+", part):
            seg = seg.strip()
            if not seg:
                continue
            slots = [0]

            def _slot(_m):
                slots[0] += 1
                return "{" + str(slots[0] - 1) + "}"
            seg = re.sub(r"\$\{…\}", _slot, seg)
            seg = seg.strip(" :")
            if looks_visible(seg):
                yield seg


def _attr_values(text: str):
    for m in re.finditer(r'\b(?:placeholder|title|aria-label|alt)="([^"]*)"', text):
        v, slots = m.group(1), [0]

        def _slot(_m):
            slots[0] += 1
            return "{" + str(slots[0] - 1) + "}"
        v = re.sub(r"\$\{…\}", _slot, v)
        if "${" not in v and looks_visible(v):
            yield v


def js_keys(path: Path) -> set[str]:
    src = path.read_text(encoding="utf-8")
    keys: set[str] = set()
    for lit in _js_literals(src):
        keys.update(_pieces(lit))
        keys.update(_attr_values(lit))
    return keys


def html_keys(path: Path) -> set[str]:
    src = path.read_text(encoding="utf-8")
    keys: set[str] = set()
    for body in re.findall(r"<script\b[^>]*>(.*?)</script>", src, flags=re.S | re.I):
        for lit in _js_literals(body):
            keys.update(_pieces(lit))
    src = re.sub(r"<script\b.*?</script>", "", src, flags=re.S | re.I)
    src = re.sub(r"<style\b.*?</style>", "", src, flags=re.S | re.I)
    keys.update(_attr_values(src))
    for txt in _TAG.split(src):
        txt = " ".join(txt.split())
        if looks_visible(txt):
            keys.add(txt)
    return keys


# --------------------------------------------------------------------------- Rust
def rs_keys(path: Path) -> set[str]:
    """User-visible Rust strings (tray, dialogs, startup and update errors).
    `{name}` / `{}` placeholders become {0}, {1}…"""
    src = path.read_text(encoding="utf-8")
    src = re.sub(r"(?s)#\[cfg\(test\)\].*", "", src)
    # pairs written in place — l("pt", "en") / tr!("pt", "en", ..) — carry their own English
    src = re.sub(r'\b(?:l|tr!)\(\s*"(?:[^"\\]|\\.)*"\s*,\s*"(?:[^"\\]|\\.)*"', "", src)
    keys: set[str] = set()
    for m in re.finditer(r'"((?:[^"\\\n]|\\.)*)"', src):
        s = m.group(1)
        slot = [0]

        def _ph(_m):
            slot[0] += 1
            return "{" + str(slot[0] - 1) + "}"
        s = re.sub(r"\{[A-Za-z_]*(?::[^}]*)?\}", _ph, s).strip()
        if looks_pt(re.sub(r"\{\d+\}", "", s)) and not s.startswith(("http", "/")):
            keys.add(s)
    return keys


# --------------------------------------------------------------------------- Python
def py_keys(path: Path, only_funcs: tuple[str, ...] = ()) -> set[str]:
    """Portuguese texts of a module. With `only_funcs`, every human-looking text of those
    functions is a key (they exist only to produce screen text)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    if only_funcs:
        tree = ast.Module(body=[n for n in ast.walk(tree)
                                if isinstance(n, ast.FunctionDef) and n.name in only_funcs], type_ignores=[])
    keys: set[str] = set()
    doc_nodes = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant):
                doc_nodes.add(id(body[0].value))
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            parts, slot = [], 0
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                else:
                    parts.append("{" + str(slot) + "}")
                    slot += 1
            s = "".join(parts).strip()
            keys.update(_py_text_pieces(s, broad=bool(only_funcs)))
            for v in node.values:
                if isinstance(v, ast.Constant):
                    doc_nodes.add(id(v))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_nodes:
            keys.update(_py_text_pieces(node.value.strip(), broad=bool(only_funcs)))
    return keys


def _py_text_pieces(s: str, broad: bool = False):
    """A Python string that is a whole HTML page or a multi-line document is split into
    its visible lines/elements; a plain message is one key."""
    if "<" not in s:
        # multi-line plain text is file content (skill seeds, backup notes), not screen text
        ok = looks_visible(s) and " " in s.strip() if broad else looks_pt(re.sub(r"\{\d+\}", "", s))
        if "\n" not in s and len(s) <= 400 and ok:
            yield s
        return
    s = re.sub(r"(?is)<(script|style)\b.*?</\1>", "", s)
    s = re.sub(r"(?s)```.*?```", "", s)
    for chunk in _TAG.split(s):
        for line in chunk.splitlines():
            line = re.sub(r"^\s*(?:#+|\d+\.|[-*])\s*", "", line).strip()
            line = line.replace("**", "")
            if looks_pt(re.sub(r"\{\d+\}", "", line)):
                yield line


RS_SOURCES = ("main.rs", "runtime.rs", "update_verify.rs")


def screen_keys() -> dict[str, set[str]]:
    """Keys that the panel dictionary (i18n-en.json) must cover."""
    out: dict[str, set[str]] = {}
    out["ui/app.js"] = js_keys(UI / "app.js")
    for h in ("index.html", "login.html", "ts-login.html", "splash/index.html"):
        out["ui/" + h] = html_keys(UI / h)
    for m in SCREEN_MODULES:
        p = ROOT / "gatehouse" / m
        if p.exists():
            out[m] = py_keys(p)
    for m, funcs in SCREEN_FUNCS.items():
        out[m] = py_keys(ROOT / "gatehouse" / m, funcs)
    same = set(load_dict().get("same", []))
    return {k: {x for x in v if x not in same} for k, v in out.items()}


def shell_keys() -> dict[str, set[str]]:
    """Keys that the native shell table (src-tauri/src/i18n.rs) must cover."""
    out: dict[str, set[str]] = {}
    for r in RS_SOURCES:
        p = ROOT / "src-tauri" / "src" / r
        if p.exists():
            out["rs/" + r] = rs_keys(p)
    return out


def shell_pairs() -> list[tuple[str, str]]:
    """(pt, en) pairs of the shell: the PAIRS table and every in-place l()/tr!() pair."""
    pairs: list[tuple[str, str]] = []
    lit = r'"((?:[^"\\]|\\.)*)"'
    for p in [RS_I18N] + [ROOT / "src-tauri" / "src" / r for r in RS_SOURCES]:
        if not p.exists():
            continue
        src = p.read_text(encoding="utf-8")
        src = re.sub(r"(?s)#\[cfg\(test\)\].*", "", src)
        pat = (r"\(\s*" + lit + r"\s*,\s*" + lit + r"\s*\)") if p == RS_I18N else \
              (r"\b(?:l|tr!)\(\s*" + lit + r"\s*,\s*" + lit)
        for m in re.finditer(pat, src):
            pairs.append((m.group(1), m.group(2)))
    return pairs


def _rs_norm(s: str) -> str:
    slot = [0]

    def _ph(_m):
        slot[0] += 1
        return "{" + str(slot[0] - 1) + "}"
    return re.sub(r"\{[A-Za-z_]*(?::[^}]*)?\}", _ph, s).strip()


def shell_missing() -> dict[str, list[str]]:
    table = {_rs_norm(pt): en for pt, en in shell_pairs()}
    res: dict[str, list[str]] = {}
    for src, keys in shell_keys().items():
        miss = sorted(k for k in keys if not table.get(k, "").strip())
        if miss:
            res[src] = miss
    return res


def load_dict() -> dict:
    return json.loads(DICT_PATH.read_text(encoding="utf-8")) if DICT_PATH.exists() else {"exact": {}, "tpl": []}


def _tpl_regex(tpl: str) -> re.Pattern:
    parts = re.split(r"(\{\d+\})", tpl)
    return re.compile("^" + "".join("(.+?)" if re.fullmatch(r"\{\d+\}", p) else re.escape(p) for p in parts) + "$", re.S)


def covered(key: str, d: dict) -> bool:
    if key in d.get("exact", {}):
        return True
    for pt, _en in d.get("tpl", []):
        if pt == key or _tpl_regex(pt).match(key):
            return True
    return False


def missing(d: dict | None = None) -> dict[str, list[str]]:
    d = d or load_dict()
    res: dict[str, list[str]] = {}
    for src, keys in screen_keys().items():
        miss = sorted(k for k in keys if not covered(k, d))
        if miss:
            res[src] = miss
    return res
