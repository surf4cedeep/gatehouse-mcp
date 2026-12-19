"""Which script files a terminal command runs, so the approval card can show them.

`python task.py` says nothing about what task.py does. This module finds the script a command
names, reads it and seals it with a hash: the owner approves that content, and the approval is
void if the file is another one when the command is about to run.

Honest limit: it shows the script the command names, not what that script imports or calls.
"""
from __future__ import annotations

import hashlib
import os
import re
import unicodedata

from . import terminal_tools as tt

MAX_SCRIPTS = 8
MAX_SCRIPT_BYTES = 16 * 1024 * 1024
MAX_DEPTH = 4
EXTS = (".ps1", ".bat", ".cmd", ".py", ".js", ".pyw", ".mjs", ".cjs", ".vbs", ".wsf")

# What a name without extension becomes, in the order each program looks for it.
IN_CMD = (".com", ".exe", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".py")
IN_PS = (".ps1", *IN_CMD)
IN_NODE = (".js", ".json", ".node", "\\index.js")
IN_PYTHON = ("\\__main__.py",)

# Cause and next step, as the owner reads them.
OUTSIDE = ("O script está fora da pasta aprovada, então o cartão não mostra o conteúdo e não dá para aprovar.",
           "Negue e peça à IA para trazer o script para a pasta aprovada.")
MISSING = ("O script não existe neste momento, então não há o que conferir e não dá para aprovar.",
           "Negue e peça à IA para criar o script antes, em um pedido separado.")
UNREADABLE = ("O script não pôde ser lido como texto, então não dá para aprovar.",
              "Negue e peça à IA para salvar o script como texto UTF-8.")
TOO_BIG = ("O script é grande demais para mostrar por inteiro, então não dá para aprovar.",
           "Negue e peça à IA para dividir o script em partes menores.")
UNKNOWN = ("O comando roda um script cujo nome só se conhece na hora de rodar, então não dá para aprovar.",
           "Negue e peça à IA para escrever o caminho do script por extenso.")
CHANGES = ("O próprio comando pode mudar este script antes de rodar, então não dá para aprovar.",
           "Negue e peça à IA para mudar o script e rodar em pedidos separados.")
TOO_MANY = ("O comando roda scripts demais para mostrar de uma vez, então não dá para aprovar.",
            "Negue e peça à IA para rodar menos scripts em cada comando.")

_WORD = re.compile(r"""(?:"(?:\\"|[^"])*"|'[^']*'|[^\s"'])+""")
_LEAD = re.compile(r"^\s*(?:(?:\[[\w.]+\]\s*)?\$[\w:]+\s*[-+]?=\s*)+")
_PYTHON = re.compile(r"python(?:\d(?:\.\d+)?)?w?|pyw?")
_NODE = ("node", "nodejs")
_SHELL = ("powershell", "pwsh")
_OTHERS = ("bash", "sh", "perl", "ruby", "php", "wscript", "cscript", "deno", "bun", "tsx", "ts-node")
# What may come before the program without being it.
_PREFIX = {".", "call", "return", "else", "do", "try", "finally", "in", "time", "start-process", "saps", "start", "invoke-item",
           "ii", "uv", "poetry", "pipenv", "conda", "run", "npx", "-filepath", "-wait", "-nonewwindow", "-passthru", "/wait", "/b", "-y"}
_PS_VALUE = re.compile(r"[-/](?:ex\w*|ep|v\w*|w\w*|in\w*|if|o\w*|psc\w*|config\w*|cu\w*|set\w*)$", re.I)
_GIT_CHANGE = re.compile(r"(?<![\w.-])git(?:\.exe)?\s[^\r\n]*\b(?:checkout|switch|restore|reset|pull|merge|rebase|stash|apply|am|cherry-pick|revert|clean)\b", re.I)
_UNPACK = re.compile(r"(?<![\w.-])(?:expand-archive|tar|7z|robocopy|xcopy)(?![\w.-])", re.I)
_CODING = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")


def _bare(word: str) -> str:
    if len(word) > 1 and word[0] in "'\"" and word[-1] == word[0]:
        word = word[1:-1].replace('\\"', '"')
    else:
        word = re.sub(r"""["']""", "", word)
    return word.replace(tt._GAP, " ")


def _pieces(seg: str) -> list[tuple[str, str]]:
    """Parts of a statement between braces and parentheses, each with the sign that ends it."""
    out, start = [], 0
    for i, q in enumerate(tt._quote_state(seg)):
        if not q and seg[i] in "{}()":
            out.append((seg[start:i], seg[i]))
            start = i + 1
    return [*out, (seg[start:], "")]


def _program(word: str) -> str:
    return re.split(r"[\\/]", word)[-1].lower().removesuffix(".exe")


class _Finder:
    def __init__(self, forms: set[str]) -> None:
        self.forms = forms
        self.in_cmd = False
        self.paths: dict[str, tuple[str, str] | None] = {}  # absolute path -> why it cannot be shown

    def scan(self, text: str, cwd: str, *, astray: bool = False, depth: int = 0) -> None:
        steps = tt._Places(text, cwd, self.forms).steps
        into = [" ".join(next(g for g in m.groups() if g) for m in tt._REDIRECT.finditer(s[0])).lower() for s in steps]
        verb = [any(p.search(s[0]) for p in (tt._DESTROY, tt._WRITE, tt._COPY)) for s in steps]
        any_file = [bool(_GIT_CHANGE.search(s[0]) or _UNPACK.search(s[0]) or v and tt._is_wild(s[0])) for s, v in zip(steps, verb)]

        def may_change(j: int, path: str) -> bool:
            name = os.path.basename(path).lower()
            return any_file[j] or name in into[j] or verb[j] and name in steps[j][0].lower()
        for i, (seg, _words, _places, lost, at, before) in enumerate(steps):
            known = dict(self.paths)
            self.paths = {}
            for k, (piece, end) in enumerate(_pieces(seg)):
                self._statement(piece, end, before if k == 0 else "", at, lost or astray, depth,
                                steps[i - 1][0] if i and before == "|" else "")
            for path, why in self.paths.items():
                if path and any(may_change(j, path) for j in range(i)):
                    why = why or CHANGES
                known[path] = known.get(path) or why
            self.paths = known

    def _add(self, word: str, at: list[str], lost: bool, *, sure: bool = True, ends: tuple[str, ...] = ()) -> None:
        """Note the file a word means. `sure`: it is run for certain, so a file that cannot be
        told or found is noted as well. `ends`: what the program tries after the bare name."""
        if re.search(r"[$%*?]|^@", word):
            if sure:
                self.paths.setdefault("", UNKNOWN)
            return
        rooted = re.match(r"[A-Za-z]:[\\/]|[\\/]{2}", word)
        if lost and not rooted:
            if sure:
                self.paths.setdefault("", UNKNOWN)
            return
        fulls = [tt._as_path(word, c) or os.path.normpath(os.path.join(c, word)) for c in at]
        found = []
        for full in fulls:
            if full.startswith("\\\\"):  # looking at a network path would wait on the network
                self.paths[full] = OUTSIDE
                return
            found += [next((t for t in [full, *(full + e for e in ends)] if os.path.isfile(t)), "")]
        for path in filter(None, found):
            if not path.lower().endswith((".exe", ".com")):
                self.paths.setdefault(path, None)
        if sure and not any(found):
            self.paths.setdefault(fulls[0], MISSING)

    def _statement(self, piece: str, end: str, before: str, at: list[str], lost: bool, depth: int, fed: str) -> None:
        piece = _LEAD.sub("", piece)
        spans = list(_WORD.finditer(piece))
        words = [_bare(m.group(0)) for m in spans]
        launched = False
        while words and (words[0].lower() in _PREFIX or words[0] == "@"):
            launched = launched or words[0].lower() in ("start-process", "saps", "start")
            before = "&" if words[0] == "." else before
            spans, words = spans[1:], words[1:]
        if not words:
            if before == "&" and end == "(":
                self._add("$", at, lost)
            return
        first = words[0].lstrip("@") if words[0][1:2] != "(" else words[0]
        prog = _program(first)
        rest = piece[spans[0].end():]
        if launched:
            where = re.search(r"(?i)-work\w*\s+(\S+)", rest)
            if where:
                at = [os.path.normpath(os.path.join(c, _bare(where.group(1)))) for c in at]
            line = re.sub(r"(?i)\s-(?:argumentlist|args|wait|nonewwindow|passthru|(?:work|verb|window|redirect)\w*\s+\S+)", " ", " " + rest)
            rest = re.sub(r"""["',]|@$""", " ", line)
            words = [first, *(_bare(m.group(0)) for m in _WORD.finditer(rest))]
        args = []
        for w in words[1:]:
            if re.match(r"\d?>", w):
                break
            if w != "<":
                args.append(w)
        if first.startswith("$") and before == "&":
            self._add(first, at, lost)
        elif _PYTHON.fullmatch(prog):
            self._python(args, at, lost, end, fed)
        elif prog in _NODE:
            self._node(args, at, lost, end, fed)
        elif prog in _SHELL or prog == "cmd":
            self._shell(prog, args, rest, at, lost, end, fed, depth)
        elif prog in _OTHERS:
            plain = next((a for a in args if not a.startswith(("-", "/")) and a != "run"), None)
            if plain and not any(a in ("-c", "-e", "-r") for a in args):
                self._add(plain, at, lost, sure=False)
        elif re.search(r"[\\/.]", first) or before in ("", ";", "&", "\n", "\r") or depth:
            ext = os.path.splitext(first)[1].lower()
            # A bare name that is not in the folder (npm.cmd) comes from the PATH.
            self._add(first, at, lost, sure=ext in EXTS and bool(re.search(r"[\\/]", first)), ends=IN_CMD if self.in_cmd else IN_PS)
        for i, w in enumerate(words[1:], 1):  # uvx python x.py, Start-Job -FilePath x.ps1
            near = next((a for a in words[i + 1:] if not a.startswith("-")), "")
            if near.lower().endswith(EXTS) and (w.lower() == "-filepath" or _PYTHON.fullmatch(_program(w)) or _program(w) in _NODE):
                self._add(near, at, lost, sure=False)

    def _stdin(self, at: list[str], lost: bool, end: str, fed: str) -> None:
        """No script named: it may come from a parenthesis or through the pipeline."""
        if end == "(":
            self._add("$", at, lost)
        for m in _WORD.finditer(fed):
            if re.search(r"\.\w+$", _bare(m.group(0))):
                self._add(_bare(m.group(0)), at, lost, sure=False)

    def _python(self, args: list[str], at: list[str], lost: bool, end: str, fed: str) -> None:
        i = 0
        while i < len(args):
            m = re.match(r"-[bBdEhiIOPqRsSuvVx]*([cmWX])(.*)$", args[i], re.S)
            if m and m.group(1) == "c":
                return
            if m and m.group(1) == "m":
                name = m.group(2) or (args[i + 1] if i + 1 < len(args) else "")
                if name:
                    self._add(name.replace(".", "\\") + ("" if "$" in name else ".py"), at, lost, sure="$" in name)
                    self._add(name.replace(".", "\\") + "\\__main__.py", at, lost, sure=False)
                return
            if m and not m.group(2) or args[i] == "--check-hash-based-pycs":
                i += 1
            elif not args[i].startswith("-"):
                self._add(args[i], at, lost, ends=IN_PYTHON)
                return
            i += 1
        self._stdin(at, lost, end, fed)

    def _node(self, args: list[str], at: list[str], lost: bool, end: str, fed: str) -> None:
        i = 0
        while i < len(args):
            opt, _, value = args[i].partition("=")
            if opt in ("-e", "-p", "-pe", "--eval", "--print", "--run", "inspect"):
                return
            if opt in ("-r", "--require", "--import", "--loader", "--experimental-loader"):
                i += not value
                self._add(value or (args[i] if i < len(args) else ""), at, lost, sure=False, ends=IN_NODE)
            elif opt in ("-C", "--conditions"):
                i += not value
            elif not opt.startswith("-"):
                self._add(args[i], at, lost, ends=IN_NODE)
                return
            i += 1
        self._stdin(at, lost, end, fed)

    def _shell(self, prog: str, args: list[str], rest: str, at: list[str], lost: bool, end: str, fed: str, depth: int) -> None:
        """powershell -File x.ps1 names a script; -Command and cmd /c carry another command."""
        spans, i = list(_WORD.finditer(rest)), 0
        while i < len(args) and i < len(spans):
            arg, inner = args[i], None
            if prog == "cmd":
                m = re.match(r"(?i)/[ckr](.*)$", arg, re.S)
                if m:
                    inner = m.group(1) + " " + rest[spans[i].end():]
                elif not arg.startswith("/"):
                    return
            elif re.fullmatch(r"(?i)[-/]f(?:i(?:l(?:e)?)?)?", arg):
                self._add(args[i + 1] if i + 1 < len(args) else "$", at, lost)
                return
            elif re.fullmatch(r"(?i)[-/](?:c|co\w*)", arg) and not re.match(r"(?i).config", arg):
                inner = rest[spans[i].end():]
            elif _PS_VALUE.match(arg):
                i += 1
            elif not re.match(r"[-/]\w", arg):
                inner = rest[spans[i].start():]
            if inner is not None:
                inner = inner.strip()
                if _WORD.fullmatch(inner):
                    inner = _bare(inner)
                if inner == "-" or not inner:
                    break
                if depth >= MAX_DEPTH:
                    self.paths.setdefault("", UNKNOWN)
                    return
                outer, self.in_cmd = self.in_cmd, prog == "cmd"
                for c in at:
                    self.scan(inner, c, astray=lost, depth=depth + 1)
                self.in_cmd = outer
                return
            i += 1
        self._stdin(at, lost, end, fed)


def _text(data: bytes, path: str) -> str | None:
    """The script as the owner reads it, or None when it is not text. Characters that do not show
    on screen, or that change the order of what does, are written out."""
    if path.lower().endswith((".py", ".pyw")):
        for line in data.split(b"\n")[:2]:
            m = _CODING.match(line)
            if m and m.group(1).lower().replace(b"_", b"-") not in (b"utf-8", b"utf-8-sig", b"utf8", b"ascii", b"us-ascii", b"latin-1", b"iso-8859-1", b"cp1252"):
                return None
    text = None
    for enc in (("utf-16",) if data[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp1252")):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None or "\0" in text:
        return None
    text = text.replace("\r\n", "\n")
    return "".join(c if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp") else f"[U+{ord(c):04X}]" for c in text)


def _read(path: str, why: tuple[str, str] | None, base: str) -> dict:
    real = tt._real(path) if path and why is not OUTSIDE else path
    inside = bool(path) and tt._inside(real, {base.lower().rstrip("\\")})
    out = {"path": os.path.relpath(real, base) if inside else real, "size": 0, "sha": "", "text": "", "why": why}
    if path and not inside:
        out["why"] = OUTSIDE
    if out["why"] in (OUTSIDE, MISSING, UNKNOWN):
        return out
    try:
        out["size"] = os.path.getsize(real)
        if out["size"] > MAX_SCRIPT_BYTES:
            out["why"] = TOO_BIG
            return out
        with open(real, "rb") as fh:
            data = fh.read(MAX_SCRIPT_BYTES + 1)
    except OSError:
        out["why"] = UNREADABLE
        return out
    text = _text(data, real)
    out.update(size=len(data), sha=hashlib.sha256(data).hexdigest(), text=text or "")
    if text is None:
        out["why"] = why or UNREADABLE
    return out


def scripts_of(command: str, root: str) -> list[dict]:
    """Scripts that the command names and runs: path, size, sha, text and `why` it cannot be
    shown (None when it can). Empty for a command that names none."""
    cmd = (command or "").strip()
    if not cmd or len(cmd) > tt.MAX_CMD_LEN:
        return []  # the terminal refuses it before running anything
    base = tt._real(root)
    finder = _Finder({base.lower().rstrip("\\")})
    canon = tt.inline_literals(tt.canonical_command(cmd), base)
    canon = tt._JOINED.sub(lambda m: "'" + os.path.join(tt._bare(m.group(1)), tt._bare(m.group(2))) + "'", tt._UNWRAP.sub(r"\1", canon))
    finder.scan(canon, base)
    if (tt._quote_state(canon + " ")[-1] or '\\"' in cmd and re.search(r"(?i)\b(?:cmd|powershell|pwsh)\b", cmd)) and re.search(r"(?i)\.(?:ps1|bat|cmd|pyw?|[mc]?js|vbs|wsf)\b", canon):
        finder.paths = {"": UNKNOWN}  # quotes inside quotes: where the name ends is a guess
    found = list(finder.paths.items())
    out = [_read(path, why, base) for path, why in found[:MAX_SCRIPTS]]
    if len(found) > MAX_SCRIPTS:
        out.append({"path": "", "size": 0, "sha": "", "text": "", "why": TOO_MANY})
    return out


def ai_next(script: dict) -> str:
    """What the AI has to do before asking again."""
    return "Antes de pedir de novo, é preciso " + script["why"][1].removeprefix("Negue e peça à IA para ")


def seals(scripts: list[dict]) -> list[list[str]]:
    """What the approval is bound to: each script shown and the hash of its content."""
    return [[s["path"], s["sha"], (s["why"] or ("",))[0]] for s in scripts]
