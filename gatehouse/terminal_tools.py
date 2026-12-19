"""Terminal tools: guard rail, hidden PowerShell execution, background jobs,
secret-redacted history and real Windows UAC elevation.

Honest limit: internal paths are blocked by pattern checks, not by a sandbox. The
terminal runs with the permissions of the Windows user, and the approval of each
call is the main barrier.
"""
from __future__ import annotations

import base64
import contextlib
import fnmatch
import glob
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

from . import audit, procs

MAX_CMD_LEN = 8192
MAX_OUTPUT_BYTES = 256 * 1024
MAX_TIMEOUT = 600
MAX_JOBS_PER_IDENTITY = 3

GUARD_DISCLAIMER = ("Os caminhos internos do Gatehouse são bloqueados por checagens de padrão; isso não é um sandbox. "
                    "O terminal roda com as permissões do usuário do Windows, e a aprovação de cada chamada "
                    "é a barreira principal.")

# Patterns blocked by the terminal guard rail
_EXFIL_PATTERNS = [
    re.compile(r"\b(invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget|bitsadmin|certutil|start-bitstransfer)\b", re.I),
    re.compile(r"\b(downloadstring|downloadfile|net\.webclient|system\.net\.http|system\.net\.sockets)\b", re.I),
    re.compile(r"\b(invoke-expression|iex)\b", re.I),
    re.compile(r"(?:^|\s)-(enc|encodedcommand)\b", re.I),
]

# PowerShell accepts any prefix of -EncodedCommand (-e, -en, -enc…), the alias -ec, a slash
# and the typographic dashes. Outside a powershell/pwsh call -e means other things (node -e),
# so there it only counts when what follows really is an encoded command.
_ENC_FLAG = r"[-/\u2013\u2014\u2015](?:ec|" + "|".join("encodedcommand"[:n] for n in range(14, 0, -1)) + r")(?![\w-])"
_ENC_POWERSHELL = re.compile(r"\b(?:powershell|pwsh)\b[^\r\n;|&]*?[\s\"'(,]" + _ENC_FLAG, re.I)
_ENC_ANY = re.compile(_ENC_FLAG + r"[\s\"',:]+([A-Za-z0-9+/]{8,}={0,2})", re.I)

_DESTRUCTIVE_SYS_PATTERNS = [
    re.compile(r"\b(format-volume|clear-disk|initialize-disk|remove-partition|diskpart|bcdedit|cipher\s+/w|wbadmin|vssadmin\s+delete)\b", re.I),
    re.compile(r"(?<![\w.-])format(?:\.com)?\s+(?:/\S+\s+)*[a-z]:", re.I),
    re.compile(r"\breg(\.exe)?\s+(delete|add|import)\b", re.I),
    re.compile(r"\b(sch" r"tasks|sc\.exe|new-" r"service|register-" r"scheduledtask|set-executionpolicy)\b", re.I),
    re.compile(r"\b(rm|del|erase|rd|rmdir|remove-item)\b.*(\.\.|[a-z]:\\|\$env:|~\\|/\s*$)", re.I),
    re.compile(r"\bstop-computer\b|\brestart-computer\b|\bshutdown(\.exe)?\b", re.I),
]

_PROTECTED_PATTERNS = [
    re.compile(r"chaves\.txt", re.I),
    re.compile(r"sessions\.json", re.I),
    re.compile(r"tsnet-state", re.I),
    re.compile(r"\.gatehouse", re.I),
    re.compile(r"localappdata\\gatehouse", re.I),
    re.compile(r"currentversion\\run", re.I),
]

_PROTECTED_NAMES = (".gatehouse", "chaves.txt", "sessions.json", "tsnet-state")

# Verbs that delete, move or overwrite, with the aliases PowerShell and cmd give them.
_DESTROY = re.compile(
    r"(?<![\w.-])(?:remove-item(?:property)?|ri|rm|del|erase|rd|rmdir|move-item|mi|mv|move|rename-item|rni|ren|"
    r"set-content|sc|out-file|clear-content|clc|clear-item|cli|robocopy)(?![\w-])"
    r"|\]::(?:delete|move|replace|create|writeall\w+)\s*\(|\.(?:delete|moveto)\s*\(", re.I)
# Verbs that only write: every place they name has to be inside the approved folder.
_WRITE = re.compile(
    r"(?<![\w.-])(?:add-content|ac|tee-object|tee|export-csv|epcsv|export-clixml|start-transcript)(?![\w.-])"
    r"|(?<![\w.-])(?:new-item|ni)(?![\w.-])[^\r\n]*\s-fo\w*"
    r"|\]::(?:copy|appendall\w+|appendtext|createtext|openwrite)\s*\("
    r"|(?:filestream|\]::open)\b[^\r\n]*(?:create|append|truncate|write)|\bstreamwriter\b", re.I)
# Verbs that copy: reading from elsewhere is a read, so only the destination is checked.
_COPY = re.compile(r"(?<![\w.-])(?:copy-item|copy|cpi|cp|xcopy|expand-archive)(?:\.exe)?(?![\w.-])", re.I)
_REDIRECT = re.compile(r"""\d?>{1,2}\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"';|&()]+))""")
_CHDIR = re.compile(r"""(?<![\w.-])(?:cd|chdir|sl|set-location|push-location|pushd)(?![\w.-])"""
                    r"""(?:\s+(?:-(?:literal)?path[\s:]+)?(?:/d\s+)?(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"';|&()]+))?)?""", re.I)
_POPDIR = re.compile(r"(?<![\w.-])(?:popd|pop-location)(?![\w.-])", re.I)
_QUOTED = re.compile(r""""([^"\r\n]*)"|'([^'\r\n]*)'""")
_SPLIT = re.compile(r"""[\s"';|&<>,(){}=]+""")

# Text that only exists when the command runs: the owner approves what is written, so what is
# written has to say what it does. Control characters and separators ([char]10) are ordinary.
_LIT = r"""(?:'[^'\r\n]*'|"[^"\r\n]*")"""
_LIT_LIST = rf"@?\(\s*{_LIT}(?:\s*,\s*{_LIT})+\s*\)"
_PATH_SEP = r"""(?:''|""|'[\\/.]'|"[\\/.]"|(?=[);|]|$))"""
_UNREADABLE = [
    re.compile(r"frombase64string|scriptblock\]?::create|newscriptblock|invokescript|expandstring", re.I),
    re.compile(r"\[char\[\]\]|\[char\]\s*[($]|\[string\]::(?:join|concat|format|new)\s*\(\s*" + _LIT, re.I),
    re.compile(r"getstring\s*\(\s*(?:\[byte|@?\(\s*\d|,)|\[convert\]::tochar", re.I),
    re.compile(rf"(?:{_LIT_LIST}|{_LIT}(?:\s*,\s*{_LIT})+)\s*-join|(?:^|[=(;,|{{])\s*-join\s*[@('\"$]", re.I),
    re.compile(_LIT + r"\s*(?:\.(?:replace|remove|insert|substring|split|tochararray|trim\w*|pad\w+)\s*\(|-c?replace\b)", re.I),
]
_CHAR_CODE = re.compile(r"\[char\]\s*(?:(0x[0-9a-f]+|\d+)|'(.)'|\"(.)\")", re.I)
_VAR_JOIN = re.compile(r"\$(\w+)\s*(?:\[[^\]]*\]\s*)?-join\s*" + _PATH_SEP, re.I)
_PS_ARGS = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[\"']?([^\r\n;|]*)", re.I)
_PS_PLAIN = re.compile(r"\s[-/](?:f|fi|fil|file|c|co\w*)\b", re.I)

_CHAIN_OPERATORS = re.compile(r"[;&|`\r\n]|\$\(")

_SECRET_REDACT = [
    (re.compile(r"\b(gh|ghs|ghot|gho)_[A-Za-z0-9_\-]{12,}\b"), r"\1_***"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.I), r"\1***"),
    (re.compile(r"((?:api[_-]?key|token|secret|password|senha|chave)\s*[:=]\s*['\"]?)([^\s'\",;]+)", re.I), r"\1***"),
]


class TerminalToolError(Exception):
    def __init__(self, code: str, message: str, *, next_step: str = "",
                 file_path: str = "", line: int | None = None):
        super().__init__(message)
        self.code = code
        self.next_step = next_step
        self.file_path = file_path
        self.line = line


def parse_test_summary(stdout: str, stderr: str, exit_code: int) -> dict:
    """Deterministically parse unittest/pytest/go test/cargo test output into a compact verdict."""
    combined = f"{stdout or ''}\n{stderr or ''}"
    passed = 0
    failed = 0
    errors = 0
    is_test = False
    failures: list[dict] = []

    # Python unittest: "Ran 12 tests in 0.42s" + "OK" or "FAILED (failures=1, errors=2)"
    m_uni = re.search(r"Ran\s+(\d+)\s+tests?\s+in\s+", combined)
    if m_uni:
        is_test = True
        total = int(m_uni.group(1))
        m_f = re.search(r"failures=(\d+)", combined)
        m_e = re.search(r"errors=(\d+)", combined)
        failed = int(m_f.group(1)) if m_f else 0
        errors = int(m_e.group(1)) if m_e else 0
        passed = max(0, total - failed - errors)
    # Pytest: "5 passed, 1 failed"
    m_py_p = re.search(r"(\d+)\s+passed", combined)
    m_py_f = re.search(r"(\d+)\s+failed", combined)
    if m_py_p or m_py_f:
        is_test = True
        passed = int(m_py_p.group(1)) if m_py_p else 0
        failed = int(m_py_f.group(1)) if m_py_f else 0
    # Go test: "--- PASS:" / "--- FAIL:"
    go_p = len(re.findall(r"---\s+PASS:", combined))
    go_f = len(re.findall(r"---\s+FAIL:", combined))
    if go_p or go_f:
        is_test = True
        passed = max(passed, go_p)
        failed = max(failed, go_f)
    # Rust cargo test: "test result: ok. 7 passed; 0 failed;"
    m_rs = re.search(r"test result:\s*\w+\.\s*(\d+)\s+passed;\s*(\d+)\s+failed", combined)
    if m_rs:
        is_test = True
        passed = int(m_rs.group(1))
        failed = int(m_rs.group(2))

    # Extract file:line failure hints (Python traceback, Go, Rust, generic file:line)
    seen_fl: set[tuple[str, int]] = set()
    for m in re.finditer(r'File\s+"([^"]+)",\s+line\s+(\d+)(?:,\s+in\s+([^\r\n]+))?', combined):
        fp, ln = m.group(1), int(m.group(2))
        key = (fp, ln)
        if key not in seen_fl and len(failures) < 10:
            seen_fl.add(key)
            failures.append({"file": Path(fp).name, "line": ln, "excerpt": (m.group(3) or "").strip()[:120]})
    if not failures:
        for m in re.finditer(r"([A-Za-z0-9_.\-/\\]+\.(?:py|go|rs|js|ts)):(\d+)(?::\d+)?[:\s]+([^\r\n]{1,140})", combined):
            fp, ln = m.group(1), int(m.group(2))
            key = (fp, ln)
            if key not in seen_fl and len(failures) < 10:
                seen_fl.add(key)
                failures.append({"file": fp, "line": ln, "excerpt": m.group(3).strip()[:120]})

    verdict = "passed" if (exit_code == 0 and failed == 0 and errors == 0) else "failed"
    err_lines = [ln.strip() for ln in combined.splitlines() if any(k in ln for k in ("AssertionError", "Error:", "FAIL:", "FAILED", "panic:"))]
    excerpt = " | ".join(err_lines[:3])[:260] if err_lines else (combined.strip().splitlines()[-1][:200] if combined.strip() else "")
    return {
        "is_test": is_test,
        "verdict": verdict,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "failures": failures,
        "excerpt": excerpt,
    }


def redact_text(text: str) -> str:
    out = audit.mask_secrets(audit.sanitize_urls(text or ""))
    for pat, repl in _SECRET_REDACT:
        out = pat.sub(repl, out)
    return out


def _win_path_api(name: str, path: str) -> str:
    """GetLongPathNameW / GetShortPathNameW; returns '' when unavailable or failing."""
    if os.name != "nt" or not path:
        return ""
    try:
        import ctypes
        fn = getattr(ctypes.windll.kernel32, name)
        buf = ctypes.create_unicode_buffer(1024)
        n = fn(str(path), buf, 1024)
        return buf.value if 0 < n < 1024 else ""
    except Exception:
        return ""


def _path_forms(p: Path) -> set[str]:
    """Every spelling of a folder the guard must recognise: as given, resolved, long
    (RUNNER~1 → runneradmin) and 8.3 short; with both slash styles."""
    raw = {str(p), os.path.abspath(str(p))}
    with contextlib.suppress(OSError):
        raw.add(str(p.resolve()))
    for r in list(raw):
        for api in ("GetLongPathNameW", "GetShortPathNameW"):
            v = _win_path_api(api, r)
            if v:
                raw.add(v)
    out: set[str] = set()
    for r in raw:
        r = r.rstrip("\\/").lower()
        if len(r) > 3:
            out.add(r)
            out.add(r.replace("\\", "/"))
    return out


_ENV_PS = re.compile(r"\$env:([A-Za-z_][A-Za-z0-9_]*)|\$\{env:([^}]+)\}", re.I)
_HOME_PS = re.compile(r"\$HOME\b|\$\{HOME\}", re.I)
_HOME_TILDE = re.compile(r"""(^|[\s"'(=,;])~(?=[\\/\s"');,|&}]|$)""")
_ENV_CMD = re.compile(r"%([A-Za-z_][A-Za-z0-9_()]*)%")
_CONCAT = re.compile(r"""(["'])\s*\+\s*(["'])""")
_PATH_TOKEN = re.compile(r"""(?:[A-Za-z]:|\\\\[^\\/\s"']+\\[^\\/\s"']+)[\\/][^\s"';|<>,()]*""")


def _expand_long(path_tok: str) -> str:
    """Rewrite one path token to its long form, walking up to the longest prefix that
    exists (the tail may not exist yet, e.g. a file about to be created)."""
    norm = path_tok.replace("/", "\\")
    head, tail = norm, ""
    for _ in range(64):
        long_v = _win_path_api("GetLongPathNameW", head)
        if long_v:
            return long_v + tail
        parent, sep, leaf = head.rpartition("\\")
        if not sep or not parent:
            break
        head, tail = parent, "\\" + leaf + tail
    return path_tok


def _quote_state(text: str) -> list[str]:
    """For each character: inside '…', inside "…" or outside quotes ('')."""
    out, now = [], ""
    for ch in text:
        if not now and ch in "'\"":
            now = ch
            out.append(ch)
        elif now and ch == now:
            out.append(now)
            now = ""
        else:
            out.append(now)
    return out


def _segments(text: str) -> list[tuple[str, str]]:
    """Statements and pipeline steps, without cutting inside quotes: (what came before, text)."""
    out, start, before = [], 0, ""
    for i, q in enumerate(_quote_state(text)):
        if not q and text[i] in ";|&\r\n":
            out.append((before, text[start:i]))
            start, before = i + 1, text[i]
    return [x for x in [*out, (before, text[start:])] if x[1].strip()]


_PWD = re.compile(r"\$\(\s*(?:\$pwd|get-location|pwd|gl)(?:\.(?:provider)?path)?\s*\)|\$\{pwd\}|"
                  r"\$pwd(?:\.(?:provider)?path)?(?![\w:])|\((?:pwd|gl|get-location)\)(?:\.(?:provider)?path)?", re.I)
_VAR = re.compile(r"\$(?:\{(\w+)\}|(\w+)(?!:))([\\/][^\s\"';|&<>,(){}=]*)?")
_ASSIGN = re.compile(rf"^\s*(?:\[string\]\s*)?\$(\w+)\s*(\+?=)\s*\(?\s*({_LIT}|[A-Za-z]:[\\/][^\s'\"$(){{}}]*)\s*\)?\s*$", re.I)
_FORMAT = re.compile(rf"({_LIT})\s*-f\s*({_LIT}(?:\s*,\s*{_LIT})*)")


def _fill_format(m: re.Match) -> str:
    args = [a[1:-1] for a in re.findall(_LIT, m.group(2))]
    with contextlib.suppress(IndexError, KeyError, ValueError):
        return "'" + m.group(1)[1:-1].format(*args) + "'"
    return m.group(0)


def inline_literals(command: str, root: str) -> str:
    """Put the text a variable holds where it is used ($f='-'+'e' … $f), when that text is
    written in the command itself, and do the same for the current folder ($PWD)."""
    text = _PWD.sub("$PWD", command)
    # After a cd the current folder is another one: "." is read from wherever the command is.
    known = {"pwd": "." if _CHDIR.search(text) or _POPDIR.search(text) else root}
    out = []
    parts = re.split(r"([;|&\r\n]+)", text) if not re.search(r"""["'][^"']*[;|&\r\n][^"']*["']""", text) else [text]
    for seg in parts:
        state = _quote_state(seg)
        own = _ASSIGN.match(seg) or re.match(r"^\s*(?:\[string\]\s*)?\$(\w+)\s*\+?=", seg, re.I)

        def put(m: re.Match, state=state, own=own) -> str:
            name = (m.group(1) or m.group(2)).lower()
            if name not in known or state[m.start()] == "'" or own and m.start() < own.end(1):
                return m.group(0)
            value = known[name] + (m.group(3) or "")
            return value if state[m.start()] == '"' else f"'{value}'"
        seg = _CONCAT.sub("", _VAR.sub(put, seg))
        seg = _FORMAT.sub(_fill_format, seg)
        done = _ASSIGN.match(seg)
        value = done.group(3) if done else ""
        value = value[1:-1] if value[:1] in ("'", '"') else value
        if done and "'" not in value:
            name = done.group(1).lower()
            known[name] = (known.get(name, "") if done.group(2) == "+=" else "") + value
        out.append(seg)
    return re.sub(r"\$\(\s*'([^'\r\n]*)'\s*\)", r"\1", "".join(out))


def _unreadable(text: str) -> bool:
    """Is part of the command put together only when it runs?"""
    if any(p.search(text) for p in _UNREADABLE):
        return True
    for m in _CHAR_CODE.finditer(text):
        ch = chr(int(m.group(1), 0) & 0xFFFF) if m.group(1) else m.group(2) or m.group(3)
        if ch.isalnum() or ch in "./\\:-_~*?":
            return True
    if any(re.search(rf"\${re.escape(m.group(1))}\s*=\s*@?\(?\s*['\"]", text, re.I) for m in _VAR_JOIN.finditer(text)):
        return True
    for m in _PS_ARGS.finditer(text):  # powershell $flag $blob, powershell @args
        plain = _PS_PLAIN.search(m.group(1))
        head = m.group(1)[:plain.start()] if plain else m.group(1)
        if re.search(r"[\s,(\"'](?:\$[\w{(]|@\w)", head) and not re.match(r"\s*(?:=|\))", head):
            return True
    return False


_GAP = "\ue000"  # a space that came from a variable: the path it belongs to is not cut there


def _gapped(value: str) -> str:
    return value.replace(" ", _GAP)


def canonical_command(command: str) -> str:
    """Normalise what the guard compares. Not a parser: it undoes the
    cheap disguises — environment variables ($env:X, ${env:X}, %X%), $HOME and ~, string
    concatenation ('a'+'b'), PowerShell backtick and cmd caret escapes — and rewrites
    8.3 short paths (RUNNER~1) to their long form."""
    s = re.sub(r"`\r?\n", " ", command or "")
    s = re.sub(r"(?i)(?<![\w.-])(cd|chdir)(?=\.\.|[\\/])", r"\1 ", s)  # cd.. and cd\ are commands too
    for _ in range(3):  # nested variables, bounded
        s2 = _ENV_PS.sub(lambda m: _gapped(os.environ.get(m.group(1) or m.group(2) or "", m.group(0))), s)
        s2 = _ENV_CMD.sub(lambda m: _gapped(os.environ.get(m.group(1), m.group(0))), s2)
        if s2 == s:
            break
        s = s2
    user_home = _gapped(os.path.expanduser("~"))
    s = _HOME_PS.sub(lambda _m: user_home, s)
    s = _HOME_TILDE.sub(lambda m: m.group(1) + user_home, s)
    s = _CONCAT.sub("", s)
    s = re.sub(r"`(?=[^\r\n])", "", s)
    s = re.sub(r"\^(?=[^\r\n])", "", s)
    s = re.sub(r"""(?<![\w&])([&.])\s*\(?\s*(["'])([\w.\\-]+)\2\s*\)?""", r"\1 \3 ", s)  # & 'gci' is gci
    s = re.sub(r"(?i)(?<![\w.\\/:-])microsoft\.powershell\.\w+\\(?=[a-z]+-[a-z])", "", s)
    s = s.replace('""', "").replace("''", "")
    return _PATH_TOKEN.sub(lambda m: _gapped(_expand_long(m.group(0).replace(_GAP, " "))), s)


def _is_wild(text: str) -> bool:
    return any(c in text for c in "*?[")


def _fits(piece: str, name: str) -> bool:
    """Can this piece of a path be that name? A variable may hold any name."""
    if "$" in piece:
        return True
    return fnmatch.fnmatchcase(name, piece) if _is_wild(piece) else piece == name


def _parts(path: str) -> list[str]:
    return [c for c in path.replace("/", "\\").lower().split("\\") if c]


def _as_path(token: str, root: str) -> str | None:
    """Absolute path that a token means, or None when it is not a path that leaves the
    current folder (switches such as /s, regular expressions, URLs, plain names)."""
    token = token.replace(_GAP, " ")
    tok = re.sub(r"^-{1,2}[\w-]+:(?=[^\\/]|[\\/])", "", token.strip()).rpartition("::")[2]
    tok = re.sub(r"^[\\/]{2}(?![?.][\\/])[^\\/]+[\\/]([A-Za-z])\$(?=[\\/]|$)", r"\1:\\", tok)  # \\pc\c$\…
    m = re.search(r"(?<![A-Za-z])[A-Za-z]:[\\/].*", tok)
    if m:
        return os.path.normpath(m.group(0))
    if re.fullmatch(r"[A-Za-z]:", tok):
        return tok + "\\" if tok[0].lower() != root[:1].lower() else None
    if re.match(r"\\\\[\w.$-]+\\[\w.$-]+", tok.replace("/", "\\")) and "://" not in token:
        return os.path.normpath(tok)
    pieces = re.split(r"[\\/]", tok)
    if ".." in pieces:
        if "$" in tok.split("..")[0]:  # an unknown variable first: what is certain is the climb
            tok = "\\".join(pieces[pieces.index(".."):])
        return os.path.normpath(os.path.join(root, tok))
    if re.match(r"[\\/](?![\\/])", tok):  # from the root of the drive: a path only if something is there
        full = os.path.splitdrive(root)[0] + os.path.normpath(tok)
        if not _is_wild(tok):
            head = _parts(tok)[:1]
            return full if not head or os.path.exists(os.path.splitdrive(root)[0] + "\\" + head[0]) else None
        if sum(map(_is_wild, _parts(tok))) <= 2:
            with contextlib.suppress(OSError, re.error):
                if next(glob.iglob(full), None):
                    return full
    return None


def _real(path: str) -> str:
    """Where a path really ends: junctions and symbolic links followed, 8.3 names expanded.
    Network paths are left alone (looking them up would wait on the network)."""
    if path.startswith("\\\\"):
        return path
    try:
        return os.path.realpath(path).removeprefix("\\\\?\\")
    except (OSError, ValueError):
        return path


def _is_link(entry: os.DirEntry) -> bool:
    with contextlib.suppress(OSError):
        return bool(getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0) & 0x400) or entry.is_symlink()
    return False


def _links_under(full: str, *, deep: bool = False) -> list[str]:
    """Real targets of the links that a path with wildcards passes through. `deep` also
    looks below the folder, for the programs that go down into junctions (dir /s, del /s)."""
    pieces, found, left = full.split("\\"), [], [5000]

    def walk(folder: str, i: int) -> None:
        while i < len(pieces) and not _is_wild(pieces[i]):
            folder, i = folder + "\\" + pieces[i], i + 1
        if i >= len(pieces) and not deep:
            return
        here = _real(folder + "\\")
        if here.lower().rstrip("\\") != folder.lower():
            found.append("\\".join([here.rstrip("\\"), *pieces[i:]]))
        try:
            entries = list(os.scandir(folder + "\\"))
        except (OSError, ValueError):
            return
        for e in entries:
            left[0] -= 1
            if left[0] <= 0:
                return
            if i < len(pieces) and not fnmatch.fnmatchcase(e.name.lower(), pieces[i].lower()) and not deep:
                continue
            if _is_link(e):
                found.append("\\".join([_real(e.path), *pieces[i + 1:]]))
            elif (i + 1 < len(pieces) or deep) and e.is_dir(follow_symlinks=False):
                walk(e.path, min(i + 1, len(pieces)))
    walk(pieces[0], 1)
    return found


def _inside(path: str, folders: set[str]) -> bool:
    low = path.lower().rstrip("\\")
    return any(low == f or low.startswith(f + "\\") for f in folders)


def _tokens(command: str, root: str, root_forms: set[str]) -> list[str]:
    """Words of the command plus every quoted text as one word. A quoted path inside the
    approved folder is not cut at its spaces (its first half would look like another place)."""
    out: list[str] = []

    def _whole(m: re.Match) -> str:
        text = m.group(1) if m.group(1) is not None else m.group(2)
        out.append(text)
        full = _as_path(text, root)
        return " " if full and _inside(full, root_forms) else m.group(0)
    rest = _QUOTED.sub(_whole, command)
    return out + [t for t in _SPLIT.split(rest) if t]


def _reaches(path: str, protected: list[set[str]], root_forms: set[str]) -> bool:
    """Does this absolute path, with or without wildcards, fall in a protected folder? Compared
    piece by piece, so the answer does not depend on what exists on disk."""
    full = _parts(path)
    for forms in protected:
        for form in forms:
            want = _parts(form)
            if len(full) < len(want) or not all(_fits(f, w) for w, f in zip(want, full)):
                continue
            # The approved folder may live inside the protected one (the default workspace).
            if not any(full[:len(_parts(r))] == _parts(r) and len(_parts(r)) >= len(want) for r in root_forms):
                return True
    return False


def _above(path: str, protected: list[set[str]]) -> bool:
    """Is this folder an ancestor of a protected one? Whoever goes down from it gets there."""
    full = _parts(path)
    return any(0 < len(full) < len(_parts(form)) and all(_fits(f, w) for w, f in zip(_parts(form), full))
               for forms in protected for form in forms)


def _names_protected(token: str, left_root: bool) -> bool:
    """chave?.txt or .gateho*: a wildcard with letters of its own that fits a protected name.
    *.txt is everyone's and does not count."""
    for piece in _parts(token):
        if _is_wild(piece):
            letters = len(re.sub(r"[*?\[\]]", "", re.sub(r"\.(?:txt|json)$", "", piece)))
            if letters >= (1 if left_root else 3) and any(fnmatch.fnmatchcase(n, piece) for n in _PROTECTED_NAMES):
                return True
    return False


# Ways to name the folder above without writing "..".
_CLIMB = re.compile(r"\.parent(?![\w-])|getparent$|psparentpath|(?<![\w-])split-path(?![\w-])", re.I)


class _Places:
    """Every place a command points to, statement by statement, following its cd."""

    def __init__(self, canon: str, root: str, root_forms: set[str]):
        self.root, self.root_forms = root, root_forms
        # text, words, places, lost, folders, what came before it
        self.steps: list[tuple[str, list[str], list[str], bool, list[str], str]] = []
        self.left_root = False
        # With blocks, comments or here-strings a cd may or may not run: both places count.
        plain = not re.search(r"""[{}]|<#|@['"]|(?m:^\s*#)""", canon)
        deep = bool(re.search(r"(?i)(?<![\w.-])(?:cmd|dir|del|erase|xcopy|robocopy|findstr|where|attrib)\b[^\r\n]*\s/(?:s|e)\b", canon))
        now, seen, lost = [root], [root], False
        for before, seg in _segments(canon):
            moves = list(_CHDIR.finditer(seg))
            alone = plain and len(moves) == 1 and not seg[:moves[0].start()].strip()
            then = list(now)
            for m in moves:
                to = next((g for g in m.groups() if g), None)
                if not to or re.search(r"[$(*?\[]|^[@-]|^\w{2,}:", to):
                    lost = True
                    continue
                new = [os.path.normpath(os.path.join(c, _as_path(to, c) or to)) for c in now]
                # A folder that does not exist leaves the command where it was.
                then = new if alone and all(os.path.isdir(n) for n in new) else list(dict.fromkeys(now + new))
            if _POPDIR.search(seg):
                then = list(dict.fromkeys(now + seen))
            lost = lost or len(then) > 8
            then = then[:8]
            at = now if alone else then
            words, places = [], []
            for c in at:
                w = _tokens(seg, c, root_forms)
                words += [x for x in w if x not in words]
                places += self._places(w, c, deep)
            now, seen = then, list(dict.fromkeys(seen + then))[:8]
            self.left_root = self.left_root or any(not _inside(c, root_forms) for c in now)
            self.steps.append((seg, words, list(dict.fromkeys(places)), lost, at, before))

    def _places(self, words: list[str], cwd: str, deep: bool) -> list[str]:
        """Absolute places, as written and as they really are. A plain name inside the
        folder only counts when a link takes it elsewhere."""
        out: list[str] = []
        for w in [*words, *(os.path.join(a, b) for a, b in zip(words, words[1:]) if ".." in _parts(a) or a.endswith(":\\"))]:
            full = _as_path(w, cwd)
            if full:
                out.append(full)
            elif "\0" not in w and "://" not in w and len(w) < 1024:
                full = os.path.normpath(os.path.join(cwd, w))
                first = _parts(w)[:1]
                if not (_is_wild(w) or first and os.path.lexists(os.path.join(cwd, first[0]))):
                    continue
                if not _inside(cwd, self.root_forms):
                    out.append(full)
            else:
                continue
            real = _links_under(full) if _is_wild(full) else [_real(full)]
            out += [p for p in real if p.lower() != full.lower()]
        if deep:
            out += _links_under(cwd, deep=True)
        if any(_CLIMB.search(w) for w in words):
            out.append(os.path.dirname(cwd))
        return out

    def of(self, words: list[str], folders: list[str]) -> list[str]:
        return [p for c in folders for p in self._places(words, c, False)]

    def outside(self, places: list[str]) -> bool:
        return any(not _inside(p, self.root_forms) for p in places)


# Commands that list a folder, and what makes them go down into it.
_WALK = re.compile(r"(?<![\w.$\\/:-])(?:get-childitem|gci|ls|dir)(?![\w.\\:=-])", re.I)
_WALK_DOWN = re.compile(r"(?:^|[\s\"'])(?:[-\u2013\u2014\u2015](?:s|r|re\w*|de\w*)(?![\w-])(?!:\$false)|(?:/\w(?::\S*)?)*/s(?!\w))|/s(?=[\s\"']|$)", re.I)
_WALK_NET = re.compile(r"(?:\]::|\.)(?:get|enumerate)(?:files|directories|filesystementries|filesysteminfos)\s*\(", re.I)
_NET_DOWN = re.compile(r"alldirectories|enumerationoptions|,\s*1\s*\)", re.I)
_WALK_CMD = re.compile(r"(?<![\w.-])(?:where(?:\.exe)?\s+/r|for\s+/r|tree(?:\.com)?(?![\w.-])|forfiles\b)", re.I)
# Programs that take a whole folder along: naming an ancestor is enough.
_WHOLE = re.compile(
    r"(?<![\w.-])(?:(?:compress-archive|tar|7z|robocopy|rg|fd|find|du|move-item|mi|mv|move)(?:\.exe)?(?![\w.-])|"
    r"os\.walk\b|r?glob\s*\(|readdirsync\b"
    r"|(?:copy-item|copy|cpi|cp|remove-item|ri|rm|rmdir|rd|del|erase|xcopy|findstr|grep|icacls|takeown|attrib|get-acl|set-acl)"
    r"(?:\.exe)?(?![\w.-])[^\r\n]*\s(?:[-\u2013\u2014\u2015]r\w*|/(?:s|e|t|r)(?!\w)))", re.I)
_ITEM = re.compile(r"\$(?:\(\s*)?\$?(?:_|psitem)(?:\.(?:fullname|pspath|path))?\s*\)?", re.I)
_PLAIN_PROP = re.compile(r"\$\(?\s*\$?\w+\.(?:name|basename|extension|length|mode|attributes|psiscontainer|"
                         r"(?:creation|lastwrite|lastaccess)time(?:utc)?)(?![\w(])\s*\)?", re.I)
_TAKES = re.compile(
    r"(?<![\w.$-])(?:get-content|gc|cat|type|select-string|sls|get-item|gi|get-childitem|gci|ls|dir|copy-item|copy|cpi|cp|move-item|"
    r"move|mi|mv|remove-item|ri|rm|del|erase|rename-item|rni|ren|invoke-item|ii|start-process|saps|compress-archive|get-filehash|"
    r"import-\w+|get-acl|set-acl)(?![\w-])|\]::\w+\s*\(|\.(?:opentext|openread|readtoend|copyto|moveto|delete)\s*\(", re.I)
_HELD = re.compile(r"\$(?:\(\s*)?\$?(\w+)(?:\.(?:fullname|pspath|path))?\s*\)?", re.I)
_HERE = re.compile(r"\s*\$(\w+)\s*=\s*\(?\s*(?:get-location|gl|pwd)\s*\)?(?:\.path)?\s*", re.I)
_MAX_WALKS = 64  # more listings than anyone writes by hand in one command
_SIFTS = re.compile(r"\s*(?:where-object|where|\?|sort-object|sort|select-object|select)(?![\w-])", re.I)
_UNWRAP = re.compile(r"\(\s*(?:resolve-path|rvpa|get-item|gi)\s+(?:-(?:literal)?path\s+)?(" + _LIT + r"|[^\s()]+)\s*\)(?:\.\w+)?", re.I)
_JOINED = re.compile(rf"\(\s*join-path\s+(?:-path\s+)?({_LIT}|[^\s()'\"]+)\s+(?:-childpath\s+)?({_LIT}|[^\s()'\"]+)\s*\)", re.I)
_ARG = re.compile(r"""(?:"[^"]*"|'[^']*'|@?\((?:[^()]|\([^()]*\))*\)|[^\s"'()])+""")


def _bare(word: str) -> str:
    return re.sub(r"""["']""", "", word)


def _walk_args(seg: str, start: int) -> tuple[str, list[str]]:
    """What follows a listing command: the raw text and the folders it names. A value of a
    filter is not a folder."""
    state = _quote_state(seg)
    quote, depth, end = state[start - 1], 0, len(seg)
    for i in range(start, len(seg)):
        if quote and (state[i] != quote or seg[i] == quote or seg[i] in "|&;"):
            end = i
            break
        if not state[i] and seg[i] in "({":
            depth += 1
        elif not state[i] and seg[i] in ")}":
            depth -= 1
            if depth < 0:
                end = i
                break
    body = _JOINED.sub(lambda m: "'" + os.path.join(_bare(m.group(1)), _bare(m.group(2))) + "'", _UNWRAP.sub(r"\1", seg[start:end]))
    body = re.sub(r"""("[^"]*"|'[^']*')|\s*,\s*""", lambda m: m.group(1) or ",", body)
    folders, want, skip = [], False, False
    for word in _ARG.findall(body):
        opt = re.match(r"[-\u2013\u2014\u2015]([A-Za-z]\w*)(?::(.+))?$", word)
        if opt and not want:
            name = opt.group(1).lower()
            path = re.fullmatch(r"p|pa\w*|l\w*|ps\w*", name)
            value = re.fullmatch(r"filt\w*|in\w*|e\w*|de\w*|at\w*|o\w*|pi\w*|wa|warning[av]\w*", name)
            if opt.group(2):
                folders += [opt.group(2)] if path else []
            want, skip = bool(path) and not opt.group(2), bool(value) and not opt.group(2)
            continue
        if not want and re.fullmatch(r"(?:/[A-Za-z]{1,2}(?::\S*)?)+", word):
            continue
        if not skip:
            lit = re.fullmatch(rf"@?\(\s*({_LIT}(?:,{_LIT})*)\s*\)", word)
            folders += re.split(r""",(?=(?:[^"']|"[^"]*"|'[^']*')*$)""", lit.group(1) if lit else word)
        want = skip = False
    return body, [f for f in map(_bare, folders) if f]


def _consumed(rest: str, loop_var: str) -> bool:
    """Does what comes after a listing open, copy or hand over the items it found? Showing
    names, sizes and dates does not."""
    rest = re.sub(r"(?i)(?:where-object|where|\?)\s*\{[^{}]*\}", lambda m: m.group(0) if _TAKES.search(m.group(0)) else "", rest)
    rest = _PLAIN_PROP.sub("", rest)
    if re.search(r"\$(?:_|psitem)\b", rest, re.I) or loop_var and re.search(rf"\${re.escape(loop_var)}\b", rest, re.I):
        return True
    first = re.split(r"[;\r\n]", rest)[0]
    return bool("|" in first and _TAKES.search(first) or "$" in rest and _TAKES.search(rest))


def _walks(spots: _Places, protected: list[set[str]], root_forms: set[str]) -> tuple[bool, bool]:
    """Listings that go down to a protected folder from above it: (gets there, cannot tell).
    The place where a listing starts has to be written in the command."""
    reach = unknown = False
    found: dict[int, list[str] | None] = {}  # step that begins with a listing -> where it starts
    held: dict[str, list[str]] = {}  # variable that holds what a listing found -> where it starts
    whole = "".join(s[5] + s[0] for s in spots.steps)
    if len(_WALK.findall(whole)) > _MAX_WALKS:
        return False, True

    def hold(name: str, starts: list[str]) -> None:
        sets = len(re.findall(rf"\${re.escape(name)}\s*(?:[-+*/%]?=|in\b)", whole, re.I))
        if sets == 1 and not re.search(r"(?i)(?<![\w-])(?:(?:set|new)-variable|sv|nv|-outvariable|-ov)(?![\w-])", whole):
            held[name.lower()] = starts

    def lands(path: str, down: bool) -> bool:
        tops = [path, *(_links_under(path) if _is_wild(path) else [_real(path)])]
        # A last name that is not a folder is a filter: the search starts above it.
        tops += [os.path.dirname(t) for t in list(tops) if _is_wild(os.path.basename(t)) or down and not os.path.isdir(t)]
        return any(_above(t, protected) or _reaches(t, protected, root_forms) for t in tops)

    for i, (seg, _words, places, lost, at, before) in enumerate(spots.steps):
        rest = " ".join(f"{s[5]}{s[0]}" for s in spots.steps[i + 1:])
        here = _HERE.fullmatch(seg)
        if here and not lost:
            hold(here.group(1), list(at))
        for m in _WALK.finditer(seg):
            body, folders = _walk_args(seg, m.end())
            down = bool(_WALK_DOWN.search(body))
            starts, dark = [], False
            opens = not seg[:m.start()].strip()
            if not folders:
                if opens and before == "|":
                    folders = ["$_"]
                else:
                    starts, dark = list(at), lost
            for name in folders:
                if _ITEM.fullmatch(name):  # an item of the listing at the start of this pipeline
                    j = i
                    while j > 0 and spots.steps[j][5] == "|" and (j == i or _SIFTS.match(spots.steps[j][0])):
                        j -= 1
                    up = found.get(j) if j < i else None
                    var = _HELD.fullmatch(spots.steps[j][0].strip())
                    if up is None and var and j < i:
                        up = held.get(var.group(1).lower())
                    starts += [s + "\\*" for s in up or []]
                    dark = dark or up is None
                    continue
                var = _HELD.fullmatch(name)
                if var and var.group(1).lower() in held:
                    starts += [s + "\\*" for s in held[var.group(1).lower()]] + held[var.group(1).lower()]
                    continue
                full = [_as_path(name, c) or os.path.normpath(os.path.join(c, name)) for c in at]
                starts += full
                if "$" in name or "(" in name or "]::" in name or name.startswith("@"):
                    dark = True
                elif lost and not re.match(r"[A-Za-z]:[\\/]|\\\\", name):
                    dark = True
            if opens:
                found[i] = None if dark else starts
            if any(f.startswith("@") and f[1:2].isalnum() for f in folders):
                down = True  # gci @options: what it does is not written here
            loop = re.search(r"(?i)foreach\s*\(\s*\$(\w+)\s+in\s*\(?\s*$", seg[:m.start()])
            kept = re.match(r"(?i)\s*\$(\w+)\s*=\s*@?\(?\s*$", seg[:m.start()])
            if (loop or kept) and not dark:
                hold((loop or kept).group(1), starts)
            if down or _consumed(seg[m.end() + len(body):] + rest if not loop else seg[m.end():] + rest,
                                 (loop or kept).group(1) if loop or kept else ""):
                reach = reach or any(lands(s, down) for s in starts)
                unknown = unknown or dark
        net, cmd = _WALK_NET.search(seg), _WALK_CMD.search(seg)
        if net and (_NET_DOWN.search(seg) or _consumed(seg[net.end():] + rest, "")) or cmd or _WHOLE.search(seg):
            reach = reach or any(lands(p, False) for p in places or (at if net or cmd else []))
            unknown = unknown or bool(net and "$" in re.sub(r"^\s*\$\w+\s*=", "", seg[:net.end() + 40])) or bool(cmd and lost and not places)
    return reach, unknown


def _copy_target(seg: str, places_of) -> list[str]:
    """Places of the destination of a copy; of everything when it cannot be told apart."""
    m = _COPY.search(seg)
    words = [next(g for g in x.groups() if g is not None)
             for x in re.finditer(r""""([^"\r\n]*)"|'([^'\r\n]*)'|([^\s"'|;&<>(){}]+)""", seg[m.end():])]
    named = next((i for i, w in enumerate(words) if re.match(r"-de\w*", w, re.I)), None)
    if named is not None:
        inline = words[named].partition(":")[2]
        return places_of([inline] if inline else words[named + 1:named + 2])
    free, skip = [], False
    for w in words:
        if re.match(r"-(?:pa|li|fi|in|ex|er|w\w*a\w*)", w, re.I):
            skip = not re.match(r"-(?:pa|li)", w, re.I)
        elif not re.match(r"-|/\w{1,8}(?::|$)", w):
            if not skip:
                free.append(w)
            skip = False
    return places_of(free[1:2] if len(free) >= 2 else [])


def _is_encoded_command(blob: str) -> bool:
    """Base64 of UTF-16 text, the only thing -EncodedCommand accepts."""
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except ValueError:
        return False
    return len(raw) >= 4 and len(raw) % 2 == 0 and raw[1::2].count(0) * 2 > len(raw) // 2


def check_command(command: str, *, root: str | None, protected_dirs: list[Path],
                  allowlist: list[str] | None = None) -> None:
    """Validate a command against the terminal guard rail. Raises TerminalToolError.

    This is a FILTER, never a sandbox: it blocks known patterns after canonicalising the
    command; a permitted command still runs with the user's own privileges."""
    cmd = (command or "").strip()
    if not cmd:
        raise TerminalToolError("empty_command", "Comando vazio.",
                                next_step="Envie o comando que deseja rodar.")
    if len(cmd) > MAX_CMD_LEN:
        raise TerminalToolError("command_too_long", "Comando excede o tamanho máximo permitido.",
                                next_step="Divida o trabalho em comandos menores ou use um script dentro da pasta aprovada.")
    if not root or not Path(root).is_dir():
        raise TerminalToolError("no_root", "Nenhuma pasta aprovada foi configurada.",
                                next_step="Peça ao dono para escolher a pasta aprovada no Gatehouse.")

    protected = [_path_forms(p) for p in protected_dirs]
    base = str(Path(root).resolve())
    root_forms = {f for f in _path_forms(Path(root)) if "/" not in f}
    canon = inline_literals(canonical_command(cmd), base)
    spots = _Places(canon, base, root_forms)
    # The approved folder written in full is "." for the patterns below; what it leads to is
    # checked by place, so C:\\pasta\\..\\x still counts as x.
    shown = canon.replace(_GAP, " ")
    own = "|".join(re.escape(f).replace(r"\\", r"[\\/]") for f in sorted(root_forms, key=len, reverse=True))
    cmd_seen, canon_seen = (re.sub(rf"(?:{own})(?=[\\/\s\"';|&)]|$)", ".", t, flags=re.I) for t in (cmd, shown))
    views = (cmd_seen.lower(), canon_seen.lower())
    text = cmd_seen + "\n" + canon_seen if canon_seen != cmd_seen else cmd_seen

    hit = any(form in v for forms in protected for form in forms for v in views)
    hit = hit or any(pat.search(text) for pat in _PROTECTED_PATTERNS)
    hit = hit or any(_names_protected(w, spots.left_root) for _, words, *_ in spots.steps for w in words)
    hit = hit or any(_reaches(p, protected, root_forms) for _, _, places, *_ in spots.steps for p in places)
    reach, unknown = _walks(spots, protected, root_forms)
    if hit or reach:
        raise TerminalToolError(
            "guard_protected",
            "Comando aponta para arquivos internos do Gatehouse (chaves, sessões ou configuração), "
            "que o filtro de padrões do terminal bloqueia.",
            next_step="Trabalhe dentro da pasta aprovada, com nomes completos no lugar de curingas que alcancem outras pastas.")

    if _ENC_POWERSHELL.search(text) or any(_is_encoded_command(m.group(1)) for m in _ENC_ANY.finditer(text)):
        raise TerminalToolError(
            "guard_encoded", "Comando codificado (-EncodedCommand) bloqueado: o dono não teria como ler o que aprova.",
            next_step="Envie o comando em texto normal.")
    if _unreadable(canon):
        raise TerminalToolError(
            "guard_encoded", "Comando montado só na hora de rodar (texto decodificado, caracteres soltos ou opção em variável) "
            "bloqueado: o dono não teria como ler o que aprova.",
            next_step="Escreva os caminhos e as opções por extenso no comando.")
    if unknown:
        raise TerminalToolError(
            "guard_encoded", "Busca em pastas a partir de um lugar que só se conhece na hora de rodar, bloqueada: "
            "o dono não teria como ler o que aprova.",
            next_step="Escreva por extenso a pasta onde a busca começa.")

    for pat in _EXFIL_PATTERNS:
        if pat.search(text):
            raise TerminalToolError("guard_exfil", "Padrão de download/exfiltração bloqueado pela guarda de terminal.",
                                    next_step="Peça ao dono para baixar o arquivo e colocar na pasta aprovada.")

    # Delete, move or overwrite only inside the approved folder.
    targets: list[str] = []
    adrift = False
    for seg, _words, places, lost, at, _before in spots.steps:
        into = [next(g for g in m.groups() if g) for m in _REDIRECT.finditer(seg)]
        targets += spots.of(into, at)
        if _WRITE.search(seg):
            targets += places
        elif _COPY.search(seg):
            targets += _copy_target(seg, lambda words, at=at: spots.of(words, at))
        if lost and (into or any(p.search(seg) for p in (_DESTROY, _WRITE, _COPY))):
            # After a cd that cannot be followed, a relative name may be anywhere.
            adrift = adrift or not any(_inside(p, root_forms) for p in places)
    if _DESTROY.search(canon):
        targets += [p for _, _, places, *_ in spots.steps for p in places]
    if adrift or spots.outside(targets):
        raise TerminalToolError(
            "guard_outside_root", "Operação destrutiva apontando para fora da pasta aprovada.",
            next_step="Apague, mova ou grave só dentro da pasta aprovada, com caminhos relativos a ela.")

    for pat in _DESTRUCTIVE_SYS_PATTERNS:
        if pat.search(text):
            raise TerminalToolError("guard_destructive", "Comando destrutivo ou de sistema bloqueado pela guarda de terminal.",
                                    next_step="Use caminhos relativos à pasta aprovada; mudanças no sistema ficam com o dono.")

    if allowlist:
        if _CHAIN_OPERATORS.search(cmd) or _CHAIN_OPERATORS.search(canon):
            raise TerminalToolError("guard_allowlist_chain",
                                    "Encadeamento de comandos não é permitido quando há lista de comandos permitidos.",
                                    next_step="Envie um comando por chamada.")
        first = cmd.split()[0].lower().removesuffix(".exe")
        allowed = {a.strip().lower().removesuffix(".exe") for a in allowlist if a.strip()}
        if first not in allowed:
            raise TerminalToolError("guard_allowlist",
                                    f"Comando '{first}' não está na lista permitida para esta IA.",
                                    next_step=f"Use um destes: {', '.join(sorted(allowed))}.")


class TerminalHistory:
    def __init__(self, home: Path) -> None:
        d = home / "audit"
        d.mkdir(parents=True, exist_ok=True)
        self.path = d / "terminal.jsonl"
        self._lock = threading.Lock()

    def record(self, *, who: str, command: str, exit_code: int, duration_ms: int,
               stdout: str = "", stderr: str = "", elevated: bool = False,
               status: str = "ok") -> dict:
        entry = {
            "ts": round(time.time(), 3),
            "who": who,
            "command": redact_text(command)[:500],
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "stdout": redact_text(stdout)[:2000],
            "stderr": redact_text(stderr)[:1000],
            "elevated": elevated,
            "status": status,
        }
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            try:
                audit.rotate_if_big(self.path, audit.TERMINAL_MAX_BYTES)
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                return entry
        return entry

    def recent(self, limit: int = 50) -> list[dict]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        out = []
        for ln in reversed(lines[-limit:]):
            try:
                out.append(json.loads(ln))
            except ValueError:
                continue
        return out


class TerminalTools:
    def __init__(self, home: Path, *, on_job_done=None) -> None:
        self.home = home
        self.history = TerminalHistory(home)
        self.on_job_done = on_job_done
        self._jobs_lock = threading.RLock()
        self._jobs: dict[str, dict] = {}

    def _ps_args(self, command: str) -> list[str]:
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-Command", command]

    def run_terminal(self, command: str, *, who: str, root: str | None,
                     timeout: float = 120.0, allowlist: list[str] | None = None) -> dict:
        check_command(command, root=root, protected_dirs=[self.home], allowlist=allowlist)
        t_cap = max(1.0, min(float(timeout or 120.0), float(MAX_TIMEOUT)))
        t0 = time.monotonic()
        code, out_b, err_b, timed_out = procs.run_hidden(
            self._ps_args(command), timeout=t_cap, cwd=str(Path(root).resolve()),
            max_output=MAX_OUTPUT_BYTES,
        )
        dur = int((time.monotonic() - t0) * 1000)
        stdout = redact_text(out_b.decode("utf-8", errors="replace"))
        stderr = redact_text(err_b.decode("utf-8", errors="replace"))
        status = "timeout" if timed_out else ("ok" if code == 0 else "failed")
        self.history.record(who=who, command=command, exit_code=code, duration_ms=dur,
                            stdout=stdout, stderr=stderr, status=status)
        return {
            "exit_code": code,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": timed_out,
            "duration_ms": dur,
            "guard_note": GUARD_DISCLAIMER,
        }

    def run_job(self, command: str, *, who: str, root: str | None,
                timeout: float = 300.0, allowlist: list[str] | None = None) -> dict:
        check_command(command, root=root, protected_dirs=[self.home], allowlist=allowlist)
        t_cap = max(1.0, min(float(timeout or 300.0), float(MAX_TIMEOUT)))
        with self._jobs_lock:
            active = sum(1 for j in self._jobs.values() if j["who"] == who and j["status"] == "running")
            if active >= MAX_JOBS_PER_IDENTITY:
                raise TerminalToolError(
                    "max_jobs_reached",
                    f"Limite de {MAX_JOBS_PER_IDENTITY} tarefas simultâneas em segundo plano atingido.",
                )
            job_id = f"job_{int(time.time())}_{secrets.token_hex(4)}"
            p = procs.spawn_hidden(self._ps_args(command), cwd=str(Path(root).resolve()))
            job = {
                "id": job_id,
                "who": who,
                "command": redact_text(command)[:500],
                "pid": p.pid,
                "proc": p,
                "status": "running",
                "exit_code": None,
                "stdout": "",
                "stderr": "",
                "started_at": time.time(),
                "finished_at": None,
                "timeout": t_cap,
            }
            self._jobs[job_id] = job

        def _watch():
            t0 = time.monotonic()
            try:
                out_b, err_b = p.communicate(timeout=t_cap)
                status = "done" if p.returncode == 0 else "failed"
                code = p.returncode
            except Exception:
                procs.kill_tree(p.pid)
                try:
                    out_b, err_b = p.communicate(timeout=5)
                except Exception:
                    out_b, err_b = b"", b""
                status = "timeout"
                code = -1
            dur = int((time.monotonic() - t0) * 1000)
            stdout = redact_text(out_b[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace"))
            stderr = redact_text(err_b[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace"))
            with self._jobs_lock:
                if job["status"] == "running":
                    job["status"] = status
                job["exit_code"] = code
                job["stdout"] = stdout
                job["stderr"] = stderr
                job["finished_at"] = time.time()
                job["duration_ms"] = dur
                job["test_summary"] = parse_test_summary(stdout, stderr, code)
                done_snap = {
                    "job_id": job_id,
                    "who": who,
                    "command": job["command"],
                    "status": job["status"],
                    "exit_code": code,
                    "duration_ms": dur,
                    "stdout": stdout,
                    "stderr": stderr,
                    "test_summary": job["test_summary"],
                }
            self.history.record(who=who, command=command, exit_code=code, duration_ms=dur,
                                stdout=stdout, stderr=stderr, status=job["status"])
            if self.on_job_done:
                try:
                    self.on_job_done(done_snap)
                except Exception:
                    pass

        threading.Thread(target=_watch, name=f"gh-job-{job_id}", daemon=True).start()
        return {"job_id": job_id, "status": "running", "timeout": t_cap}

    def job_status(self, job_id: str, *, who: str) -> dict:
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            if not job or (who != "owner" and job["who"] != who):
                raise TerminalToolError("job_not_found", "Tarefa não encontrada.")
            return {
                "job_id": job["id"],
                "status": job["status"],
                "exit_code": job["exit_code"],
                "stdout": job["stdout"],
                "stderr": job["stderr"],
                "started_at": job["started_at"],
                "finished_at": job["finished_at"],
            }

    def job_cancel(self, job_id: str, *, who: str) -> dict:
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            if not job or (who != "owner" and job["who"] != who):
                raise TerminalToolError("job_not_found", "Tarefa não encontrada.")
            if job["status"] == "running":
                job["status"] = "cancelled"
                procs.kill_tree(job["pid"])
            return {"job_id": job["id"], "status": job["status"]}

    def cancel_all(self) -> None:
        with self._jobs_lock:
            for job in self._jobs.values():
                if job["status"] == "running":
                    job["status"] = "cancelled"
                    procs.kill_tree(job["pid"])

    def run_terminal_elevated(self, command: str, *, who: str, root: str | None,
                              timeout: float = 120.0, allowlist: list[str] | None = None,
                              runner=None) -> dict:
        """Execute a command via the real Windows UAC prompt (never bypasses UAC)."""
        check_command(command, root=root, protected_dirs=[self.home], allowlist=allowlist)
        t_cap = max(1.0, min(float(timeout or 120.0), float(MAX_TIMEOUT)))
        escaped = command.replace('"', '\\"')
        params = f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "{escaped}"'
        t0 = time.monotonic()
        fn = runner or procs.run_elevated_hidden
        code, status = fn("powershell.exe", params, cwd=str(Path(root).resolve()), timeout=t_cap)
        dur = int((time.monotonic() - t0) * 1000)
        self.history.record(who=who, command=command, exit_code=code, duration_ms=dur,
                            elevated=True, status=status)
        if status == "uac_denied":
            return {"ok": False, "exit_code": -1, "status": "uac_denied",
                    "message": "Elevação UAC negada pelo dono; nada foi executado."}
        return {"ok": status == "ok" and code == 0, "exit_code": code, "status": status,
                "duration_ms": dur}
