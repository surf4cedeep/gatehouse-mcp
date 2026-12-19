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
    re.compile(r"\b(format-volume|diskpart|bcdedit|cipher\s+/w|wbadmin|vssadmin\s+delete)\b", re.I),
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
_REDIRECT = re.compile(r"""\d?>{1,2}\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"';|&()]+))""")
_CHDIR = re.compile(r"""(?<![\w.-])(?:cd|chdir|sl|set-location|push-location|pushd)\s+(?:-(?:literal)?path\s+)?"""
                    r"""(?:/d\s+)?(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"';|&()]+))""", re.I)
_QUOTED = re.compile(r""""([^"\r\n]*)"|'([^'\r\n]*)'""")
_SPLIT = re.compile(r"""[\s"';|&<>,(){}=]+""")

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
    """Deterministically parse unittest/pytest/go test/cargo test output into a compact verdict (Item 30)."""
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
_HOME_TILDE = re.compile(r"""(^|[\s"'(=,;])~(?=[\\/\s"');,]|$)""")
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


def canonical_command(command: str) -> str:
    """Normalise what the guard compares. Not a parser: it undoes the
    cheap disguises — environment variables ($env:X, ${env:X}, %X%), $HOME and ~, string
    concatenation ('a'+'b'), PowerShell backtick and cmd caret escapes — and rewrites
    8.3 short paths (RUNNER~1) to their long form."""
    s = re.sub(r"`\r?\n", " ", command or "")
    for _ in range(3):  # nested variables, bounded
        s2 = _ENV_PS.sub(lambda m: os.environ.get(m.group(1) or m.group(2) or "", m.group(0)), s)
        s2 = _ENV_CMD.sub(lambda m: os.environ.get(m.group(1), m.group(0)), s2)
        if s2 == s:
            break
        s = s2
    user_home = os.path.expanduser("~")
    s = _HOME_PS.sub(lambda _m: user_home, s)
    s = _HOME_TILDE.sub(lambda m: m.group(1) + user_home, s)
    s = _CONCAT.sub("", s)
    s = re.sub(r"`(?=[^\r\n])", "", s)
    s = re.sub(r"\^(?=[^\r\n])", "", s)
    s = s.replace('""', "").replace("''", "")
    s = _PATH_TOKEN.sub(lambda m: _expand_long(m.group(0)), s)
    return s


def _is_wild(text: str) -> bool:
    return any(c in text for c in "*?[")


def _parts(path: str) -> list[str]:
    return [c for c in path.replace("/", "\\").lower().split("\\") if c]


def _as_path(token: str, root: str) -> str | None:
    """Absolute path that a token means, or None when it is not a path that leaves the
    current folder (switches such as /s, regular expressions, URLs, plain names)."""
    tok = token.strip()
    m = re.search(r"(?<![A-Za-z])[A-Za-z]:[\\/].*", tok)
    if m:
        return os.path.normpath(m.group(0))
    if re.fullmatch(r"[A-Za-z]:", tok):
        return tok + "\\" if tok[0].lower() != root[:1].lower() else None
    if re.match(r"\\\\[\w.$-]+\\[\w.$-]+", tok.replace("/", "\\")) and "://" not in token:
        return os.path.normpath(tok)
    if ".." in re.split(r"[\\/]", tok):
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


def _wildcard_reaches(token: str, root: str, root_forms: set[str], protected: list[set[str]],
                      left_root: bool) -> bool:
    """Would * ? [ ] in this word resolve to a protected folder or file? Compared piece by
    piece with the protected paths, so the answer does not depend on what exists on disk."""
    pieces = _parts(token)
    for piece in pieces:
        if not _is_wild(piece):
            continue
        # Only a piece with letters of its own counts: *.txt is everyone's, chave?.txt is not.
        letters = len(re.sub(r"[*?\[\]]", "", re.sub(r"\.(?:txt|json)$", "", piece)))
        if letters >= (1 if left_root else 3) and any(fnmatch.fnmatchcase(n, piece) for n in _PROTECTED_NAMES):
            return True
    full = _parts(_as_path(token, root) or os.path.normpath(os.path.join(root, token)))
    for forms in protected:
        for form in forms:
            want = _parts(form)
            if len(full) < len(want) or not all(fnmatch.fnmatchcase(w, f) for w, f in zip(want, full)):
                continue
            # The approved folder may live inside the protected one (the default workspace).
            if not any(full[:len(_parts(r))] == _parts(r) and len(_parts(r)) >= len(want) for r in root_forms):
                return True
    return False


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

    canon = canonical_command(cmd)
    views = (cmd.lower(), canon.lower())
    protected = [_path_forms(p) for p in protected_dirs]
    base = str(Path(root).resolve())
    root_forms = {f for f in _path_forms(Path(root)) if "/" not in f}
    words = _tokens(canon, base, root_forms)
    paths = [p for p in (_as_path(w, base) for w in words) if p]
    went_to = [next(g for g in m.groups() if g) for m in _CHDIR.finditer(canon)]
    left_root = any((to := _as_path(w, base)) and not _inside(to, root_forms) for w in went_to)

    hit = any(form in v for forms in protected for form in forms for v in views)
    text = cmd + "\n" + canon if canon != cmd else cmd
    hit = hit or any(pat.search(text) for pat in _PROTECTED_PATTERNS)
    hit = hit or any(_is_wild(w) and _wildcard_reaches(w, base, root_forms, protected, left_root) for w in words)
    if hit:
        raise TerminalToolError(
            "guard_protected",
            "Comando aponta para arquivos internos do Gatehouse (chaves, sessões ou configuração), "
            "que o filtro de padrões do terminal bloqueia.",
            next_step="Trabalhe dentro da pasta aprovada, com nomes completos no lugar de curingas que alcancem outras pastas.")

    if _ENC_POWERSHELL.search(text) or any(_is_encoded_command(m.group(1)) for m in _ENC_ANY.finditer(text)):
        raise TerminalToolError(
            "guard_encoded", "Comando codificado (-EncodedCommand) bloqueado: o dono não teria como ler o que aprova.",
            next_step="Envie o comando em texto normal.")

    for pat in _EXFIL_PATTERNS:
        if pat.search(text):
            raise TerminalToolError("guard_exfil", "Padrão de download/exfiltração bloqueado pela guarda de terminal.",
                                    next_step="Peça ao dono para baixar o arquivo e colocar na pasta aprovada.")

    # Delete, move or overwrite only inside the approved folder.
    targets = [_as_path(next(g for g in m.groups() if g), base) for m in _REDIRECT.finditer(canon)]
    if _DESTROY.search(canon):
        targets += paths
    if any(t and not _inside(t, root_forms) for t in targets):
        raise TerminalToolError(
            "guard_outside_root", "Operação destrutiva apontando para fora da pasta aprovada.",
            next_step="Apague, mova ou grave só dentro da pasta aprovada, com caminhos relativos a ela.")

    for pat in _DESTRUCTIVE_SYS_PATTERNS:
        if pat.search(text):
            raise TerminalToolError("guard_destructive", "Comando destrutivo ou de sistema bloqueado pela guarda de terminal.",
                                    next_step="Use caminhos relativos à pasta aprovada; mudanças no sistema ficam com o dono.")

    if allowlist:
        if _CHAIN_OPERATORS.search(text):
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
