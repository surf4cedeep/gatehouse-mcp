"""Process control: the ONLY module allowed to start other processes.

Rules enforced here (and verified by tests/test_no_window.py):
  * every child is started hidden: CREATE_NO_WINDOW + STARTF_USESHOWWINDOW/SW_HIDE;
  * every child lives inside a Windows Job Object with
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, so if the app dies by any path
    (crash, kill, logoff) its children die with it;
  * the only detached spawn allowed is the update helper
    (spawn_detached_updater), which breaks away from the job on purpose.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from ctypes import wintypes

IS_WINDOWS = sys.platform == "win32"

# Win32 constants
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
DETACHED_PROCESS = 0x00000008
STARTF_USESHOWWINDOW = 0x00000001
SW_HIDE = 0

JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
JobObjectExtendedLimitInformation = 9
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

HIDDEN_FLAGS = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _BASIC_LIMIT(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _EXT_LIMIT(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BASIC_LIMIT),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


if IS_WINDOWS:
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
    _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.GetCurrentProcess.restype = wintypes.HANDLE
    _k32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    _k32.IsProcessInJob.restype = wintypes.BOOL


class JobObject:
    """A kill-on-close Job Object. Closing the last handle kills every member."""

    def __init__(self) -> None:
        self.handle = None
        self.self_adopted = False
        if not IS_WINDOWS:
            return
        h = _k32.CreateJobObjectW(None, None)
        if not h:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
        info = _EXT_LIMIT()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK)
        if not _k32.SetInformationJobObject(
                h, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)):
            err = ctypes.get_last_error()
            _k32.CloseHandle(h)
            raise OSError(err, "SetInformationJobObject failed")
        self.handle = h

    def adopt_self(self) -> bool:
        """Put the app itself in the job: every future child inherits it
        automatically (no race between spawn and assignment)."""
        if not self.handle:
            return False
        ok = bool(_k32.AssignProcessToJobObject(self.handle, _k32.GetCurrentProcess()))
        self.self_adopted = ok
        return ok

    def assign_pid(self, pid: int) -> bool:
        if not self.handle:
            return False
        hp = _k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
        if not hp:
            return False
        try:
            return bool(_k32.AssignProcessToJobObject(self.handle, hp))
        finally:
            _k32.CloseHandle(hp)

    def contains_pid(self, pid: int) -> bool:
        if not self.handle:
            return False
        hp = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not hp:
            return False
        try:
            res = wintypes.BOOL(False)
            if not _k32.IsProcessInJob(hp, self.handle, ctypes.byref(res)):
                return False
            return bool(res.value)
        finally:
            _k32.CloseHandle(hp)

    def close(self) -> None:
        """Kills every process still in the job (including self, if adopted)."""
        if self.handle:
            _k32.CloseHandle(self.handle)
            self.handle = None


_JOB: JobObject | None = None


def job() -> JobObject:
    global _JOB
    if _JOB is None:
        _JOB = JobObject()
    return _JOB


def hidden_startupinfo():
    if not IS_WINDOWS:
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= STARTF_USESHOWWINDOW
    si.wShowWindow = SW_HIDE
    return si


def hidden_kwargs(extra_flags: int = 0) -> dict:
    """Popen kwargs that guarantee no visible console window."""
    if not IS_WINDOWS:
        return {}
    return {"creationflags": HIDDEN_FLAGS | extra_flags, "startupinfo": hidden_startupinfo()}


def spawn_hidden(args, *, cwd=None, env=None, stdin=subprocess.DEVNULL,
                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=False) -> subprocess.Popen:
    """Start a hidden child that belongs to the app's kill-on-close job."""
    p = subprocess.Popen(args, cwd=cwd, env=env, stdin=stdin, stdout=stdout,
                         stderr=stderr, text=text, close_fds=True, **hidden_kwargs())
    j = job()
    if IS_WINDOWS and not j.contains_pid(p.pid):
        j.assign_pid(p.pid)
    return p


def run_hidden(args, *, timeout: float, cwd=None, env=None, input_bytes: bytes | None = None,
               max_output: int = 1 << 20) -> tuple[int, bytes, bytes, bool]:
    """Run to completion (hidden, in job). Returns (code, out, err, timed_out).
    On timeout the whole process tree is killed."""
    p = spawn_hidden(args, cwd=cwd, env=env,
                     stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL)
    try:
        out, err = p.communicate(input=input_bytes, timeout=timeout)
        return p.returncode, out[:max_output], err[:max_output], False
    except subprocess.TimeoutExpired:
        kill_tree(p.pid)
        out, err = p.communicate()
        return -1, out[:max_output], err[:max_output], True


def kill_tree(pid: int) -> None:
    """Terminate a process and all its descendants (hidden taskkill)."""
    if IS_WINDOWS:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=15, **hidden_kwargs())
    else:  # pragma: no cover
        try:
            os.kill(pid, 9)
        except OSError:
            pass


def spawn_gui_app(args, *, cwd=None) -> subprocess.Popen:
    """Start a graphical app window (e.g. Edge --app) with NO console window
    (CREATE_NO_WINDOW) inside the kill-on-close Job Object."""
    kw = hidden_kwargs()
    if IS_WINDOWS and "startupinfo" in kw:
        kw["startupinfo"].wShowWindow = 1  # SW_SHOWNORMAL for the GUI window itself
    p = subprocess.Popen(args, cwd=cwd, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         close_fds=True, **kw)
    j = job()
    if IS_WINDOWS and not j.contains_pid(p.pid):
        j.assign_pid(p.pid)
    return p


def spawn_detached_updater(args, *, cwd=None) -> subprocess.Popen:
    """The single decoupled spawn allowed: the update helper must outlive the
    app to replace its .exe. Still hidden (no console window)."""
    return subprocess.Popen(args, cwd=cwd, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            close_fds=True,
                            **hidden_kwargs(CREATE_BREAKAWAY_FROM_JOB))


class _SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", wintypes.LPVOID),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


SEE_MASK_NOCLOSEPROCESS = 0x00000040
SEE_MASK_NOASYNC = 0x00000100
ERROR_CANCELLED = 1223
WAIT_OBJECT_0 = 0


def run_elevated_hidden(exe: str, params: str, *, cwd: str | None = None,
                        timeout: float = 120.0) -> tuple[int, str]:
    """Run an executable via the real Windows UAC prompt (verb 'runas') with
    nShow=SW_HIDE. Never bypasses UAC. Returns (exit_code, status) where
    status is 'ok', 'uac_denied', 'timeout', or 'error'."""
    if not IS_WINDOWS:
        return -1, "unsupported"
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetExitCodeProcess.restype = wintypes.BOOL
    _k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.TerminateProcess.restype = wintypes.BOOL

    sei = _SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
    sei.lpVerb = "runas"
    sei.lpFile = exe
    sei.lpParameters = params
    sei.lpDirectory = cwd
    sei.nShow = SW_HIDE

    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.get_last_error()
        if err == ERROR_CANCELLED:
            return -1, "uac_denied"
        return -1, f"error:{err}"

    hproc = sei.hProcess
    if not hproc:
        return 0, "ok"
    try:
        ms = max(1000, int(timeout * 1000))
        wait = _k32.WaitForSingleObject(hproc, ms)
        if wait != WAIT_OBJECT_0:
            _k32.TerminateProcess(hproc, 1)
            return -1, "timeout"
        code = wintypes.DWORD(0)
        _k32.GetExitCodeProcess(hproc, ctypes.byref(code))
        return int(code.value), "ok"
    finally:
        _k32.CloseHandle(hproc)


def open_folder(path: str) -> bool:
    """Open a folder visibly in Windows Explorer without spawning a console window."""
    if not IS_WINDOWS:
        return False
    try:
        target = os.path.normpath(os.path.abspath(str(path)))
        os.makedirs(target, exist_ok=True)
        kw = hidden_kwargs(CREATE_BREAKAWAY_FROM_JOB)
        if "startupinfo" in kw and kw["startupinfo"] is not None:
            kw["startupinfo"].wShowWindow = 1  # SW_SHOWNORMAL for Explorer window
        subprocess.Popen(["explorer.exe", target], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         close_fds=True, **kw)
        return True
    except OSError:
        return False




def open_url(url: str) -> bool:
    """Open an HTTPS URL in the user's default browser without spawning a console window."""
    import urllib.parse
    raw = str(url or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", '"', "'", " ", "\t")):
        return False
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" or not parsed.netloc:
        return False
    if not IS_WINDOWS:
        return False
    try:
        kw = hidden_kwargs(CREATE_BREAKAWAY_FROM_JOB)
        if "startupinfo" in kw and kw["startupinfo"] is not None:
            kw["startupinfo"].wShowWindow = 1  # SW_SHOWNORMAL
        subprocess.Popen(["explorer.exe", raw], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         close_fds=True, **kw)
        return True
    except OSError:
        return False


