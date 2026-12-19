"""Files with secrets in plain text (chaves.txt) or that open the panel (sessions.json) are
readable by the Windows user who owns them and by nobody else: no inherited permission, one
single entry. The same user keeps full control, so editing chaves.txt by hand still works.
"""
from __future__ import annotations

import contextlib
import os
import shutil
from pathlib import Path

NAMES = frozenset({"chaves.txt", "sessions.json"})
_sddl_cache: str | None = None


def _user_only_sddl() -> str:
    """Protected access list (nothing inherited) with full control for the current user."""
    global _sddl_cache
    if _sddl_cache is None:
        import ctypes
        from ctypes import wintypes
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.POINTER(wintypes.DWORD)]
        adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        token = wintypes.HANDLE()
        if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            buf, size = ctypes.create_string_buffer(256), wintypes.DWORD()
            if not adv.GetTokenInformation(token, 1, buf, len(buf), ctypes.byref(size)):  # TokenUser
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            k32.CloseHandle(token)
        text = ctypes.c_void_p()
        if not adv.ConvertSidToStringSidW(ctypes.c_void_p.from_buffer(buf).value, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            _sddl_cache = f"D:P(A;;FA;;;{ctypes.wstring_at(text.value)})"
        finally:
            k32.LocalFree(text)
    return _sddl_cache


def protect(path: Path) -> bool:
    """Leave the file to the current user only. False when the disk has no permissions (a
    FAT pen drive, some network folders): the file keeps working as it was."""
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
            return True
        return False
    import ctypes
    from ctypes import wintypes
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
        adv.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
        desc = ctypes.c_void_p()
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(_user_only_sddl(), 1, ctypes.byref(desc), None):
            return False
        try:
            # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            return bool(adv.SetFileSecurityW(str(path), 0x00000004 | 0x80000000, desc))
        finally:
            k32.LocalFree(desc)
    except OSError:
        return False


def write_text(path: Path, text: str) -> bool:
    """Atomic write of a private file. Restricted while still empty, before the secret is in it."""
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    tmp.touch()
    done = protect(tmp)
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
    return done


def copy(src: Path, dst: Path) -> None:
    """Backup copy that is as private as the original."""
    if src.name in NAMES:
        dst.unlink(missing_ok=True)
        dst.touch()
        protect(dst)
    shutil.copy2(src, dst)
