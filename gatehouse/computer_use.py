"""Computer-use tools (screen/control) — OFF by default in policy.

Pure Python stdlib + ctypes Win32 (GDI32 + User32). Zero pip dependencies.
"""
from __future__ import annotations

import base64
import ctypes
import struct
import sys
import zlib
from ctypes import wintypes

IS_WINDOWS = sys.platform == "win32"

SRCCOPY = 0x00CC0020
BI_RGB = 0
DIB_RGB_COLORS = 0

INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004

VK_MAP = {
    "backspace": 0x08, "tab": 0x09, "enter": 0x0D, "return": 0x0D,
    "shift": 0x10, "ctrl": 0x11, "control": 0x11, "alt": 0x12,
    "escape": 0x1B, "esc": 0x1B, "space": 0x20,
    "pageup": 0x21, "pagedown": 0x22, "end": 0x23, "home": 0x24,
    "left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28,
    "delete": 0x2E, "del": 0x2E,
}
for _i in range(1, 13):
    VK_MAP[f"f{_i}"] = 0x6F + _i


class ComputerUseError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD), ("biClrImportant", wintypes.DWORD),
    ]


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", _INPUT_UNION)]


def _encode_png_rgb(width: int, height: int, rgb_rows: bytes) -> bytes:
    """Minimal stdlib PNG encoder (RGB, 8-bit)."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    stride = width * 3
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type None
        raw.extend(rgb_rows[y * stride:(y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b"")


def _downscale_rgb(width: int, height: int, rgb: bytes, max_width: int) -> tuple[int, int, bytes]:
    """Fast nearest/stride downscale in pure Python stdlib."""
    if not max_width or max_width <= 0 or width <= max_width:
        return width, height, rgb
    new_w = max(16, int(max_width))
    new_h = max(16, int(round(height * (new_w / width))))
    out = bytearray(new_w * new_h * 3)
    src_stride = width * 3
    for ny in range(new_h):
        sy = int(ny * height / new_h)
        srow = sy * src_stride
        drow = ny * new_w * 3
        for nx in range(new_w):
            sx = int(nx * width / new_w) * 3
            dx = drow + nx * 3
            out[dx:dx + 3] = rgb[srow + sx:srow + sx + 3]
    return new_w, new_h, bytes(out)


def perceptual_hash_rgb(width: int, height: int, rgb: bytes) -> str:
    """64-bit difference hash (dHash, 9x8 luminance grid) for frame deduplication."""
    if width <= 0 or height <= 0 or not rgb:
        return "0" * 16
    gw, gh = 9, 8
    lums = []
    stride = width * 3
    for gy in range(gh):
        sy = min(height - 1, int((gy + 0.5) * height / gh))
        row_off = sy * stride
        row = []
        for gx in range(gw):
            sx = min(width - 1, int((gx + 0.5) * width / gw)) * 3
            r = rgb[row_off + sx]
            g = rgb[row_off + sx + 1]
            b = rgb[row_off + sx + 2]
            row.append((r * 299 + g * 587 + b * 114) // 1000)
        lums.append(row)
    bits = 0
    for row in lums:
        for i in range(8):
            bits = (bits << 1) | (1 if row[i] > row[i + 1] else 0)
    return f"{bits:016x}"


def _crop_rgb(width: int, rgb: bytes, x0: int, y0: int, w: int, h: int) -> bytes:
    stride = width * 3
    return b"".join(rgb[y * stride + x0 * 3:y * stride + (x0 + w) * 3] for y in range(y0, y0 + h))


def _b64_len(n: int) -> int:
    return (n + 2) // 3 * 4


def package_frame(sw: int, sh: int, screen: bytes, area: tuple[int, int, int, int], *,
                  max_width: int | None = None, crop: str = "full", frame_hash: str | None = None) -> dict:
    """What goes to the AI, and how much smaller it is than the PNG of the whole screen.
    `bytes_saved` is measured: both pictures are really encoded, with the same encoder."""
    x0, y0, w, h = area
    whole = (x0, y0, w, h) == (0, 0, sw, sh)
    raw = screen if whole else _crop_rgb(sw, screen, x0, y0, w, h)
    dw, dh, scaled = _downscale_rgb(w, h, raw, int(max_width) if max_width else 0)
    fhash = perceptual_hash_rgb(dw, dh, scaled)
    out = {"width": dw, "height": dh, "crop": crop, "frame_hash": fhash}
    if frame_hash and frame_hash == fhash:
        return {"unchanged": True, **out, "bytes_saved": _b64_len(len(_encode_png_rgb(sw, sh, screen)))}
    b64 = base64.b64encode(_encode_png_rgb(dw, dh, scaled)).decode("ascii")
    full = len(b64) if whole and (dw, dh) == (sw, sh) else _b64_len(len(_encode_png_rgb(sw, sh, screen)))
    return {**out, "unchanged": False, "mime": "image/png", "data_base64": b64,
            "bytes_saved": max(0, full - len(b64))}


def screenshot(*, max_width: int | None = None, crop: str = "full",
               frame_hash: str | None = None) -> dict:
    if not IS_WINDOWS:
        raise ComputerUseError("unsupported", "Captura de tela disponível apenas no Windows.")
    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    sw = int(user32.GetSystemMetrics(0))
    sh = int(user32.GetSystemMetrics(1))
    if sw <= 0 or sh <= 0:
        raise ComputerUseError("screen_unavailable", "Tela indisponível.")
    x0, y0, w, h = 0, 0, sw, sh
    if (crop or "full").lower() == "active_window":
        fg = user32.GetForegroundWindow()
        rc = wintypes.RECT()
        if fg and user32.GetWindowRect(fg, ctypes.byref(rc)):
            left, top = max(0, rc.left), max(0, rc.top)
            right, bottom = min(sw, rc.right), min(sh, rc.bottom)
            if right - left >= 64 and bottom - top >= 64:
                x0, y0, w, h = left, top, right - left, bottom - top

    hdc = user32.GetDC(0)
    memdc = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, sw, sh)
    old = gdi32.SelectObject(memdc, bmp)
    try:
        gdi32.BitBlt(memdc, 0, 0, sw, sh, hdc, 0, 0, SRCCOPY)
        bmi = _BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.biWidth = sw
        bmi.biHeight = -sh  # top-down
        bmi.biPlanes = 1
        bmi.biBitCount = 24
        bmi.biCompression = BI_RGB
        row_bytes = ((sw * 3 + 3) & ~3)
        buf = ctypes.create_string_buffer(row_bytes * sh)
        gdi32.GetDIBits(memdc, bmp, 0, sh, buf, ctypes.byref(bmi), DIB_RGB_COLORS)
        rgb = bytearray(sw * sh * 3)
        raw = buf.raw
        for y in range(sh):
            src = y * row_bytes
            dst = y * sw * 3
            row = raw[src:src + sw * 3]
            rgb[dst:dst + sw * 3:3] = row[2::3]
            rgb[dst + 1:dst + sw * 3:3] = row[1::3]
            rgb[dst + 2:dst + sw * 3:3] = row[0::3]
        screen = bytes(rgb)
    finally:
        gdi32.SelectObject(memdc, old)
        gdi32.DeleteObject(bmp)
        gdi32.DeleteDC(memdc)
        user32.ReleaseDC(0, hdc)
    return package_frame(sw, sh, screen, (x0, y0, w, h), max_width=max_width, crop=crop, frame_hash=frame_hash)


def mouse_move(x: int, y: int) -> dict:
    if not IS_WINDOWS:
        raise ComputerUseError("unsupported", "Disponível apenas no Windows.")
    ctypes.windll.user32.SetCursorPos(int(x), int(y))
    return {"ok": True, "x": int(x), "y": int(y)}


def mouse_click(x: int, y: int, *, button: str = "left", double: bool = False) -> dict:
    if not IS_WINDOWS:
        raise ComputerUseError("unsupported", "Disponível apenas no Windows.")
    btn = (button or "left").lower()
    flags = {
        "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
        "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
        "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
    }.get(btn)
    if not flags:
        raise ComputerUseError("invalid_button", "Botão deve ser left, right ou middle.")
    mouse_move(x, y)
    user32 = ctypes.windll.user32
    clicks = 2 if double else 1
    for _ in range(clicks):
        arr = (_INPUT * 2)()
        arr[0].type = INPUT_MOUSE
        arr[0].u.mi.dwFlags = flags[0]
        arr[1].type = INPUT_MOUSE
        arr[1].u.mi.dwFlags = flags[1]
        user32.SendInput(2, arr, ctypes.sizeof(_INPUT))
    return {"ok": True, "x": int(x), "y": int(y), "button": btn, "double": bool(double)}


def key_press(key: str) -> dict:
    if not IS_WINDOWS:
        raise ComputerUseError("unsupported", "Disponível apenas no Windows.")
    k = (key or "").strip().lower()
    if k in VK_MAP:
        vk = VK_MAP[k]
    elif len(k) == 1 and ("a" <= k <= "z" or "0" <= k <= "9"):
        vk = ord(k.upper())
    else:
        raise ComputerUseError("invalid_key", f"Tecla não suportada: {key}")
    arr = (_INPUT * 2)()
    arr[0].type = INPUT_KEYBOARD
    arr[0].u.ki.wVk = vk
    arr[1].type = INPUT_KEYBOARD
    arr[1].u.ki.wVk = vk
    arr[1].u.ki.dwFlags = KEYEVENTF_KEYUP
    ctypes.windll.user32.SendInput(2, arr, ctypes.sizeof(_INPUT))
    return {"ok": True, "key": k}


def type_text(text: str) -> dict:
    if not IS_WINDOWS:
        raise ComputerUseError("unsupported", "Disponível apenas no Windows.")
    s = (text or "")[:1000]
    user32 = ctypes.windll.user32
    for ch in s:
        code = ord(ch)
        arr = (_INPUT * 2)()
        arr[0].type = INPUT_KEYBOARD
        arr[0].u.ki.wScan = code
        arr[0].u.ki.dwFlags = KEYEVENTF_UNICODE
        arr[1].type = INPUT_KEYBOARD
        arr[1].u.ki.wScan = code
        arr[1].u.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
        user32.SendInput(2, arr, ctypes.sizeof(_INPUT))
    return {"ok": True, "chars": len(s)}
