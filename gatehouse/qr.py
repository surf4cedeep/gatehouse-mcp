"""QR Code encoder (ISO/IEC 18004) in pure Python: byte mode, correction level M, versions
1 to 20 (up to 666 bytes), far more than the panel address ever needs."""
from __future__ import annotations

MAX_VERSION = 20
QUIET = 4  # light modules around the symbol; scanners need them
# Level M, index = version: error-correction codewords per block, and number of blocks.
_EC_PER_BLOCK = (0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26)
_BLOCKS = (0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16)
_LEVEL_M = 0b00

MASKS = (
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: r * c % 2 + r * c % 3 == 0,
    lambda r, c: (r * c % 2 + r * c % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + r * c % 3) % 2 == 0,
)


class QRTooLong(ValueError):
    pass


# ------------------------------------------------------------------ Reed-Solomon, GF(256)
_EXP, _LOG = [0] * 512, [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _EXP[_i + 255] = _x
    _LOG[_x] = _i
    _x = (_x << 1) ^ (0x11D if _x & 0x80 else 0)


def _mul(a: int, b: int) -> int:
    return _EXP[_LOG[a] + _LOG[b]] if a and b else 0


def ec_codewords(data: list[int], count: int) -> list[int]:
    """Remainder of the data polynomial divided by the generator of that degree."""
    gen = [1]
    for i in range(count):
        gen = [a ^ _mul(b, _EXP[i]) for a, b in zip(gen + [0], [0] + gen)]
    rem = [0] * count
    for byte in data:
        lead = byte ^ rem[0]
        rem = [r ^ _mul(g, lead) for r, g in zip(rem[1:] + [0], gen[1:])]
    return rem


# ------------------------------------------------------------------ symbol geometry
def alignment_centers(version: int) -> list[int]:
    if version == 1:
        return []
    n = version // 7 + 2
    last = version * 4 + 10
    step = (version * 4 + n * 2 + 1) // (n * 2 - 2) * 2
    return [6] + [last - step * i for i in range(n - 1)][::-1]


def raw_codewords(version: int) -> int:
    """Codewords (data + correction) that fit in the symbol."""
    bits = (16 * version + 128) * version + 64
    if version >= 2:
        n = version // 7 + 2
        bits -= (25 * n - 10) * n - 55
        if version >= 7:
            bits -= 36
    return bits // 8


def data_codewords(version: int) -> int:
    return raw_codewords(version) - _EC_PER_BLOCK[version] * _BLOCKS[version]


def format_bits(mask: int) -> int:
    data = _LEVEL_M << 3 | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return (data << 10 | rem) ^ 0x5412


def version_bits(version: int) -> int:
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return version << 12 | rem


# ------------------------------------------------------------------ encoding
def _codewords(payload: bytes, version: int) -> list[int]:
    """Mode, length, bytes and padding; then split in blocks, corrected and interleaved."""
    len_bits = 8 if version < 10 else 16
    bits = f"0100{len(payload):0{len_bits}b}" + "".join(f"{b:08b}" for b in payload)
    room = data_codewords(version) * 8
    bits += "0" * min(4, room - len(bits))
    bits += "0" * (-len(bits) % 8)
    data = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    data += [0xEC if i % 2 == 0 else 0x11 for i in range(room // 8 - len(data))]

    blocks, ec = _BLOCKS[version], _EC_PER_BLOCK[version]
    short, extra = divmod(len(data), blocks)
    parts, at = [], 0
    for i in range(blocks):
        size = short + (i >= blocks - extra)
        parts.append(data[at:at + size])
        at += size
    checks = [ec_codewords(p, ec) for p in parts]
    out = [p[i] for i in range(short + 1) for p in parts if i < len(p)]
    return out + [c[i] for i in range(ec) for c in checks]


def _function_modules(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    size = version * 4 + 17
    dark = [[False] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def put(r: int, c: int, on: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            dark[r][c], fixed[r][c] = on, True
    for i in range(size):  # timing
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for r0, c0 in ((3, 3), (3, size - 4), (size - 4, 3)):  # finders with their light border
        for dr in range(-4, 5):
            for dc in range(-4, 5):
                put(r0 + dr, c0 + dc, max(abs(dr), abs(dc)) not in (2, 4))
    centers = alignment_centers(version)
    for r0 in centers:
        for c0 in centers:
            if (r0, c0) not in ((6, 6), (6, size - 7), (size - 7, 6)):
                for dr in range(-2, 3):
                    for dc in range(-2, 3):
                        put(r0 + dr, c0 + dc, max(abs(dr), abs(dc)) != 1)
    _put_format(put, size, 0)
    if version >= 7:
        v = version_bits(version)
        for i in range(18):
            a, b = size - 11 + i % 3, i // 3
            put(a, b, bool(v >> i & 1))
            put(b, a, bool(v >> i & 1))
    return dark, fixed


def _put_format(put, size: int, mask: int) -> None:
    f = [bool(format_bits(mask) >> i & 1) for i in range(15)]
    for i in range(6):
        put(i, 8, f[i])
    put(7, 8, f[6])
    put(8, 8, f[7])
    put(8, 7, f[8])
    for i in range(9, 15):
        put(8, 14 - i, f[i])
    for i in range(8):
        put(8, size - 1 - i, f[i])
    for i in range(8, 15):
        put(size - 15 + i, 8, f[i])
    put(size - 8, 8, True)  # always dark


def data_path(size: int, fixed: list[list[bool]]):
    """Positions of the data bits: two columns at a time, right to left, up and down."""
    for right in (c if c > 6 else c - 1 for c in range(size - 1, 0, -2)):
        up = (right + 1) & 2 == 0 if right > 6 else (right + 2) & 2 == 0
        for k in range(size):
            r = size - 1 - k if up else k
            for c in (right, right - 1):
                if not fixed[r][c]:
                    yield r, c


def _penalty(m: list[list[bool]]) -> int:
    size, score = len(m), 0
    for lines in (m, list(zip(*m))):
        for line in lines:
            s = "".join("1" if v else "0" for v in line)
            run = 1
            for a, b in zip(s, s[1:] + "x"):
                if a == b:
                    run += 1
                else:
                    score += run - 2 if run >= 5 else 0
                    run = 1
            for pat in ("10111010000", "00001011101"):
                score += 40 * sum(s.startswith(pat, i) for i in range(size - 10))
    for r in range(size - 1):
        for c in range(size - 1):
            score += 3 * (m[r][c] == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1])
    dark = sum(map(sum, m))
    return score + 10 * (abs(dark * 20 - size * size * 10) // (size * size))


def matrix(text: str) -> list[list[bool]]:
    """Dark modules of the smallest symbol that holds the text (UTF-8)."""
    payload = text.encode("utf-8")
    for version in range(1, MAX_VERSION + 1):
        if 4 + (8 if version < 10 else 16) + 8 * len(payload) <= data_codewords(version) * 8:
            break
    else:
        raise QRTooLong(f"{len(payload)} bytes")
    dark, fixed = _function_modules(version)
    size = len(dark)
    stream = "".join(f"{b:08b}" for b in _codewords(payload, version))
    for i, (r, c) in enumerate(data_path(size, fixed)):
        dark[r][c] = i < len(stream) and stream[i] == "1"
    best = None
    for mask, flip in enumerate(MASKS):
        m = [[v ^ (not fixed[r][c] and flip(r, c)) for c, v in enumerate(row)] for r, row in enumerate(dark)]

        def put(r: int, c: int, on: bool, m=m) -> None:
            m[r][c] = on
        _put_format(put, size, mask)
        score = _penalty(m)
        if best is None or score < best[0]:
            best = (score, m)
    return best[1]


def svg(text: str) -> str:
    m = matrix(text)
    side = len(m) + 2 * QUIET
    path = "".join(f"M{c + QUIET} {r + QUIET}h1v1h-1z" for r, row in enumerate(m) for c, v in enumerate(row) if v)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {side} {side}" shape-rendering="crispEdges">'
            f'<rect width="{side}" height="{side}" fill="#ffffff"/><path fill="#070708" d="{path}"/></svg>')
