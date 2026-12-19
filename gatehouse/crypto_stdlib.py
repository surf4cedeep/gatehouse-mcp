"""Pure Python stdlib cryptography for Gatehouse (zero external dependencies).

Provides:
- Ed25519 (RFC 8032): ed25519_public_from_seed, ed25519_sign, ed25519_verify
  Used by the signed updater (public key embedded in app; private key never shipped).
- ChaCha20-Poly1305 AEAD (RFC 8439) + PBKDF2-HMAC-SHA256:
  encrypt_secret_blob / decrypt_secret_blob
  Used to encrypt keys & OAuth tokens in backups only when the owner supplies a password.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import struct

# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_recover_x(_BY, 0)
assert _BX is not None
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = _NEUTRAL
    while s > 0:
        if s & 1:
            q = _point_add(q, pt)
        pt = _point_add(pt, pt)
        s >>= 1
    return q


def _point_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xn = (x * zi) % _P
    yn = (y * zi) % _P
    b = bytearray(yn.to_bytes(32, "little"))
    if xn & 1:
        b[31] |= 0x80
    return bytes(b)


def _point_decode(enc: bytes) -> tuple[int, int, int, int] | None:
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    sign = (enc[31] >> 7) & 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _point_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def ed25519_public_key_is_valid(public_key: bytes) -> bool:
    """True only for a canonical point in the prime-order subgroup (L·P = O, P not small-order)."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        return False
    y = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    if y >= _P:
        return False  # non-canonical encoding
    pt = _point_decode(bytes(public_key))
    if pt is None:
        return False
    if _small_order(pt):
        return False  # weak key
    return _point_eq(_point_mul(_L, pt), _NEUTRAL)


def _clamp_scalar(h32: bytes) -> int:
    b = bytearray(h32)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def ed25519_public_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    return _point_encode(_point_mul(a, _B))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _point_encode(_point_mul(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    R = _point_encode(_point_mul(r, _B))
    k = int.from_bytes(hashlib.sha512(R + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return R + s.to_bytes(32, "little")


def _small_order(pt: tuple[int, int, int, int]) -> bool:
    return _point_eq(_point_mul(8, pt), _NEUTRAL)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strict check, the same answer as `verify_strict` in the Rust shell: besides the
    equation, a small-order key (A) or R is refused, because with it one signature can be
    made to fit many messages."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    A = _point_decode(public_key)
    R = _point_decode(signature[:32])
    if A is None or R is None or _small_order(A) or _small_order(R):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    lhs = _point_mul(s, _B)
    rhs = _point_add(R, _point_mul(k, A))
    return _point_eq(lhs, rhs)


# ---------------------------------------------------------------------------
# ChaCha20-Poly1305 AEAD (RFC 8439) + PBKDF2-HMAC-SHA256
# ---------------------------------------------------------------------------
def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    st = list(struct.unpack("<4I8II3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    w = list(st)
    for _ in range(10):
        for a, b, c, d in (
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 7)
    return struct.pack("<16I", *((w[i] + st[i]) & 0xFFFFFFFF for i in range(16)))


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    mv = memoryview(data)
    pos = 0
    blk = counter
    while pos < len(data):
        ks = _chacha20_block(key, blk, nonce)
        n = min(64, len(data) - pos)
        for i in range(n):
            out[pos + i] = mv[pos + i] ^ ks[i]
        pos += n
        blk = (blk + 1) & 0xFFFFFFFF
    return bytes(out)


def _poly1305_mac(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i : i + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(n: int) -> bytes:
    rem = n % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def chacha20_poly1305_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20-Poly1305 requires 32-byte key and 12-byte nonce")
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(len(aad)) + ct + _pad16(len(ct)) + struct.pack("<QQ", len(aad), len(ct))
    tag = _poly1305_mac(otk, mac_data)
    return ct, tag


def chacha20_poly1305_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    if len(key) != 32 or len(nonce) != 12 or len(tag) != 16:
        raise ValueError("Invalid AEAD parameters")
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(len(aad)) + ciphertext + _pad16(len(ciphertext)) + struct.pack("<QQ", len(aad), len(ciphertext))
    expected = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("authentication_failed")
    return _chacha20_xor(key, 1, nonce, ciphertext)


PBKDF2_ITERATIONS = 200_000
PBKDF2_MIN_NEW = 200_000   # nothing is written below this
PBKDF2_MIN_READ = 10_000   # a backup made by an older version still opens
PBKDF2_MAX_READ = 2_000_000


def encrypt_secret_blob(plaintext: bytes, password: str, aad: bytes = b"gatehouse-backup-v2",
                        *, iterations: int = PBKDF2_ITERATIONS) -> dict:
    if not password:
        raise ValueError("password_required")
    if iterations < PBKDF2_MIN_NEW:
        raise ValueError("kdf_iterations_too_low")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    ct, tag = chacha20_poly1305_encrypt(key, nonce, plaintext, aad=aad)
    return {
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": iterations,
        "cipher": "chacha20-poly1305",
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "tag_hex": tag.hex(),
        "ciphertext_hex": ct.hex(),
    }


def decrypt_secret_blob(blob: dict, password: str, aad: bytes = b"gatehouse-backup-v2") -> bytes:
    if not password:
        raise ValueError("password_required")
    try:
        iters = int(blob["iterations"])
        salt = bytes.fromhex(blob["salt_hex"])
        nonce = bytes.fromhex(blob["nonce_hex"])
        tag = bytes.fromhex(blob["tag_hex"])
        ct = bytes.fromhex(blob["ciphertext_hex"])
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("corrupted_secret_blob") from exc
    if not PBKDF2_MIN_READ <= iters <= PBKDF2_MAX_READ:
        raise ValueError("invalid_kdf_iterations")
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=32)
    return chacha20_poly1305_decrypt(key, nonce, ct, tag, aad=aad)
