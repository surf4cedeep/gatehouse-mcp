"""Offline Ed25519 license verification in pure Python stdlib (spec 4.12).

The Gatehouse core is 100% free and complete (Apache-2.0). Optional premium
convenience features (approve-and-learn, exportable presets) are unlocked by
an offline Ed25519-signed license key. The private signing key NEVER enters
this repository.
"""
from __future__ import annotations

import base64
import hashlib
import json

# Curve25519 / Ed25519 constants (RFC 8032)
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)


def _ed_add(P1, P2):
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A = ((Y1 - X1) * (Y2 - X2)) % _P
    B = ((Y1 + X1) * (Y2 + X2)) % _P
    C = (2 * _D * T1 * T2) % _P
    D = (2 * Z1 * Z2) % _P
    E, F, G, H = (B - A) % _P, (D - C) % _P, (D + C) % _P, (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)


def _ed_mul(P, e: int):
    Q = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        e >>= 1
    return Q


def _encode_point(P) -> bytes:
    X, Y, Z, _ = P
    zi = pow(Z, _P - 2, _P)
    x, y = (X * zi) % _P, (Y * zi) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode_point(b: bytes):
    if len(b) != 32:
        raise ValueError("bad_point")
    y = int.from_bytes(b, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    if y >= _P:
        raise ValueError("bad_y")
    x = _xrecover(y)
    if (x * x - (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P != 0:
        raise ValueError("not_on_curve")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def ed25519_keypair(seed32: bytes) -> tuple[bytes, bytes]:
    """Derive (private_seed, public_key) from a 32-byte seed (for testing/tooling)."""
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] = (h[31] & 63) | 64
    a = int.from_bytes(h[:32], "little")
    return seed32, _encode_point(_ed_mul(_B, a))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] = (h[31] & 63) | 64
    a = int.from_bytes(h[:32], "little")
    pub = _encode_point(_ed_mul(_B, a))
    r = int.from_bytes(hashlib.sha512(bytes(h[32:]) + msg).digest(), "little") % _L
    R = _encode_point(_ed_mul(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    try:
        A = _decode_point(pub32)
        R = _decode_point(sig64[:32])
    except ValueError:
        return False
    S = int.from_bytes(sig64[32:], "little")
    if S >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig64[:32] + pub32 + msg).digest(), "little") % _L
    lhs = _encode_point(_ed_mul(_B, S))
    rhs = _encode_point(_ed_add(R, _ed_mul(A, k)))
    return lhs == rhs


# Placeholder public key (replaced at release time; private key stays offline)
OFFICIAL_PUBKEY_HEX = "0" * 64


def _b64u_dec(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def verify_license(key_str: str, *, pubkey_bytes: bytes | None = None) -> dict:
    """Verify an offline GHPRO.<payload>.<sig> license key."""
    if not key_str or not key_str.startswith("GHPRO."):
        return {"valid": False, "tier": "free", "features": []}
    parts = key_str.strip().split(".")
    if len(parts) != 3:
        return {"valid": False, "tier": "free", "features": []}
    try:
        payload_b = _b64u_dec(parts[1])
        sig_b = _b64u_dec(parts[2])
        pub = pubkey_bytes if pubkey_bytes is not None else bytes.fromhex(OFFICIAL_PUBKEY_HEX)
        if not ed25519_verify(pub, payload_b, sig_b):
            return {"valid": False, "tier": "free", "features": []}
        data = json.loads(payload_b.decode("utf-8"))
        return {
            "valid": True,
            "tier": str(data.get("tier") or "pro"),
            "holder": str(data.get("holder") or ""),
            "features": list(data.get("features") or ["approve_and_learn", "preset_export"]),
        }
    except Exception:
        return {"valid": False, "tier": "free", "features": []}
