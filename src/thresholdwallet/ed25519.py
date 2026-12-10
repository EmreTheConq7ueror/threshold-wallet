"""edwards25519 group arithmetic and RFC 8032 Ed25519 (pure Python).

This is the group backend for :mod:`thresholdwallet.frost`. A plain Ed25519
implementation is included as well so that threshold signatures can be
checked against single-signer ones, and so that an existing Ed25519 wallet
key can be imported into a threshold setup.

Pure Python and **not constant-time**: fine for protocol logic, tests and
offline key ceremonies, not for hostile-timing environments.
"""

from __future__ import annotations

import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493  # prime order of the base-point subgroup
D = (-121665 * pow(121666, -1, P)) % P
_SQRT_M1 = pow(2, (P - 1) // 4, P)

# extended homogeneous coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, xy = T/Z
Point = tuple[int, int, int, int]
IDENTITY: Point = (0, 1, 1, 0)


class InvalidPoint(ValueError):
    pass


def point_add(p1: Point, p2: Point) -> Point:
    """Unified, complete addition (also valid for doubling), RFC 8032 section 5.1.4."""
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % P
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % P
    c = 2 * p1[3] * p2[3] * D % P
    d = 2 * p1[2] * p2[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_neg(p: Point) -> Point:
    return ((-p[0]) % P, p[1], p[2], (-p[3]) % P)


def point_mul(s: int, p: Point) -> Point:
    """Scalar multiplication by a non-negative integer (not reduced mod L)."""
    if s < 0:
        return point_neg(point_mul(-s, p))
    q = IDENTITY
    while s:
        if s & 1:
            q = point_add(q, p)
        p = point_add(p, p)
        s >>= 1
    return q


def point_equal(p1: Point, p2: Point) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % P == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % P == 0


def is_identity(p: Point) -> bool:
    return point_equal(p, IDENTITY)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * _SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_G_Y = 4 * pow(5, -1, P) % P
_G_X = _recover_x(_G_Y, 0)
assert _G_X is not None
G: Point = (_G_X, _G_Y, 1, _G_X * _G_Y % P)


def point_compress(p: Point) -> bytes:
    zinv = pow(p[2], -1, P)
    x, y = p[0] * zinv % P, p[1] * zinv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def point_decompress(s: bytes, *, check_subgroup: bool = True) -> Point:
    """Decode a 32-byte point; reject non-canonical and (optionally) non-prime-order points."""
    if len(s) != 32:
        raise InvalidPoint("point encoding must be 32 bytes")
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        raise InvalidPoint("not a valid edwards25519 point")
    pt = (x, y, 1, x * y % P)
    if check_subgroup and not is_identity(point_mul(L, pt)):
        raise InvalidPoint("point is not in the prime-order subgroup")
    return pt


def base_mul(s: int) -> Point:
    return point_mul(s % L, G)


# --- scalars -----------------------------------------------------------------


def scalar_to_bytes(s: int) -> bytes:
    return (s % L).to_bytes(32, "little")


def scalar_from_bytes(b: bytes) -> int:
    """Strict: must be canonical (< L)."""
    if len(b) != 32:
        raise ValueError("scalar encoding must be 32 bytes")
    s = int.from_bytes(b, "little")
    if s >= L:
        raise ValueError("non-canonical scalar")
    return s


def sha512_modL(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % L


# --- RFC 8032 Ed25519 --------------------------------------------------------


def expand_seed(seed: bytes) -> tuple[int, bytes]:
    """Return the clamped secret scalar ``a`` and the nonce prefix of a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    a, _ = expand_seed(seed)
    return point_compress(base_mul(a))


def sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = expand_seed(seed)
    pub = point_compress(base_mul(a))
    r = sha512_modL(prefix + msg)
    big_r = point_compress(base_mul(r))
    k = sha512_modL(big_r + pub + msg)
    s = (r + k * a) % L
    return big_r + s.to_bytes(32, "little")


def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """RFC 8032 verification (strict: canonical S, valid R and A encodings)."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    try:
        a_pt = point_decompress(pub, check_subgroup=False)
        r_pt = point_decompress(sig[:32], check_subgroup=False)
    except InvalidPoint:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    k = sha512_modL(sig[:32] + pub + msg)
    lhs = point_mul(8 * s, G)
    rhs = point_add(point_mul(8, r_pt), point_mul(8 * k, a_pt))
    return point_equal(lhs, rhs)
