"""Shamir's Secret Sharing over GF(2^8) for arbitrary byte strings.

Use this to back up a wallet seed / mnemonic entropy / any raw secret as
``n`` shares, any ``t`` of which recover it while ``t-1`` reveal nothing
(information-theoretic secrecy).

Design notes
------------
* Every secret byte is shared independently with its own random polynomial
  of degree ``t-1`` over GF(2^8) (AES field, polynomial 0x11B).
* Plain Shamir has no integrity: wrong/mixed/too-few shares silently
  produce garbage. To make failures loud, a 4-byte tag of the secret is
  appended *before* splitting, so it is shared like the rest of the data
  (it leaks nothing to holders of fewer than ``t`` shares).
* Shares carry a random ``set_id`` so shares of different splits are never
  mixed, plus a CRC-style checksum to catch typos in hand-copied shares.
* Extra shares beyond the threshold are cross-checked for consistency.

This implementation is pure Python and is **not constant-time**.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

VERSION = 1
PREFIX = "tws1-"
MAX_SHARES = 255
_TAG_LEN = 4
_CHECKSUM_LEN = 4
_HEADER_LEN = 7  # version, threshold, index, set_id[4]
_TAG_DOMAIN = b"thresholdwallet/shamir/v1/tag"


class ShamirError(ValueError):
    """Raised for malformed, inconsistent or insufficient shares."""


# --- GF(2^8) arithmetic ------------------------------------------------------

_EXP = [0] * 510
_LOG = [0] * 256


def _build_tables() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x2 = x << 1  # multiply by the generator 3 = x + 1
        if x2 & 0x100:
            x2 ^= 0x11B
        x = x2 ^ x
    for i in range(255, 510):
        _EXP[i] = _EXP[i - 255]


_build_tables()


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("division by zero in GF(256)")
    if a == 0:
        return 0
    return _EXP[_LOG[a] - _LOG[b] + 255]


# --- share container ---------------------------------------------------------


@dataclass(frozen=True)
class Share:
    threshold: int
    index: int  # x-coordinate, 1..255
    set_id: bytes  # 4 random bytes shared by all shares of one split
    data: bytes  # y-coordinates (secret || tag, evaluated at ``index``)

    def encode(self) -> str:
        header = bytes([VERSION, self.threshold, self.index]) + self.set_id
        body = header + self.data
        checksum = hashlib.sha256(body).digest()[:_CHECKSUM_LEN]
        return PREFIX + base64.b32encode(body + checksum).decode().lower().rstrip("=")

    @staticmethod
    def decode(text: str) -> Share:
        cleaned = "".join(text.split()).lower()
        if not cleaned.startswith(PREFIX):
            raise ShamirError("not a thresholdwallet Shamir share (bad prefix)")
        payload = cleaned[len(PREFIX):].upper()
        payload += "=" * (-len(payload) % 8)
        try:
            raw = base64.b32decode(payload)
        except ValueError as exc:
            raise ShamirError("share is not valid base32") from exc
        if len(raw) < _HEADER_LEN + 1 + _CHECKSUM_LEN:
            raise ShamirError("share is too short")
        body, checksum = raw[:-_CHECKSUM_LEN], raw[-_CHECKSUM_LEN:]
        if not hmac.compare_digest(hashlib.sha256(body).digest()[:_CHECKSUM_LEN], checksum):
            raise ShamirError("share checksum mismatch (typo or corruption?)")
        version, threshold, index = body[0], body[1], body[2]
        if version != VERSION:
            raise ShamirError(f"unsupported share version {version}")
        if threshold < 2 or index == 0:
            raise ShamirError("invalid share header")
        data = body[_HEADER_LEN:]
        if len(data) <= _TAG_LEN:
            raise ShamirError("share carries no secret data")
        return Share(threshold, index, body[3:_HEADER_LEN], data)


# --- split / combine ---------------------------------------------------------


def _tag(secret: bytes) -> bytes:
    return hashlib.sha256(_TAG_DOMAIN + secret).digest()[:_TAG_LEN]


def split(secret: bytes, threshold: int, shares: int) -> list[Share]:
    """Split ``secret`` into ``shares`` shares; any ``threshold`` recover it."""
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        raise ShamirError("secret must be non-empty bytes")
    if not 2 <= threshold <= shares:
        raise ShamirError("need 2 <= threshold <= shares")
    if shares > MAX_SHARES:
        raise ShamirError(f"at most {MAX_SHARES} shares are supported")

    payload = bytes(secret) + _tag(bytes(secret))
    length = len(payload)
    # coefficient vectors: payload is the constant term, the rest are random
    coeffs = [payload] + [secrets.token_bytes(length) for _ in range(threshold - 1)]
    set_id = secrets.token_bytes(4)

    out = []
    for x in range(1, shares + 1):
        mul_x = [gf_mul(b, x) for b in range(256)]
        y = bytearray(coeffs[-1])
        for coeff in reversed(coeffs[:-1]):  # Horner, per byte position
            y = bytearray(mul_x[yb] ^ cb for yb, cb in zip(y, coeff, strict=True))
        out.append(Share(threshold, x, set_id, bytes(y)))
    return out


def _interpolate(points: Sequence[tuple[int, bytes]], at: int) -> bytes:
    """Lagrange interpolation in GF(256); every byte position is independent."""
    length = len(points[0][1])
    result = bytearray(length)
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = gf_mul(num, at ^ xj)
            den = gf_mul(den, xi ^ xj)
        basis = gf_div(num, den)
        for k in range(length):
            result[k] ^= gf_mul(yi[k], basis)
    return bytes(result)


def combine(shares: Iterable[Share | str]) -> bytes:
    """Recover the secret from at least ``threshold`` shares.

    Accepts :class:`Share` objects or their encoded string form. Raises
    :class:`ShamirError` if the shares are mixed, duplicated, insufficient or
    inconsistent (e.g. one of them was altered).
    """
    parsed = [s if isinstance(s, Share) else Share.decode(s) for s in shares]
    if not parsed:
        raise ShamirError("no shares given")
    first = parsed[0]
    for s in parsed:
        if s.set_id != first.set_id or s.threshold != first.threshold:
            raise ShamirError("shares belong to different splits")
        if len(s.data) != len(first.data):
            raise ShamirError("shares have different lengths")
    if len({s.index for s in parsed}) != len(parsed):
        raise ShamirError("duplicate share indices")
    if len(parsed) < first.threshold:
        raise ShamirError(f"need {first.threshold} shares, got {len(parsed)}")

    parsed.sort(key=lambda s: s.index)
    base = [(s.index, s.data) for s in parsed[: first.threshold]]
    for s in parsed[first.threshold:]:  # extra shares must lie on the same polynomial
        if _interpolate(base, s.index) != s.data:
            raise ShamirError(f"share #{s.index} is inconsistent with the others")

    payload = _interpolate(base, 0)
    secret, tag = payload[:-_TAG_LEN], payload[-_TAG_LEN:]
    if not hmac.compare_digest(tag, _tag(secret)):
        raise ShamirError("integrity check failed (wrong or corrupted shares)")
    return secret
