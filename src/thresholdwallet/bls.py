"""Threshold BLS signatures on BLS12-381.

The signing key ``s`` is split with Shamir secret sharing over the BLS12-381
scalar field. Each participant signs with its own share ``s_i`` -- a plain,
single-party BLS signature ``sigma_i = s_i * H(m)`` -- and anyone can combine
``t`` of them with Lagrange coefficients *in the exponent*::

    sigma = sum_i  lambda_i * sigma_i  =  s * H(m)

The result is an ordinary BLS signature under the group public key
``s * G1`` and verifies with any BLS implementation of the
``BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`` ciphersuite (the one used by
Ethereum consensus), via ``py_ecc`` here.

Compared with FROST: signing is **non-interactive** (one round, no nonces to
protect, no coordinator state) and signatures are unique/deterministic.
The price is pairing-based verification, which is slow in pure Python
(~0.3 s per check) and not what most non-BLS chains accept.

Key material:  public key = 48-byte compressed G1 point,
               signature  = 96-byte compressed G2 point.
"""

from __future__ import annotations

import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from py_ecc.bls import G2ProofOfPossession as _bls
from py_ecc.bls.g2_primitives import G1_to_pubkey, G2_to_signature, pubkey_to_G1, signature_to_G2
from py_ecc.optimized_bls12_381 import G1, add, curve_order, multiply

from . import polynomial as poly

R = curve_order


class BLSError(Exception):
    """Base class for threshold-BLS errors."""


class InvalidPartialError(BLSError):
    def __init__(self, identifier: int, message: str = "invalid partial signature"):
        super().__init__(f"participant {identifier}: {message}")
        self.identifier = identifier


def _nonzero_rng(q: int) -> int:
    return secrets.randbelow(q - 1) + 1


def _scalar_from_hex(s: str) -> int:
    b = bytes.fromhex(s)
    v = int.from_bytes(b, "big")
    if len(b) != 32 or not 0 < v < R:
        raise BLSError("scalar out of range")
    return v


def _scalar_hex(v: int) -> str:
    return v.to_bytes(32, "big").hex()


# --- data types --------------------------------------------------------------


@dataclass(frozen=True)
class KeyShare:
    """One participant's secret signing-key share."""

    identifier: int
    secret_share: int = field(repr=False)
    public_share: bytes  # 48-byte G1
    group_public_key: bytes  # 48-byte G1
    min_participants: int
    max_participants: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": "bls12-381-threshold",
            "identifier": self.identifier,
            "secret_share": _scalar_hex(self.secret_share),
            "public_share": self.public_share.hex(),
            "group_public_key": self.group_public_key.hex(),
            "min_participants": self.min_participants,
            "max_participants": self.max_participants,
        }

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> KeyShare:
        try:
            ks = KeyShare(
                int(d["identifier"]),
                _scalar_from_hex(d["secret_share"]),
                bytes.fromhex(d["public_share"]),
                bytes.fromhex(d["group_public_key"]),
                int(d["min_participants"]),
                int(d["max_participants"]),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise BLSError(f"malformed key share: {exc}") from exc
        if _bls.SkToPk(ks.secret_share) != ks.public_share:
            raise BLSError("key share is inconsistent: public share does not match secret share")
        return ks


@dataclass(frozen=True)
class PublicKeyPackage:
    group_public_key: bytes
    public_shares: dict[int, bytes]
    min_participants: int
    vss_commitments: tuple[bytes, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": "bls12-381-threshold",
            "group_public_key": self.group_public_key.hex(),
            "min_participants": self.min_participants,
            "max_participants": len(self.public_shares),
            "public_shares": {str(i): v.hex() for i, v in sorted(self.public_shares.items())},
            "vss_commitments": [c.hex() for c in self.vss_commitments],
        }

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> PublicKeyPackage:
        try:
            return PublicKeyPackage(
                bytes.fromhex(d["group_public_key"]),
                {int(i): bytes.fromhex(v) for i, v in d["public_shares"].items()},
                int(d["min_participants"]),
                tuple(bytes.fromhex(c) for c in d.get("vss_commitments", [])),
            )
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            raise BLSError(f"malformed public key package: {exc}") from exc


@dataclass(frozen=True)
class PartialSignature:
    identifier: int
    signature: bytes  # 96-byte G2

    def to_dict(self) -> dict[str, Any]:
        return {"identifier": self.identifier, "signature": self.signature.hex()}

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> PartialSignature:
        try:
            return PartialSignature(int(d["identifier"]), bytes.fromhex(d["signature"]))
        except (KeyError, ValueError, TypeError) as exc:
            raise BLSError(f"malformed partial signature: {exc}") from exc


# --- key generation ----------------------------------------------------------


def _vss_eval(commitments: Sequence[Any], x: int) -> Any:
    acc = commitments[-1]
    for c in reversed(commitments[:-1]):
        acc = add(multiply(acc, x), c)
    return acc


def verify_key_share(key_share: KeyShare, vss_commitments: Sequence[bytes]) -> bool:
    """Check a share against the dealer's Feldman commitments (G1)."""
    try:
        commits = [pubkey_to_G1(c) for c in vss_commitments]
    except Exception:
        return False
    if len(commits) != key_share.min_participants:
        return False
    expected = G1_to_pubkey(_vss_eval(commits, key_share.identifier))
    return (
        expected == key_share.public_share
        and _bls.SkToPk(key_share.secret_share) == expected
        and vss_commitments[0] == key_share.group_public_key
    )


def trusted_dealer_keygen(
    min_participants: int, max_participants: int, secret: int | None = None
) -> tuple[list[KeyShare], PublicKeyPackage]:
    """Generate a group key (or split ``secret``, an integer in ``[1, r-1]``).

    The dealer momentarily knows the full key; run it offline and wipe it.
    """
    poly.check_params(min_participants, max_participants, R - 1)
    if secret is None:
        secret = _nonzero_rng(R)
    elif not 0 < secret < R:
        raise ValueError("secret must be in [1, r-1]")
    points, coeffs = poly.split(secret, min_participants, max_participants, R, rng=_nonzero_rng)
    commitments = tuple(G1_to_pubkey(multiply(G1, c)) for c in coeffs)
    group_pk = commitments[0]
    shares = [
        KeyShare(i, y, _bls.SkToPk(y), group_pk, min_participants, max_participants) for i, y in points
    ]
    pkg = PublicKeyPackage(
        group_pk, {s.identifier: s.public_share for s in shares}, min_participants, commitments
    )
    return shares, pkg


# --- signing -----------------------------------------------------------------


def partial_sign(key_share: KeyShare, msg: bytes) -> PartialSignature:
    """A participant signs ``msg`` with its share. No interaction needed."""
    return PartialSignature(key_share.identifier, _bls.Sign(key_share.secret_share, msg))


def verify_partial(partial: PartialSignature, msg: bytes, pkg: PublicKeyPackage) -> bool:
    """A partial signature is a normal BLS signature under the signer's public share."""
    pk = pkg.public_shares.get(partial.identifier)
    return pk is not None and bool(_bls.Verify(pk, msg, partial.signature))


def _combine(partials: Sequence[PartialSignature]) -> bytes:
    ids = [p.identifier for p in partials]
    acc = None
    for p in partials:
        lam = poly.lagrange_coefficient(p.identifier, ids, R)
        term = multiply(signature_to_G2(p.signature), lam)
        acc = term if acc is None else add(acc, term)
    return bytes(G2_to_signature(acc))


def aggregate(
    partials: Sequence[PartialSignature],
    msg: bytes,
    pkg: PublicKeyPackage,
    *,
    strict: bool = False,
) -> bytes:
    """Combine partial signatures into one 96-byte BLS signature.

    Optimistic by default: combine ``t`` partials and verify the result with a
    single pairing check. Only if that fails are the partials checked one by
    one, bad ones discarded, and the combination retried -- so a few
    malicious signers cannot block signing while ``t`` honest ones remain.
    With ``strict=True`` every partial is verified first and the first bad one
    raises :class:`InvalidPartialError`.
    """
    t = pkg.min_participants
    by_id: dict[int, PartialSignature] = {}
    for p in partials:
        if p.identifier in by_id:
            raise BLSError(f"duplicate partial signature from participant {p.identifier}")
        if p.identifier not in pkg.public_shares:
            raise BLSError(f"unknown participant {p.identifier}")
        by_id[p.identifier] = p
    if len(by_id) < t:
        raise BLSError(f"need at least {t} partial signatures, got {len(by_id)}")
    ordered = [by_id[i] for i in sorted(by_id)]

    if strict:
        for p in ordered:
            if not verify_partial(p, msg, pkg):
                raise InvalidPartialError(p.identifier)

    try:
        sig = _combine(ordered[:t])
        if _bls.Verify(pkg.group_public_key, msg, sig):
            return sig
    except Exception:
        pass  # malformed encoding in a partial; fall through to per-partial checks

    good, bad = [], []
    for p in ordered:
        (good if verify_partial(p, msg, pkg) else bad).append(p)
    if len(good) < t:
        raise InvalidPartialError(bad[0].identifier if bad else ordered[0].identifier)
    sig = _combine(good[:t])
    if not _bls.Verify(pkg.group_public_key, msg, sig):
        raise BLSError("aggregated signature failed verification")
    return sig


def verify(group_public_key: bytes, msg: bytes, signature: bytes) -> bool:
    """Verify with a plain BLS (POP ciphersuite) verifier."""
    try:
        return bool(_bls.Verify(group_public_key, msg, signature))
    except Exception:
        return False
