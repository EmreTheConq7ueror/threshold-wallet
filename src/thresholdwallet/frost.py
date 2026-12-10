"""FROST(Ed25519, SHA-512) threshold Schnorr signatures -- RFC 9591.

The group signing key is split with Shamir secret sharing (degree ``t-1``
polynomial over the Ed25519 group order). Any ``t`` of the ``n`` participants
can jointly produce a signature that is a **standard Ed25519 signature**
(RFC 8032): it verifies under the ordinary 32-byte Ed25519 public key with any
existing verifier, so wallets/chains need no changes. The full secret key is
never reconstructed during signing.

Contents
--------
* :func:`trusted_dealer_keygen` -- RFC 9591 Appendix C key generation, with
  Feldman VSS commitments so participants can verify their shares.
* :class:`DKGParticipant` -- dealerless key generation (the 2-round Pedersen/
  Feldman DKG from the FROST paper, with proofs of knowledge). Not part of the
  RFC; the PoK hash uses its own domain separator.
* :func:`commit` / :func:`sign` / :func:`aggregate` -- the two-round signing
  protocol, with per-share verification to identify misbehaving signers.

Security notes: nonces are single-use. Signing twice with one nonce pair
leaks the key share, so :class:`SigningNonces` refuses a second use.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from . import ed25519 as ed
from . import polynomial as poly

CONTEXT = b"FROST-ED25519-SHA512-v1"
_Point = ed.Point


class FrostError(Exception):
    """Base class for protocol errors."""


class InvalidShareError(FrostError):
    """A participant sent a share / proof that does not verify."""

    def __init__(self, identifier: int, message: str):
        super().__init__(f"participant {identifier}: {message}")
        self.identifier = identifier


class NonceReuseError(FrostError):
    """Attempt to use a one-time nonce pair a second time."""


# --- ciphersuite (RFC 9591 section 6.1) --------------------------------------


def _h1(m: bytes) -> int:
    return ed.sha512_modL(CONTEXT + b"rho" + m)


def _h2(m: bytes) -> int:
    return ed.sha512_modL(m)  # no domain separator: RFC 8032 compatible


def _h3(m: bytes) -> int:
    return ed.sha512_modL(CONTEXT + b"nonce" + m)


def _h4(m: bytes) -> bytes:
    return hashlib.sha512(CONTEXT + b"msg" + m).digest()


def _h5(m: bytes) -> bytes:
    return hashlib.sha512(CONTEXT + b"com" + m).digest()


def _ser(p: _Point) -> bytes:
    if ed.is_identity(p):
        raise FrostError("refusing to serialize the identity element")
    return ed.point_compress(p)


def _deser(b: bytes) -> _Point:
    try:
        p = ed.point_decompress(b, check_subgroup=True)
    except ed.InvalidPoint as exc:
        raise FrostError(str(exc)) from exc
    if ed.is_identity(p):
        raise FrostError("identity element is not allowed")
    return p


def _scalar_from_hex(s: str) -> int:
    return ed.scalar_from_bytes(bytes.fromhex(s))


def _nonzero_rng(q: int) -> int:
    return secrets.randbelow(q - 1) + 1


# --- data types --------------------------------------------------------------


@dataclass(frozen=True)
class KeyShare:
    """One participant's long-term secret share (the "key package")."""

    identifier: int
    secret_share: int = field(repr=False)
    public_share: bytes
    group_public_key: bytes
    min_participants: int
    max_participants: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": "frost-ed25519-sha512",
            "identifier": self.identifier,
            "secret_share": ed.scalar_to_bytes(self.secret_share).hex(),
            "public_share": self.public_share.hex(),
            "group_public_key": self.group_public_key.hex(),
            "min_participants": self.min_participants,
            "max_participants": self.max_participants,
        }

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> KeyShare:
        try:
            ks = KeyShare(
                identifier=int(d["identifier"]),
                secret_share=_scalar_from_hex(d["secret_share"]),
                public_share=bytes.fromhex(d["public_share"]),
                group_public_key=bytes.fromhex(d["group_public_key"]),
                min_participants=int(d["min_participants"]),
                max_participants=int(d["max_participants"]),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise FrostError(f"malformed key share: {exc}") from exc
        if _ser(ed.base_mul(ks.secret_share)) != ks.public_share:
            raise FrostError("key share is inconsistent: public share does not match secret share")
        return ks


@dataclass(frozen=True)
class PublicKeyPackage:
    """Public data of a group: safe to publish and to give to the coordinator."""

    group_public_key: bytes  # standard 32-byte Ed25519 public key
    public_shares: dict[int, bytes]
    min_participants: int
    vss_commitments: tuple[bytes, ...] = ()  # Feldman commitments; [0] == group key

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": "frost-ed25519-sha512",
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
                group_public_key=bytes.fromhex(d["group_public_key"]),
                public_shares={int(i): bytes.fromhex(v) for i, v in d["public_shares"].items()},
                min_participants=int(d["min_participants"]),
                vss_commitments=tuple(bytes.fromhex(c) for c in d.get("vss_commitments", [])),
            )
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            raise FrostError(f"malformed public key package: {exc}") from exc


@dataclass(frozen=True)
class SigningCommitments:
    """Round-1 public output of a signer: ``(identifier, D_i, E_i)``."""

    identifier: int
    hiding: bytes
    binding: bytes

    def to_dict(self) -> dict[str, Any]:
        return {"identifier": self.identifier, "hiding": self.hiding.hex(), "binding": self.binding.hex()}

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> SigningCommitments:
        try:
            return SigningCommitments(
                int(d["identifier"]), bytes.fromhex(d["hiding"]), bytes.fromhex(d["binding"])
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise FrostError(f"malformed commitments: {exc}") from exc


class SigningNonces:
    """Round-1 secret output of a signer. **Single use.**"""

    def __init__(self, identifier: int, hiding: int, binding: int):
        self.identifier = identifier
        self._hiding = hiding
        self._binding = binding
        self.consumed = False

    def __repr__(self) -> str:
        return f"SigningNonces(identifier={self.identifier}, consumed={self.consumed})"

    def commitments(self) -> SigningCommitments:
        return SigningCommitments(
            self.identifier, _ser(ed.base_mul(self._hiding)), _ser(ed.base_mul(self._binding))
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "hiding_nonce": ed.scalar_to_bytes(self._hiding).hex(),
            "binding_nonce": ed.scalar_to_bytes(self._binding).hex(),
        }

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> SigningNonces:
        try:
            return SigningNonces(
                int(d["identifier"]), _scalar_from_hex(d["hiding_nonce"]), _scalar_from_hex(d["binding_nonce"])
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise FrostError(f"malformed nonces: {exc}") from exc


@dataclass(frozen=True)
class SignatureShare:
    identifier: int
    share: int

    def to_dict(self) -> dict[str, Any]:
        return {"identifier": self.identifier, "share": ed.scalar_to_bytes(self.share).hex()}

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> SignatureShare:
        try:
            return SignatureShare(int(d["identifier"]), _scalar_from_hex(d["share"]))
        except (KeyError, ValueError, TypeError) as exc:
            raise FrostError(f"malformed signature share: {exc}") from exc


# --- Feldman VSS helpers -----------------------------------------------------


def _vss_eval(commitments: Sequence[_Point], x: int) -> _Point:
    """Evaluate ``sum_k x^k * C_k`` (the polynomial "in the exponent") via Horner."""
    acc = ed.IDENTITY
    for c in reversed(commitments):
        acc = ed.point_add(ed.point_mul(x, acc), c)
    return acc


def verify_key_share(key_share: KeyShare, vss_commitments: Sequence[bytes]) -> bool:
    """Check a share against the dealer's Feldman commitments."""
    try:
        commits = [_deser(c) for c in vss_commitments]
    except FrostError:
        return False
    if len(commits) != key_share.min_participants:
        return False
    expected = _vss_eval(commits, key_share.identifier)
    return (
        ed.point_equal(expected, ed.base_mul(key_share.secret_share))
        and _ser(expected) == key_share.public_share
        and _ser(commits[0]) == key_share.group_public_key
    )


# --- key generation ----------------------------------------------------------


def scalar_from_ed25519_seed(seed: bytes) -> int:
    """Secret scalar of an existing Ed25519 wallet key, for importing it.

    ``trusted_dealer_keygen(secret=scalar_from_ed25519_seed(seed))`` yields a
    group whose public key equals ``ed25519.public_key(seed)``, so threshold
    signatures verify under the wallet's existing address.
    """
    a, _ = ed.expand_seed(seed)
    return a % ed.L


def trusted_dealer_keygen(
    min_participants: int, max_participants: int, secret: int | None = None
) -> tuple[list[KeyShare], PublicKeyPackage]:
    """Generate a fresh group key (or split ``secret``) as a trusted dealer.

    The dealer momentarily knows the full key: run this on an air-gapped
    machine and wipe it afterwards, or use :class:`DKGParticipant` to avoid a
    dealer altogether.
    """
    poly.check_params(min_participants, max_participants, ed.L - 1)
    if secret is None:
        secret = _nonzero_rng(ed.L)
    else:
        secret %= ed.L
        if secret == 0:
            raise ValueError("secret must be non-zero modulo the group order")
    points, coeffs = poly.split(secret, min_participants, max_participants, ed.L, rng=_nonzero_rng)
    commitments = tuple(_ser(ed.base_mul(c)) for c in coeffs)
    group_pk = commitments[0]
    shares = [
        KeyShare(i, y, _ser(ed.base_mul(y)), group_pk, min_participants, max_participants)
        for i, y in points
    ]
    pkg = PublicKeyPackage(
        group_pk, {s.identifier: s.public_share for s in shares}, min_participants, commitments
    )
    return shares, pkg


# --- signing: round 1 --------------------------------------------------------


def commit(
    key_share: KeyShare, *, _randomness: tuple[bytes, bytes] | None = None
) -> tuple[SigningNonces, SigningCommitments]:
    """Round 1: sample a fresh nonce pair and its public commitments.

    ``_randomness`` exists only to reproduce the RFC 9591 test vectors.
    """
    h_rand, b_rand = _randomness or (os.urandom(32), os.urandom(32))
    secret_enc = ed.scalar_to_bytes(key_share.secret_share)
    nonces = SigningNonces(key_share.identifier, _h3(h_rand + secret_enc), _h3(b_rand + secret_enc))
    return nonces, nonces.commitments()


# --- signing: shared computations --------------------------------------------


@dataclass
class _Context:
    ids: list[int]
    binding_factors: dict[int, int]
    group_commitment: _Point
    challenge: int
    parsed: dict[int, tuple[_Point, _Point]]  # identifier -> (D_i, E_i)


def _prepare(
    commitments: Sequence[SigningCommitments],
    msg: bytes,
    group_pk: bytes,
    min_participants: int,
    known_ids: Iterable[int],
) -> _Context:
    cl = sorted(commitments, key=lambda c: c.identifier)
    ids = [c.identifier for c in cl]
    if len(set(ids)) != len(ids):
        raise FrostError("duplicate identifiers in commitment list")
    if len(ids) < min_participants:
        raise FrostError(f"need at least {min_participants} signers, got {len(ids)}")
    known = set(known_ids)
    for i in ids:
        if i not in known:
            raise FrostError(f"unknown participant {i}")

    encoded = b"".join(ed.scalar_to_bytes(c.identifier) + c.hiding + c.binding for c in cl)
    prefix = group_pk + _h4(msg) + _h5(encoded)
    bf = {c.identifier: _h1(prefix + ed.scalar_to_bytes(c.identifier)) for c in cl}

    parsed: dict[int, tuple[_Point, _Point]] = {}
    r = ed.IDENTITY
    for c in cl:
        d_pt, e_pt = _deser(c.hiding), _deser(c.binding)
        parsed[c.identifier] = (d_pt, e_pt)
        r = ed.point_add(r, ed.point_add(d_pt, ed.point_mul(bf[c.identifier], e_pt)))
    challenge = _h2(_ser(r) + group_pk + msg)
    return _Context(ids, bf, r, challenge, parsed)


# --- signing: round 2 --------------------------------------------------------


def sign(
    key_share: KeyShare,
    nonces: SigningNonces,
    commitments: Sequence[SigningCommitments],
    msg: bytes,
) -> SignatureShare:
    """Round 2: produce this participant's signature share.

    ``commitments`` is the coordinator's list of all signers' round-1 outputs
    (including this signer's own, which must match ``nonces``).
    """
    if nonces.consumed:
        raise NonceReuseError("these nonces were already used; run round 1 again")
    if nonces.identifier != key_share.identifier:
        raise FrostError("nonces belong to a different participant")
    own = next((c for c in commitments if c.identifier == key_share.identifier), None)
    if own is None:
        raise FrostError("signer is missing from the commitment list")
    if own != nonces.commitments():
        raise FrostError("commitment list contains a different commitment for this signer")

    ctx = _prepare(
        commitments, msg, key_share.group_public_key, key_share.min_participants,
        range(1, key_share.max_participants + 1),
    )
    lam = poly.lagrange_coefficient(key_share.identifier, ctx.ids, ed.L)
    z = (
        nonces._hiding
        + nonces._binding * ctx.binding_factors[key_share.identifier]
        + lam * key_share.secret_share * ctx.challenge
    ) % ed.L
    nonces.consumed = True  # burn the nonces only once a share has been emitted
    nonces._hiding = nonces._binding = 0
    return SignatureShare(key_share.identifier, z)


def _verify_share(ctx: _Context, share: SignatureShare, public_share: bytes) -> bool:
    ident = share.identifier
    if ident not in ctx.parsed or not 0 <= share.share < ed.L:
        return False
    try:
        pk_i = _deser(public_share)
    except FrostError:
        return False
    d_pt, e_pt = ctx.parsed[ident]
    comm_share = ed.point_add(d_pt, ed.point_mul(ctx.binding_factors[ident], e_pt))
    lam = poly.lagrange_coefficient(ident, ctx.ids, ed.L)
    lhs = ed.base_mul(share.share)
    rhs = ed.point_add(comm_share, ed.point_mul(ctx.challenge * lam % ed.L, pk_i))
    return ed.point_equal(lhs, rhs)


def verify_signature_share(
    share: SignatureShare,
    public_share: bytes,
    commitments: Sequence[SigningCommitments],
    msg: bytes,
    pkg: PublicKeyPackage,
) -> bool:
    """Check one signer's share in isolation (coordinator-side)."""
    ctx = _prepare(commitments, msg, pkg.group_public_key, pkg.min_participants, pkg.public_shares)
    return _verify_share(ctx, share, public_share)


def aggregate(
    commitments: Sequence[SigningCommitments],
    msg: bytes,
    shares: Sequence[SignatureShare],
    pkg: PublicKeyPackage,
    *,
    verify_shares: bool = True,
) -> bytes:
    """Combine signature shares into a 64-byte Ed25519 signature.

    With ``verify_shares`` (default) every share is checked, and the first bad
    one raises :class:`InvalidShareError` naming the culprit.
    """
    ctx = _prepare(commitments, msg, pkg.group_public_key, pkg.min_participants, pkg.public_shares)
    by_id = {s.identifier: s for s in shares}
    if len(by_id) != len(shares):
        raise FrostError("duplicate signature shares")
    if sorted(by_id) != ctx.ids:
        raise FrostError("signature shares do not match the commitment list")
    if verify_shares:
        for i in ctx.ids:
            if not _verify_share(ctx, by_id[i], pkg.public_shares[i]):
                raise InvalidShareError(i, "invalid signature share")
    z = sum(s.share for s in shares) % ed.L
    sig = _ser(ctx.group_commitment) + ed.scalar_to_bytes(z)
    if not ed.verify(pkg.group_public_key, msg, sig):
        raise FrostError("aggregated signature failed verification")
    return sig


def verify(group_public_key: bytes, msg: bytes, signature: bytes) -> bool:
    """Verify with plain RFC 8032 Ed25519 -- nothing FROST-specific is needed."""
    return ed.verify(group_public_key, msg, signature)


# --- dealerless key generation (DKG) -----------------------------------------


@dataclass(frozen=True)
class DKGRound1:
    """Broadcast of a DKG participant: Feldman commitments + proof of knowledge."""

    identifier: int
    commitments: tuple[bytes, ...]
    proof_r: bytes
    proof_mu: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "commitments": [c.hex() for c in self.commitments],
            "proof_r": self.proof_r.hex(),
            "proof_mu": ed.scalar_to_bytes(self.proof_mu).hex(),
        }

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> DKGRound1:
        try:
            return DKGRound1(
                int(d["identifier"]),
                tuple(bytes.fromhex(c) for c in d["commitments"]),
                bytes.fromhex(d["proof_r"]),
                _scalar_from_hex(d["proof_mu"]),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise FrostError(f"malformed DKG package: {exc}") from exc


def _dkg_challenge(identifier: int, phi0: bytes, big_r: bytes) -> int:
    return ed.sha512_modL(CONTEXT + b"dkg" + ed.scalar_to_bytes(identifier) + phi0 + big_r)


class DKGParticipant:
    """One party of the dealerless key generation.

    Protocol (all ``n`` parties run it)::

        pkg   = me.round1()                     # broadcast to everyone
        sends = me.round2(all_round1_packages)  # {recipient: share}: send privately
        key_share, public = me.finalize(shares_received_from_others)

    Requirements: an authenticated broadcast channel for round 1 and
    authenticated + encrypted point-to-point channels for round 2. Cheaters are
    detected (:class:`InvalidShareError`) but there is no complaint/blame phase.
    """

    def __init__(self, identifier: int, min_participants: int, max_participants: int):
        poly.check_params(min_participants, max_participants, ed.L - 1)
        if not 1 <= identifier <= max_participants:
            raise ValueError("identifier out of range")
        self.identifier = identifier
        self.t = min_participants
        self.n = max_participants
        self._coeffs: list[int] | None = None
        self._round1: dict[int, DKGRound1] = {}
        self._own_share: int | None = None

    def round1(self) -> DKGRound1:
        self._coeffs = poly.make_polynomial(_nonzero_rng(ed.L), self.t, ed.L, rng=_nonzero_rng)
        commitments = tuple(_ser(ed.base_mul(c)) for c in self._coeffs)
        k = _nonzero_rng(ed.L)
        big_r = _ser(ed.base_mul(k))
        c = _dkg_challenge(self.identifier, commitments[0], big_r)
        mu = (k + self._coeffs[0] * c) % ed.L
        pkg = DKGRound1(self.identifier, commitments, big_r, mu)
        self._round1[self.identifier] = pkg
        return pkg

    def _check_round1(self, pkg: DKGRound1) -> None:
        if len(pkg.commitments) != self.t:
            raise InvalidShareError(pkg.identifier, f"expected {self.t} commitments")
        phi0 = _deser(pkg.commitments[0])
        for c in pkg.commitments:
            _deser(c)
        big_r = _deser(pkg.proof_r)
        if not 0 <= pkg.proof_mu < ed.L:
            raise InvalidShareError(pkg.identifier, "proof scalar out of range")
        c = _dkg_challenge(pkg.identifier, pkg.commitments[0], pkg.proof_r)
        # R == mu*G - c*phi_0
        rhs = ed.point_add(ed.base_mul(pkg.proof_mu), ed.point_neg(ed.point_mul(c, phi0)))
        if not ed.point_equal(big_r, rhs):
            raise InvalidShareError(pkg.identifier, "invalid proof of knowledge")

    def round2(self, packages: Iterable[DKGRound1]) -> dict[int, int]:
        """Verify everyone's round-1 broadcast and compute the shares to send out."""
        if self._coeffs is None:
            raise FrostError("call round1() first")
        for pkg in packages:
            if pkg.identifier == self.identifier:
                if pkg != self._round1[self.identifier]:
                    raise FrostError("own round-1 package was altered")
                continue
            if not 1 <= pkg.identifier <= self.n:
                raise FrostError(f"unknown participant {pkg.identifier}")
            try:
                self._check_round1(pkg)
            except InvalidShareError:
                raise
            except FrostError as exc:
                raise InvalidShareError(pkg.identifier, str(exc)) from exc
            self._round1[pkg.identifier] = pkg
        if sorted(self._round1) != list(range(1, self.n + 1)):
            raise FrostError("need a round-1 package from every participant")
        self._own_share = poly.eval_poly(self._coeffs, self.identifier, ed.L)
        return {
            j: poly.eval_poly(self._coeffs, j, ed.L)
            for j in range(1, self.n + 1)
            if j != self.identifier
        }

    def finalize(self, received: Mapping[int, int]) -> tuple[KeyShare, PublicKeyPackage]:
        """Verify the shares received from the others and derive the key material."""
        if self._own_share is None:
            raise FrostError("call round2() first")
        others = [j for j in range(1, self.n + 1) if j != self.identifier]
        if sorted(received) != others:
            raise FrostError("need exactly one share from every other participant")
        total = self._own_share
        for j in others:
            share = received[j]
            commits = [_deser(c) for c in self._round1[j].commitments]
            if not 0 <= share < ed.L or not ed.point_equal(
                ed.base_mul(share), _vss_eval(commits, self.identifier)
            ):
                raise InvalidShareError(j, "share does not match its Feldman commitments")
            total = (total + share) % ed.L
        if total == 0:
            raise FrostError("derived a zero secret share")

        group_commits: list[_Point] = []
        for k in range(self.t):
            acc = ed.IDENTITY
            for pkg in self._round1.values():
                acc = ed.point_add(acc, _deser(pkg.commitments[k]))
            group_commits.append(acc)
        public_shares = {j: _ser(_vss_eval(group_commits, j)) for j in range(1, self.n + 1)}
        group_pk = _ser(group_commits[0])
        if public_shares[self.identifier] != _ser(ed.base_mul(total)):
            raise FrostError("derived share does not match the group's public share")
        key_share = KeyShare(
            self.identifier, total, public_shares[self.identifier], group_pk, self.t, self.n
        )
        pkg = PublicKeyPackage(
            group_pk, public_shares, self.t, tuple(_ser(c) for c in group_commits)
        )
        self._coeffs = None  # drop the secret polynomial
        self._own_share = None
        return key_share, pkg
