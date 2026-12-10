"""Polynomial secret sharing over a prime field Z_q.

This is the algebra shared by the threshold-signature modules: both FROST
(Ed25519 group order) and threshold BLS (BLS12-381 scalar field) share a
secret scalar with a random degree ``t-1`` polynomial and later recombine
values with Lagrange coefficients -- either on plain scalars or "in the
exponent" on group elements.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Sequence


def eval_poly(coeffs: Sequence[int], x: int, q: int) -> int:
    """Evaluate ``coeffs[0] + coeffs[1]*x + ...`` at ``x`` mod ``q`` (Horner)."""
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % q
    return acc


def random_scalar(q: int, rng: Callable[[int], int] = secrets.randbelow) -> int:
    """Uniform scalar in ``[1, q-1]``."""
    return rng(q - 1) + 1


def make_polynomial(
    secret: int, threshold: int, q: int, rng: Callable[[int], int] = secrets.randbelow
) -> list[int]:
    """Random polynomial of degree ``threshold-1`` with constant term ``secret``."""
    if threshold < 1:
        raise ValueError("threshold must be >= 1")
    return [secret % q] + [rng(q) for _ in range(threshold - 1)]


def check_params(threshold: int, shares: int, max_shares: int) -> None:
    if not 2 <= threshold <= shares:
        raise ValueError("need 2 <= threshold <= number of shares")
    if shares > max_shares:
        raise ValueError(f"at most {max_shares} shares are supported")


def split(
    secret: int,
    threshold: int,
    shares: int,
    q: int,
    rng: Callable[[int], int] = secrets.randbelow,
) -> tuple[list[tuple[int, int]], list[int]]:
    """Split ``secret`` into ``shares`` points ``(i, f(i))`` for ``i = 1..shares``.

    Returns ``(points, coefficients)``. The coefficients are returned so that
    callers can derive Feldman commitments; they are as sensitive as the secret
    itself and must be discarded afterwards.
    """
    check_params(threshold, shares, q - 1)
    coeffs = make_polynomial(secret, threshold, q, rng)
    return [(i, eval_poly(coeffs, i, q)) for i in range(1, shares + 1)], coeffs


def _check_xs(xs: Sequence[int], q: int) -> None:
    if len(set(x % q for x in xs)) != len(xs):
        raise ValueError("duplicate share indices")
    if any(x % q == 0 for x in xs):
        raise ValueError("share index 0 is reserved for the secret")


def lagrange_coefficient(i: int, xs: Sequence[int], q: int, at: int = 0) -> int:
    """Lagrange basis polynomial ``L_i(at)`` for the node set ``xs`` mod ``q``."""
    _check_xs(xs, q)
    if i not in xs:
        raise ValueError("index is not part of the participant set")
    num, den = 1, 1
    for j in xs:
        if j == i:
            continue
        num = num * (at - j) % q
        den = den * (i - j) % q
    return num * pow(den, -1, q) % q


def interpolate(points: Sequence[tuple[int, int]], q: int, at: int = 0) -> int:
    """Lagrange-interpolate the polynomial through ``points`` and evaluate at ``at``."""
    xs = [x for x, _ in points]
    return sum(y * lagrange_coefficient(x, xs, q, at) for x, y in points) % q
