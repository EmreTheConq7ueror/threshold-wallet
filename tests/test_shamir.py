import itertools
import secrets

import pytest

from thresholdwallet import shamir
from thresholdwallet.shamir import ShamirError, Share


def test_gf256_field_axioms():
    for a in range(1, 256):
        inv = shamir.gf_div(1, a)
        assert shamir.gf_mul(a, inv) == 1
    assert shamir.gf_mul(0x57, 0x83) == 0xC1  # worked example from FIPS-197


@pytest.mark.parametrize("t,n", [(2, 2), (2, 3), (3, 5), (5, 8)])
def test_every_threshold_subset_recovers(t, n):
    secret = secrets.token_bytes(32)
    shares = shamir.split(secret, t, n)
    for combo in itertools.combinations(shares, t):
        assert shamir.combine(combo) == secret


def test_arbitrary_lengths_and_text():
    for secret in (b"\x00", b"\xff" * 64, b"abandon ability able", secrets.token_bytes(1000)):
        assert shamir.combine(shamir.split(secret, 3, 4)[1:]) == secret


def test_encoding_roundtrip_and_tolerant_parsing():
    shares = shamir.split(b"seed", 2, 3)
    for s in shares:
        assert Share.decode(s.encode()) == s
    messy = "  " + shares[0].encode().upper() + "\n"
    assert Share.decode(messy) == shares[0]
    assert shamir.combine([shares[0].encode(), shares[2].encode()]) == b"seed"


def test_fewer_than_threshold_fails():
    shares = shamir.split(b"secret", 3, 5)
    with pytest.raises(ShamirError):
        shamir.combine(shares[:2])


def test_single_share_looks_uniform():
    # With t-1 shares nothing is learned: for a fixed secret, one share of a 2-of-2
    # split is uniformly distributed (statistical sanity check of the randomness).
    seen = {shamir.split(b"\x00", 2, 2)[0].data[0] for _ in range(4000)}
    assert len(seen) > 240  # expected ~256 * (1 - e^-15.6) distinct values


def test_wrong_share_is_detected():
    shares = shamir.split(b"my seed", 3, 5)
    other = shamir.split(b"my seed", 3, 5)
    with pytest.raises(ShamirError):  # mixed splits
        shamir.combine([shares[0], shares[1], other[2]])
    forged = Share(shares[2].threshold, shares[2].index, shares[2].set_id, bytes([shares[2].data[0] ^ 1]) + shares[2].data[1:])
    with pytest.raises(ShamirError):  # same set, altered data
        shamir.combine([shares[0], shares[1], forged])
    with pytest.raises(ShamirError):  # extra share inconsistent with the first t
        shamir.combine([shares[0], shares[1], shares[3], forged])


def test_typo_in_share_string_is_caught():
    enc = shamir.split(b"seed", 2, 3)[0].encode()
    typo = enc[:-3] + ("a" if enc[-3] != "a" else "b") + enc[-2:]
    with pytest.raises(ShamirError):
        Share.decode(typo)
    with pytest.raises(ShamirError):
        Share.decode("not-a-share")


def test_duplicates_rejected():
    shares = shamir.split(b"seed", 2, 3)
    with pytest.raises(ShamirError):
        shamir.combine([shares[0], shares[0]])


def test_parameter_validation():
    with pytest.raises(ShamirError):
        shamir.split(b"", 2, 3)
    with pytest.raises(ShamirError):
        shamir.split(b"x", 1, 3)
    with pytest.raises(ShamirError):
        shamir.split(b"x", 4, 3)
    with pytest.raises(ShamirError):
        shamir.split(b"x", 2, 256)
