import pytest
from py_ecc.bls import G2ProofOfPossession as bls_pop

from thresholdwallet import bls

pytestmark = pytest.mark.slow


@pytest.fixture(scope="module")
def group():
    return bls.trusted_dealer_keygen(3, 5)


def test_threshold_signature_is_a_standard_bls_signature(group):
    shares, pkg = group
    msg = b"withdraw 32 ETH"
    for ids in ([1, 2, 3], [2, 4, 5], [1, 2, 3, 4, 5]):
        partials = [bls.partial_sign(shares[i - 1], msg) for i in ids]
        sig = bls.aggregate(partials, msg, pkg)
        assert bls_pop.Verify(pkg.group_public_key, msg, sig)  # independent verifier entry point
        assert bls.verify(pkg.group_public_key, msg, sig)
    assert not bls.verify(pkg.group_public_key, msg + b"x", sig)


def test_signature_is_unique_regardless_of_signer_subset(group):
    shares, pkg = group
    msg = b"deterministic"
    sig_a = bls.aggregate([bls.partial_sign(shares[i], msg) for i in (0, 1, 2)], msg, pkg)
    sig_b = bls.aggregate([bls.partial_sign(shares[i], msg) for i in (1, 3, 4)], msg, pkg)
    assert sig_a == sig_b
    # and equals what the (never reconstructed) full key would have produced:
    # secret = interpolation of the shares at zero
    from thresholdwallet import polynomial as poly

    secret = poly.interpolate([(s.identifier, s.secret_share) for s in shares[:3]], bls.R)
    assert bls_pop.Sign(secret, msg) == sig_a


def test_too_few_partials(group):
    shares, pkg = group
    partials = [bls.partial_sign(shares[i], b"m") for i in (0, 1)]
    with pytest.raises(bls.BLSError):
        bls.aggregate(partials, b"m", pkg)


def test_bad_partial_is_identified_in_strict_mode(group):
    shares, pkg = group
    msg = b"m"
    partials = [bls.partial_sign(shares[i], msg) for i in (0, 1, 2)]
    # participant 2 signs the wrong message
    forged = bls.PartialSignature(2, bls.partial_sign(shares[1], b"other message").signature)
    assert not bls.verify_partial(forged, msg, pkg)
    assert bls.verify_partial(partials[1], msg, pkg)
    with pytest.raises(bls.InvalidPartialError) as exc:
        bls.aggregate([partials[0], forged, partials[2]], msg, pkg, strict=True)
    assert exc.value.identifier == 2


def test_cheater_is_skipped_when_enough_honest_signers(group):
    shares, pkg = group
    msg = b"m"
    partials = [bls.partial_sign(shares[i], msg) for i in range(4)]
    forged = bls.PartialSignature(2, bls.partial_sign(shares[1], b"other").signature)
    sig = bls.aggregate([partials[0], forged, partials[2], partials[3]], msg, pkg)
    assert bls.verify(pkg.group_public_key, msg, sig)
    with pytest.raises(bls.InvalidPartialError):  # only 2 honest signers, 3 needed
        bls.aggregate([partials[0], forged, partials[2]], msg, pkg)


def test_feldman_vss(group):
    shares, pkg = group
    assert all(bls.verify_key_share(s, pkg.vss_commitments) for s in shares)
    s = shares[0]
    bad = bls.KeyShare(
        s.identifier, s.secret_share + 1, bls._bls.SkToPk(s.secret_share + 1),
        s.group_public_key, s.min_participants, s.max_participants,
    )
    assert not bls.verify_key_share(bad, pkg.vss_commitments)


def test_serialization_roundtrip(group):
    shares, pkg = group
    assert bls.KeyShare.from_dict(shares[0].to_dict()) == shares[0]
    assert bls.PublicKeyPackage.from_dict(pkg.to_dict()) == pkg
    p = bls.partial_sign(shares[0], b"x")
    assert bls.PartialSignature.from_dict(p.to_dict()) == p
    assert str(shares[0].secret_share) not in repr(shares[0])


def test_split_existing_key():
    sk = 0x2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F80
    shares, pkg = bls.trusted_dealer_keygen(2, 3, secret=sk)
    assert pkg.group_public_key == bls_pop.SkToPk(sk)
    sig = bls.aggregate([bls.partial_sign(shares[i], b"hi") for i in (0, 2)], b"hi", pkg)
    assert bls_pop.Verify(bls_pop.SkToPk(sk), b"hi", sig)
