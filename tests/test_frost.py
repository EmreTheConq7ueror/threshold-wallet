import pytest

from thresholdwallet import ed25519 as ed
from thresholdwallet import frost

# --- RFC 9591 Appendix E.1: FROST(Ed25519, SHA-512) test vector ---------------

RFC_GROUP_PK = "15d21ccd7ee42959562fc8aa63224c8851fb3ec85a3faf66040d380fb9738673"
RFC_MSG = bytes.fromhex("74657374")
RFC_SHARES = {
    1: "929dcc590407aae7d388761cddb0c0db6f5627aea8e217f4a033f2ec83d93509",
    2: "a91e66e012e4364ac9aaa405fcafd370402d9859f7b6685c07eed76bf409e80d",
    3: "d3cb090a075eb154e82fdb4b3cb507f110040905468bb9c46da8bdea643a9a02",
}
RFC_RANDOMNESS = {
    1: (
        "0fd2e39e111cdc266f6c0f4d0fd45c947761f1f5d3cb583dfcb9bbaf8d4c9fec",
        "69cd85f631d5f7f2721ed5e40519b1366f340a87c2f6856363dbdcda348a7501",
    ),
    3: (
        "86d64a260059e495d0fb4fcc17ea3da7452391baa494d4b00321098ed2a0062f",
        "13e6b25afb2eba51716a9a7d44130c0dbae0004a9ef8d7b5550c8a0e07c61775",
    ),
}


def _rfc_key_shares():
    shares = {}
    for i, hex_share in RFC_SHARES.items():
        s = ed.scalar_from_bytes(bytes.fromhex(hex_share))
        shares[i] = frost.KeyShare(
            i, s, ed.point_compress(ed.base_mul(s)), bytes.fromhex(RFC_GROUP_PK), 2, 3
        )
    return shares


def test_rfc9591_ed25519_vector():
    ks = _rfc_key_shares()
    nonces, commits = {}, []
    for i in (1, 3):
        rnd = tuple(bytes.fromhex(r) for r in RFC_RANDOMNESS[i])
        nonces[i], c = frost.commit(ks[i], _randomness=rnd)
        commits.append(c)

    assert commits[0].hiding.hex() == "b5aa8ab305882a6fc69cbee9327e5a45e54c08af61ae77cb8207be3d2ce13de3"
    assert commits[0].binding.hex() == "67e98ab55aa310c3120418e5050c9cf76cf387cb20ac9e4b6fdb6f82a469f932"
    assert commits[1].hiding.hex() == "cfbdb165bd8aad6eb79deb8d287bcc0ab6658ae57fdcc98ed12c0669e90aec91"

    shares = [frost.sign(ks[i], nonces[i], commits, RFC_MSG) for i in (1, 3)]
    assert ed.scalar_to_bytes(shares[0].share).hex() == (
        "001719ab5a53ee1a12095cd088fd149702c0720ce5fd2f29dbecf24b7281b603"
    )
    assert ed.scalar_to_bytes(shares[1].share).hex() == (
        "bd86125de990acc5e1f13781d8e32c03a9bbd4c53539bbc106058bfd14326007"
    )

    pkg = frost.PublicKeyPackage(
        bytes.fromhex(RFC_GROUP_PK),
        {i: k.public_share for i, k in ks.items()},
        2,
    )
    sig = frost.aggregate(commits, RFC_MSG, shares, pkg)
    assert sig.hex() == (
        "36282629c383bb820a88b71cae937d41f2f2adfcc3d02e55507e2fb9e2dd3cbe"
        "bd9d2b0844e49ae0f3fa935161e1419aab7b47d21a37ebeae1f17d4987b3160b"
    )
    assert ed.verify(bytes.fromhex(RFC_GROUP_PK), RFC_MSG, sig)


# --- behaviour tests ----------------------------------------------------------


def _run_signing(key_shares, pkg, signer_ids, msg):
    nonces, commits = {}, []
    for i in signer_ids:
        nonces[i], c = frost.commit(key_shares[i - 1])
        commits.append(c)
    sig_shares = [frost.sign(key_shares[i - 1], nonces[i], commits, msg) for i in signer_ids]
    return frost.aggregate(commits, msg, sig_shares, pkg), commits, sig_shares, nonces


def test_threshold_signature_is_standard_ed25519():
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key_shares, pkg = frost.trusted_dealer_keygen(3, 5)
    msg = b"send 1 BTC to alice"
    for signers in ([1, 2, 3], [2, 4, 5], [1, 2, 3, 4, 5]):
        sig, *_ = _run_signing(key_shares, pkg, signers, msg)
        # verified by an independent, battle-tested Ed25519 implementation
        Ed25519PublicKey.from_public_bytes(pkg.group_public_key).verify(sig, msg)
        assert frost.verify(pkg.group_public_key, msg, sig)
        with pytest.raises(InvalidSignature):
            Ed25519PublicKey.from_public_bytes(pkg.group_public_key).verify(sig, msg + b"!")


def test_import_existing_ed25519_wallet_key():
    seed = bytes(range(32))
    secret = frost.scalar_from_ed25519_seed(seed)
    key_shares, pkg = frost.trusted_dealer_keygen(2, 3, secret=secret)
    assert pkg.group_public_key == ed.public_key(seed)
    sig, *_ = _run_signing(key_shares, pkg, [1, 3], b"hello")
    assert ed.verify(ed.public_key(seed), b"hello", sig)


def test_too_few_signers_rejected():
    key_shares, pkg = frost.trusted_dealer_keygen(3, 5)
    nonces, commits = {}, []
    for i in (1, 2):
        nonces[i], c = frost.commit(key_shares[i - 1])
        commits.append(c)
    with pytest.raises(frost.FrostError):
        frost.sign(key_shares[0], nonces[1], commits, b"m")


def test_nonce_cannot_be_reused():
    key_shares, pkg = frost.trusted_dealer_keygen(2, 3)
    nonces, commits = {}, []
    for i in (1, 2):
        nonces[i], c = frost.commit(key_shares[i - 1])
        commits.append(c)
    frost.sign(key_shares[0], nonces[1], commits, b"first message")
    with pytest.raises(frost.NonceReuseError):
        frost.sign(key_shares[0], nonces[1], commits, b"second message")


def test_cheating_signer_is_identified():
    key_shares, pkg = frost.trusted_dealer_keygen(2, 3)
    msg = b"msg"
    nonces, commits = {}, []
    for i in (1, 3):
        nonces[i], c = frost.commit(key_shares[i - 1])
        commits.append(c)
    good = frost.sign(key_shares[0], nonces[1], commits, msg)
    honest3 = frost.sign(key_shares[2], nonces[3], commits, msg)
    bad = frost.SignatureShare(3, (honest3.share + 1) % ed.L)
    with pytest.raises(frost.InvalidShareError) as exc:
        frost.aggregate(commits, msg, [good, bad], pkg)
    assert exc.value.identifier == 3
    assert not frost.verify_signature_share(bad, pkg.public_shares[3], commits, msg, pkg)
    assert frost.verify_signature_share(honest3, pkg.public_shares[3], commits, msg, pkg)


def test_share_for_wrong_message_does_not_verify():
    key_shares, pkg = frost.trusted_dealer_keygen(2, 2)
    nonces, commits = {}, []
    for i in (1, 2):
        nonces[i], c = frost.commit(key_shares[i - 1])
        commits.append(c)
    shares = [frost.sign(key_shares[i - 1], nonces[i], commits, b"A") for i in (1, 2)]
    with pytest.raises(frost.InvalidShareError):
        frost.aggregate(commits, b"B", shares, pkg)


def test_feldman_vss_detects_bad_share():
    key_shares, pkg = frost.trusted_dealer_keygen(3, 5)
    assert all(frost.verify_key_share(k, pkg.vss_commitments) for k in key_shares)
    k = key_shares[0]
    tampered_secret = (k.secret_share + 1) % ed.L
    tampered = frost.KeyShare(
        k.identifier, tampered_secret, ed.point_compress(ed.base_mul(tampered_secret)),
        k.group_public_key, k.min_participants, k.max_participants,
    )
    assert not frost.verify_key_share(tampered, pkg.vss_commitments)


def test_serialization_roundtrip():
    key_shares, pkg = frost.trusted_dealer_keygen(2, 3)
    assert frost.KeyShare.from_dict(key_shares[0].to_dict()) == key_shares[0]
    assert frost.PublicKeyPackage.from_dict(pkg.to_dict()) == pkg
    nonces, commits = frost.commit(key_shares[0])
    assert frost.SigningCommitments.from_dict(commits.to_dict()) == commits
    d = key_shares[0].to_dict()
    d["secret_share"] = ed.scalar_to_bytes(5).hex()
    with pytest.raises(frost.FrostError):
        frost.KeyShare.from_dict(d)


def test_repr_does_not_leak_secret():
    key_shares, _ = frost.trusted_dealer_keygen(2, 3)
    assert str(key_shares[0].secret_share) not in repr(key_shares[0])


# --- DKG ----------------------------------------------------------------------


def _run_dkg(t, n):
    parties = [frost.DKGParticipant(i, t, n) for i in range(1, n + 1)]
    r1 = [p.round1() for p in parties]
    outgoing = {p.identifier: p.round2(r1) for p in parties}
    results = []
    for p in parties:
        received = {j: outgoing[j][p.identifier] for j in outgoing if j != p.identifier}
        results.append(p.finalize(received))
    return parties, r1, outgoing, results


def test_dkg_produces_working_group_key():
    _, _, _, results = _run_dkg(2, 3)
    key_shares = [r[0] for r in results]
    pkgs = [r[1] for r in results]
    assert all(p == pkgs[0] for p in pkgs)  # everybody agrees on the public data
    assert all(frost.verify_key_share(k, pkgs[0].vss_commitments) for k in key_shares)
    sig, *_ = _run_signing(key_shares, pkgs[0], [2, 3], b"dkg wallet")
    assert ed.verify(pkgs[0].group_public_key, b"dkg wallet", sig)


def test_dkg_detects_bad_share_and_bad_proof():
    parties = [frost.DKGParticipant(i, 2, 3) for i in (1, 2, 3)]
    r1 = [p.round1() for p in parties]
    outgoing = {p.identifier: p.round2(r1) for p in parties}
    # participant 2 sends participant 1 a wrong share
    received = {2: (outgoing[2][1] + 1) % ed.L, 3: outgoing[3][1]}
    with pytest.raises(frost.InvalidShareError) as exc:
        parties[0].finalize(received)
    assert exc.value.identifier == 2

    # a forged proof of knowledge (e.g. rogue-key attempt) is rejected
    forged = frost.DKGRound1(r1[1].identifier, r1[1].commitments, r1[1].proof_r, (r1[1].proof_mu + 1) % ed.L)
    fresh = frost.DKGParticipant(1, 2, 3)
    mine = fresh.round1()
    with pytest.raises(frost.InvalidShareError) as exc:
        fresh.round2([mine, forged, r1[2]])
    assert exc.value.identifier == 2
