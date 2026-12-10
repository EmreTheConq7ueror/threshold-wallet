import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from thresholdwallet import ed25519 as ed


def test_rfc8032_vector_1():
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed.public_key(seed) == pub
    assert ed.sign(seed, b"") == sig
    assert ed.verify(pub, b"", sig)


def test_matches_cryptography_library():
    for n in range(6):
        seed = os.urandom(32)
        msg = os.urandom(n * 17)
        ref = Ed25519PrivateKey.from_private_bytes(seed)
        ref_pub = ref.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert ed.public_key(seed) == ref_pub
        assert ed.sign(seed, msg) == ref.sign(msg)  # Ed25519 is deterministic
        assert ed.verify(ref_pub, msg, ref.sign(msg))


def test_verify_rejects_garbage():
    seed = os.urandom(32)
    pub, sig = ed.public_key(seed), ed.sign(seed, b"m")
    assert not ed.verify(pub, b"other", sig)
    assert not ed.verify(pub, b"m", sig[:-1] + bytes([sig[-1] ^ 1]))
    assert not ed.verify(pub, b"m", sig[:32] + (ed.L + 1).to_bytes(32, "little"))  # non-canonical S
    assert not ed.verify(pub[:31], b"m", sig)
    assert not ed.verify(b"\xff" * 32, b"m", sig)


def test_group_laws():
    a, b = 123456789, 987654321
    assert ed.point_equal(ed.point_add(ed.base_mul(a), ed.base_mul(b)), ed.base_mul(a + b))
    assert ed.is_identity(ed.point_mul(ed.L, ed.G))
    assert ed.is_identity(ed.point_add(ed.G, ed.point_neg(ed.G)))


def test_decompress_rejects_small_order_and_junk():
    import pytest

    low_order = (1).to_bytes(32, "little")  # y=1 is the identity: subgroup-valid but handled by callers
    assert ed.is_identity(ed.point_decompress(low_order))
    order2 = (ed.P - 1).to_bytes(32, "little")  # (0, -1): order-2 point
    with pytest.raises(ed.InvalidPoint):
        ed.point_decompress(order2)
    with pytest.raises(ed.InvalidPoint):  # non-canonical: y >= p
        ed.point_decompress(ed.P.to_bytes(32, "little"))
    with pytest.raises(ed.InvalidPoint):
        ed.point_decompress(b"short")
