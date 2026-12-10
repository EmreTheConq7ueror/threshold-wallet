import json

import pytest

from thresholdwallet import vault

FAST = {"n": 2**14}


def test_roundtrip():
    env = vault.seal(b"top secret share", "correct horse", label="p1", **FAST)
    assert vault.is_sealed(env)
    assert b"top secret" not in json.dumps(env).encode()
    assert vault.open_sealed(json.loads(json.dumps(env)), "correct horse") == b"top secret share"


def test_wrong_passphrase_fails():
    env = vault.seal(b"x", "right", **FAST)
    with pytest.raises(vault.VaultError):
        vault.open_sealed(env, "wrong")


def test_tampering_with_header_or_ciphertext_fails():
    env = vault.seal(b"x" * 40, "pw", label="alice", **FAST)
    for key, value in (("label", "bob"), ("nonce", "00" * 12)):
        bad = {**env, key: value}
        with pytest.raises(vault.VaultError):
            vault.open_sealed(bad, "pw")
    ct = bytearray(bytes.fromhex(env["ciphertext"]))
    ct[0] ^= 1
    with pytest.raises(vault.VaultError):
        vault.open_sealed({**env, "ciphertext": ct.hex()}, "pw")


def test_hostile_kdf_parameters_are_refused():
    env = vault.seal(b"x", "pw", **FAST)
    env["kdf"] = {**env["kdf"], "n": 2**30}
    with pytest.raises(vault.VaultError):
        vault.open_sealed(env, "pw")


def test_empty_passphrase_and_garbage_rejected():
    with pytest.raises(vault.VaultError):
        vault.seal(b"x", "", **FAST)
    with pytest.raises(vault.VaultError):
        vault.open_sealed({"format": vault.FORMAT}, "pw")


def test_unicode_normalisation():
    env = vault.seal(b"x", "é", **FAST)  # 'e' + combining acute
    assert vault.open_sealed(env, "é") == b"x"  # precomposed 'é'
