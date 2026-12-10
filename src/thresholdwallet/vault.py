"""Passphrase encryption of shares and key packages at rest.

A share on disk should not be usable by whoever finds the file. Each secret
(a Shamir share string, a FROST/BLS key package, ...) is wrapped as::

    scrypt(passphrase, salt) -> 32-byte key -> ChaCha20-Poly1305

The envelope header (KDF parameters, nonce, label) is authenticated as
associated data, so tampering with any of it makes decryption fail.

This protects against *file theft*, not against a weak passphrase: scrypt
only slows guessing down. Give every custodian a different, strong passphrase.
"""

from __future__ import annotations

import json
import os
import unicodedata
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT = "thresholdwallet-vault"
VERSION = 1
DEFAULT_N = 2**17  # 128 MiB with r=8, OWASP-recommended minimum for scrypt
DEFAULT_R = 8
DEFAULT_P = 1
_MIN_N = 2**14
_MAX_N = 2**22  # refuse absurd costs from a hostile file


class VaultError(Exception):
    pass


def is_sealed(obj: Any) -> bool:
    return isinstance(obj, dict) and obj.get("format") == FORMAT


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    pw = unicodedata.normalize("NFKC", passphrase).encode()
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(pw)


def _aad(header: dict[str, Any]) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


def seal(
    plaintext: bytes,
    passphrase: str,
    *,
    label: str = "",
    n: int = DEFAULT_N,
    r: int = DEFAULT_R,
    p: int = DEFAULT_P,
) -> dict[str, Any]:
    """Encrypt ``plaintext`` under ``passphrase`` and return a JSON-able envelope."""
    if not passphrase:
        raise VaultError("empty passphrase")
    if not _MIN_N <= n <= _MAX_N:
        raise VaultError("scrypt N out of the allowed range")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {
        "format": FORMAT,
        "version": VERSION,
        "kdf": {"name": "scrypt", "n": n, "r": r, "p": p, "salt": salt.hex()},
        "cipher": "chacha20poly1305",
        "nonce": nonce.hex(),
        "label": label,
    }
    key = _derive(passphrase, salt, n, r, p)
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, _aad(header))
    return {**header, "ciphertext": ct.hex()}


def open_sealed(envelope: dict[str, Any], passphrase: str) -> bytes:
    """Decrypt an envelope produced by :func:`seal`."""
    try:
        if envelope["format"] != FORMAT or envelope["version"] != VERSION:
            raise VaultError("unsupported vault format or version")
        header = {k: envelope[k] for k in ("format", "version", "kdf", "cipher", "nonce", "label")}
        kdf = header["kdf"]
        if kdf["name"] != "scrypt" or header["cipher"] != "chacha20poly1305":
            raise VaultError("unsupported KDF or cipher")
        n, r, p = int(kdf["n"]), int(kdf["r"]), int(kdf["p"])
        if not _MIN_N <= n <= _MAX_N or not 1 <= r <= 32 or not 1 <= p <= 16:
            raise VaultError("scrypt parameters out of the allowed range")
        key = _derive(passphrase, bytes.fromhex(kdf["salt"]), n, r, p)
        return ChaCha20Poly1305(key).decrypt(
            bytes.fromhex(header["nonce"]), bytes.fromhex(envelope["ciphertext"]), _aad(header)
        )
    except InvalidTag as exc:
        raise VaultError("wrong passphrase or the file was modified") from exc
    except (KeyError, ValueError, TypeError) as exc:
        raise VaultError(f"malformed vault file: {exc}") from exc
