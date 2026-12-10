"""thresholdwallet -- Shamir secret sharing and threshold signatures for wallet key protection.

Modules
-------
``shamir``   Shamir secret sharing (GF(256)) for backing up raw secrets / seeds.
``frost``    FROST(Ed25519, SHA-512), RFC 9591: threshold Ed25519 signatures + DKG.
``bls``      Threshold BLS12-381 signatures (non-interactive, unique signatures).
``vault``    Passphrase encryption of shares / key packages at rest.
"""

__version__ = "0.1.0"
