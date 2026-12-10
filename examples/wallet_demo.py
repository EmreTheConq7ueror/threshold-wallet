"""End-to-end walkthrough: protect a wallet key two ways.

    python examples/wallet_demo.py          (from the repo root, after `pip install -e .`)
    PYTHONPATH=src python examples/wallet_demo.py

1. Cold backup  -- Shamir-split the wallet seed (3-of-5) for paper/safe-deposit custody.
2. Hot signing  -- import the same key into a 2-of-3 FROST group so that no single
                   device can sign alone, and the key is never rebuilt to sign.
3. No dealer    -- generate a fresh group with DKG, so the full key never exists at all.
4. BLS          -- the non-interactive alternative (skipped unless --bls: pairings are slow).
"""

from __future__ import annotations

import os
import sys

from thresholdwallet import bls, frost, shamir
from thresholdwallet import ed25519 as ed


def banner(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 66 - len(title)))


def sign_with(key_shares, pkg, signer_ids, msg):
    """Play all roles locally: in reality each signer runs on its own device."""
    nonces, commitments = {}, []
    for i in signer_ids:  # round 1 (each signer, in parallel)
        nonces[i], c = frost.commit(key_shares[i - 1])
        commitments.append(c)
    shares = [frost.sign(key_shares[i - 1], nonces[i], commitments, msg) for i in signer_ids]  # round 2
    return frost.aggregate(commitments, msg, shares, pkg)  # coordinator


def main() -> None:
    seed = os.urandom(32)  # stands in for an existing Ed25519 wallet key
    address = ed.public_key(seed)
    print(f"wallet public key: {address.hex()}")

    banner("1. Cold backup: Shamir 3-of-5")
    backup = shamir.split(seed, threshold=3, shares=5)
    for s in backup:
        print(f"  share {s.index}: {s.encode()}")
    recovered = shamir.combine([backup[4], backup[0], backup[2]])
    print(f"  recovered with shares 5,1,3 -> matches: {recovered == seed}")
    try:
        shamir.combine(backup[:2])
    except shamir.ShamirError as exc:
        print(f"  with only 2 shares: refused ({exc})")

    banner("2. Hot signing: import the key into FROST 2-of-3")
    key_shares, pkg = frost.trusted_dealer_keygen(2, 3, secret=frost.scalar_from_ed25519_seed(seed))
    del seed, recovered  # the dealer's job is done; in real life wipe this machine
    print(f"  group public key == wallet key: {pkg.group_public_key == address}")
    msg = b"transfer 10 SOL to 7xKX..."
    sig = sign_with(key_shares, pkg, [1, 3], msg)
    print(f"  signers 1+3 -> signature {sig.hex()[:32]}...")
    print(f"  verifies as plain Ed25519: {ed.verify(address, msg, sig)}")

    banner("3. No dealer: fresh group via DKG (2-of-3)")
    parties = [frost.DKGParticipant(i, 2, 3) for i in (1, 2, 3)]
    round1 = [p.round1() for p in parties]  # broadcast
    outgoing = {p.identifier: p.round2(round1) for p in parties}  # private shares
    results = [
        p.finalize({j: outgoing[j][p.identifier] for j in outgoing if j != p.identifier}) for p in parties
    ]
    dkg_shares, dkg_pkg = [r[0] for r in results], results[0][1]
    sig = sign_with(dkg_shares, dkg_pkg, [2, 3], msg)
    print(f"  group key {dkg_pkg.group_public_key.hex()[:32]}... (nobody ever held it)")
    print(f"  signature verifies: {ed.verify(dkg_pkg.group_public_key, msg, sig)}")

    if "--bls" in sys.argv:
        banner("4. Threshold BLS12-381 (2-of-3, non-interactive)")
        b_shares, b_pkg = bls.trusted_dealer_keygen(2, 3)
        partials = [bls.partial_sign(b_shares[i], msg) for i in (0, 2)]  # no rounds, no nonces
        b_sig = bls.aggregate(partials, msg, b_pkg)
        print(f"  signature {b_sig.hex()[:32]}... verifies: {bls.verify(b_pkg.group_public_key, msg, b_sig)}")


if __name__ == "__main__":
    main()
