# threshold-wallet

**Shamir secret sharing + threshold signatures (FROST Ed25519 / BLS12-381) for crypto-wallet key protection.**

[Türkçe README](README.tr.md)

A wallet key held in one place is a single point of failure: lose it and the funds are gone, leak it and the funds are stolen.
This project removes that single point in two complementary ways:

| | Shamir backup | Threshold signing |
|---|---|---|
| Goal | **Recover** a key you already have | **Use** a key without ever assembling it |
| Module | `thresholdwallet.shamir` | `thresholdwallet.frost`, `thresholdwallet.bls` |
| How | Split any secret (seed, entropy) into `n` shares; any `t` rebuild it | `t`-of-`n` parties jointly produce one ordinary signature |
| Key rebuilt in one place? | Yes, at recovery time | **Never**, not even while signing |

```
                 ┌──────────── cold backup ────────────┐
   wallet seed ──┤ Shamir 3-of-5 → paper / safe / bank │
                 └─────────────────────────────────────┘
                 ┌──────────── hot signing ────────────┐
   wallet key ───┤ FROST 2-of-3 → phone, laptop, HSM   │──► one standard Ed25519 signature
                 └─────────────────────────────────────┘     (chains/wallets need no changes)
```

> ⚠️ **Status: educational / pre-audit.** Pure-Python, not constant-time, not independently audited.
> Read [Security model & limitations](#security-model--limitations) before putting real funds behind it.

## Features

- **Shamir secret sharing over GF(2^8)** for arbitrary byte strings, with an integrity tag (wrong / mixed / tampered shares fail loudly instead of returning garbage), checksummed copy-friendly share strings (`tws1-…`) and cross-checking of surplus shares.
- **FROST(Ed25519, SHA-512), [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591)** two-round threshold Schnorr signatures. The result is a **standard RFC 8032 Ed25519 signature** under the ordinary 32-byte public key.
  - Trusted-dealer key generation with **Feldman VSS** commitments, so each participant can verify its share.
  - **Import an existing Ed25519 wallet key** into a threshold group (the address stays the same).
  - **Dealerless DKG** (Pedersen/Feldman with proofs of knowledge) so the full key never exists anywhere.
  - Per-share verification: a cheating signer is **identified by name**.
  - Single-use nonces enforced in code and on disk.
- **Threshold BLS12-381** (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, the Ethereum-consensus ciphersuite): non-interactive partial signatures combined with Lagrange interpolation in the exponent; robust aggregation that skips bad partials as long as `t` honest ones remain.
- **Encrypted-at-rest key files**: scrypt + ChaCha20-Poly1305 envelope with authenticated header.
- A **CLI** (`tw`) covering the whole workflow, plus a clean Python API.

### FROST vs. BLS — which one?

| | FROST (Ed25519) | Threshold BLS |
|---|---|---|
| Output | Standard Ed25519 signature (64 B) | Standard BLS signature (96 B, pk 48 B) |
| Works with | Solana, Cardano, Stellar, Algorand, SSH/age, … anything verifying Ed25519 | Ethereum consensus layer, Filecoin, Chia, … |
| Signing rounds | 2 (commit, then sign) | **1** (non-interactive) |
| Nonce handling | Must never repeat (enforced) | None — signatures are deterministic and unique |
| Verification cost | Cheap | Pairings (slow in pure Python, ~0.3 s) |

## Install

```bash
git clone https://github.com/EmreTheConq7ueror/threshold-wallet && cd threshold-wallet
pip install -e ".[dev]"
pytest            # 50 tests, ~20 s
```

Requires Python ≥ 3.10. Dependencies: [`cryptography`](https://cryptography.io) (AEAD/scrypt + cross-checking Ed25519) and [`py_ecc`](https://github.com/ethereum/py_ecc) (BLS12-381).

## Quick start (Python)

### 1. Back up a seed with Shamir

```python
from thresholdwallet import shamir

shares = shamir.split(seed_bytes, threshold=3, shares=5)
for s in shares:
    print(s.index, s.encode())          # tws1-aebq...  (give one to each custodian)

seed_bytes == shamir.combine([shares[4], shares[0], shares[2]])   # any 3 of 5
shamir.combine(shares[:2])               # ShamirError: need 3 shares, got 2
```

### 2. Threshold Ed25519 signing (FROST)

```python
from thresholdwallet import frost, ed25519

# Either generate a fresh key...  or import an existing wallet key (same address!):
key_shares, pkg = frost.trusted_dealer_keygen(2, 3, secret=frost.scalar_from_ed25519_seed(seed))
assert pkg.group_public_key == ed25519.public_key(seed)

msg = b"transfer 10 SOL"
# Round 1 -- each signer (on its own device) commits to fresh one-time nonces
n1, c1 = frost.commit(key_shares[0])
n3, c3 = frost.commit(key_shares[2])
commitments = [c1, c3]
# Round 2 -- each signer produces a signature share
s1 = frost.sign(key_shares[0], n1, commitments, msg)
s3 = frost.sign(key_shares[2], n3, commitments, msg)
# Coordinator -- verifies every share, then combines
sig = frost.aggregate(commitments, msg, [s1, s3], pkg)

ed25519.verify(pkg.group_public_key, msg, sig)   # True -- a plain Ed25519 signature
```

No dealer? Use the DKG:

```python
parties = [frost.DKGParticipant(i, 2, 3) for i in (1, 2, 3)]
round1 = [p.round1() for p in parties]                       # broadcast
outgoing = {p.identifier: p.round2(round1) for p in parties}  # {recipient: share}, send privately
key_share, pkg = parties[0].finalize({j: outgoing[j][1] for j in (2, 3)})
```

### 3. Threshold BLS

```python
from thresholdwallet import bls

key_shares, pkg = bls.trusted_dealer_keygen(2, 3)
partials = [bls.partial_sign(key_shares[i], msg) for i in (0, 2)]   # independent, no interaction
sig = bls.aggregate(partials, msg, pkg)
bls.verify(pkg.group_public_key, msg, sig)                           # True
```

A runnable walkthrough lives in [`examples/wallet_demo.py`](examples/wallet_demo.py) (`--bls` adds the BLS section).

## Quick start (CLI)

Secrets are never accepted as command-line arguments (shell history!) — they come from stdin, files or a hidden prompt.

```bash
# Shamir: 3-of-5 backup of a recovery phrase, one encrypted file per custodian
tw shamir split -t 3 -n 5 --out shares/ --encrypt        # prompts for the secret + a passphrase per share
tw shamir combine shares/share-1.json shares/share-4.json shares/share-5.json

# FROST: 2-of-3 group, each participant file passphrase-encrypted
tw frost keygen -t 2 -n 3 --out wallet/ --encrypt        # add --import-key seed.hex to import a wallet key
tw frost check  --key wallet/participant-1.json --public wallet/group.json    # verify own share (VSS)

# signing ceremony (each step runs on a different device)
tw frost commit --key wallet/participant-1.json --out-nonces n1.json --out-commitments c1.json
tw frost commit --key wallet/participant-3.json --out-nonces n3.json --out-commitments c3.json
tw frost sign   --key wallet/participant-1.json --nonces n1.json --commitments c1.json c3.json --message "pay bob" --out s1.json
tw frost sign   --key wallet/participant-3.json --nonces n3.json --commitments c1.json c3.json --message "pay bob" --out s3.json
tw frost aggregate --public wallet/group.json --commitments c1.json c3.json --shares s1.json s3.json --message "pay bob"
tw frost verify    --public wallet/group.json --signature <hex> --message "pay bob"

# BLS
tw bls keygen -t 2 -n 3 --out bwallet/
tw bls sign --key bwallet/participant-1.json --message hi --out p1.json
tw bls sign --key bwallet/participant-2.json --message hi --out p2.json
tw bls aggregate --public bwallet/group.json --partials p1.json p2.json --message hi --strict
```

`tw frost sign` deletes the nonce file **before** releasing the signature share, so a one-time nonce cannot be reused by accident.
Set `TW_PASSPHRASE` only for automation/demos — it makes every file use the same passphrase.

## How it works (short)

- **Shamir.** A secret `s` is the constant term of a random degree-`t-1` polynomial `f`; share `i` is `f(i)`. Any `t` points determine `f` (Lagrange interpolation), `t-1` points are consistent with every possible `s`. Bytes use GF(2^8); curve scalars use the prime field of the group order.
- **Threshold Schnorr (FROST).** Each signer holds `s_i = f(i)`. For a signing set `S`, `s = Σ λ_i s_i` with Lagrange coefficients `λ_i`, so signature shares `z_i = d_i + ρ_i e_i + λ_i s_i c` add up to `z = r + s·c` — exactly an Ed25519 signature — without anyone computing `s`. Binding factors `ρ_i` (a hash of all commitments and the message) prevent the Drijvers et al. concurrent-session attack.
- **Threshold BLS.** `σ_i = s_i·H(m)` and `Σ λ_i σ_i = s·H(m)` because scalar multiplication is linear in the exponent.
- **Feldman VSS.** The dealer publishes `C_k = a_k·G` for polynomial coefficients `a_k`; share `i` is valid iff `s_i·G = Σ i^k C_k`. Public shares `s_i·G` are what lets the coordinator pinpoint a bad signer.

## Security model & limitations

Please read this before relying on the code.

- **Not audited.** This is a reference-quality implementation, validated against the RFC 9591 test vector, RFC 8032 vectors, differential tests against `cryptography`, and property/negative tests. It has had no third-party review.
- **Not constant-time / side channels.** Pure Python big-integer arithmetic leaks timing. Run signing on machines you trust; do not expose these functions to an attacker who can measure timing.
- **Trusted dealer.** `trusted_dealer_keygen` (and importing a key) means one machine sees the whole key at setup. Do it on an offline machine and wipe it, or use the DKG. Shamir `split`/`combine` likewise reconstruct the secret in one place at recovery.
- **DKG scope.** Detects bad shares and bad proofs of knowledge but has no complaint/blame round, and it assumes an authenticated broadcast channel and authenticated + encrypted point-to-point channels (not provided). The PoK hash is this project's own domain-separated construction; RFC 9591 standardises only trusted-dealer keygen.
- **No transport / no policy.** There is no networking, coordinator service, transaction parsing or policy engine. Signers must independently verify *what* they are signing — a threshold scheme protects the key, not you from signing the wrong message.
- **Nonces.** FROST nonces must never be reused. The library burns in-memory nonces and the CLI deletes the nonce file, but snapshots/VM clones/backups of a signer between rounds can still replay a nonce.
- **Shares at rest.** Passphrase encryption (scrypt N=2^17) slows offline guessing; it does not rescue a weak passphrase. Use a different strong passphrase per custodian.
- **Share refresh / resharing** (rotating shares without changing the public key) and **robust FROST** (ROAST) are not implemented.
- `py_ecc` is the Ethereum reference implementation: correct but slow and not constant-time.

If you find a vulnerability, please open a GitHub security advisory rather than a public issue.

## Testing

```bash
pytest                    # everything (BLS pairing tests are marked `slow`)
pytest -m "not slow"      # skip the pairing-heavy tests
ruff check .
```

Highlights: the FROST implementation reproduces **RFC 9591 Appendix E.1** byte for byte (nonce commitments, binding factors, signature shares, final signature); the Ed25519 backend is differentially tested against `cryptography`; every threshold signature is verified by an independent Ed25519 / BLS verifier; tampered shares, forged proofs, bad partials and nonce reuse each have negative tests.

## Project layout

```
src/thresholdwallet/
  shamir.py      GF(256) Shamir for byte strings, share encoding
  polynomial.py  prime-field polynomial / Lagrange helpers shared by FROST & BLS
  ed25519.py     edwards25519 group + RFC 8032 Ed25519 (pure Python)
  frost.py       RFC 9591 FROST(Ed25519, SHA-512), VSS, DKG
  bls.py         threshold BLS12-381 on top of py_ecc
  vault.py       scrypt + ChaCha20-Poly1305 file encryption
  cli.py         `tw` command line
tests/           pytest suite
examples/        wallet_demo.py
```

## License

MIT — see [LICENSE](LICENSE).
