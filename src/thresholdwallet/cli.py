"""Command-line interface: ``tw`` (or ``python -m thresholdwallet``).

    tw shamir split|combine        back up a raw secret as Shamir shares
    tw frost  keygen|check|commit|sign|aggregate|verify    threshold Ed25519
    tw bls    keygen|check|sign|aggregate|verify           threshold BLS12-381

Secrets are never taken from command-line arguments (they would end up in
shell history); they are read from stdin, files, or a hidden prompt.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__, bls, frost, shamir, vault
from . import ed25519 as ed

MIN_PASSPHRASE_LEN = 8


class CLIError(Exception):
    pass


# --- small helpers -----------------------------------------------------------


def _passphrase(prompt: str, *, confirm: bool = False) -> str:
    env = os.environ.get("TW_PASSPHRASE")  # for automation / demos only
    if env:
        return env
    pw = getpass.getpass(prompt)
    if confirm:
        if len(pw) < MIN_PASSPHRASE_LEN:
            raise CLIError(f"passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
        if getpass.getpass("Repeat passphrase: ") != pw:
            raise CLIError("passphrases do not match")
    return pw


def _write_new(path: Path, text: str, *, private: bool) -> None:
    """Create ``path`` exclusively (never overwrite); owner-only permissions if private."""
    mode = 0o600 if private else 0o644
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError:
        raise CLIError(f"refusing to overwrite existing file: {path}") from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def _write_json(path: Path, obj: Any, *, private: bool) -> None:
    _write_new(path, json.dumps(obj, indent=2) + "\n", private=private)


def _load_json(path: str | Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise CLIError(f"file not found: {path}") from None
    except json.JSONDecodeError as exc:
        raise CLIError(f"{path} is not valid JSON: {exc}") from exc


def _load_secret_json(path: str | Path) -> dict[str, Any]:
    """Load a key package, asking for the passphrase if it is encrypted."""
    obj = _load_json(path)
    if vault.is_sealed(obj):
        label = obj.get("label") or str(path)
        obj = json.loads(vault.open_sealed(obj, _passphrase(f"Passphrase for {label}: ")))
    return obj


def _load_many(paths: Sequence[str]) -> list[dict[str, Any]]:
    """Each file holds one JSON object or a list of them."""
    out: list[dict[str, Any]] = []
    for p in paths:
        obj = _load_json(p)
        out.extend(obj if isinstance(obj, list) else [obj])
    return out


def _read_secret_input(prompt: str) -> str:
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return sys.stdin.read().rstrip("\r\n")


def _message(args: argparse.Namespace) -> bytes:
    if args.message is not None:
        return args.message.encode()
    if args.message_hex is not None:
        try:
            return bytes.fromhex(args.message_hex)
        except ValueError:
            raise CLIError("--message-hex is not valid hex") from None
    return Path(args.message_file).read_bytes()


def _add_message_args(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--message", help="message text (UTF-8)")
    g.add_argument("--message-hex", help="message as hex")
    g.add_argument("--message-file", help="read the message from a file")


# --- shamir ------------------------------------------------------------------


def cmd_shamir_split(args: argparse.Namespace) -> int:
    raw = _read_secret_input("Secret to split (input hidden): ")
    if not raw:
        raise CLIError("empty secret")
    try:
        secret = bytes.fromhex(raw.strip()) if args.hex else raw.encode()
    except ValueError:
        raise CLIError("--hex given but the input is not valid hex") from None
    shares = shamir.split(secret, args.threshold, args.shares)
    check = shamir.combine(shares[: args.threshold])  # self-test before handing shares out
    if check != secret:  # pragma: no cover - defensive
        raise CLIError("internal error: split/combine self-test failed")

    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        for s in shares:
            if args.encrypt:
                pw = _passphrase(f"Passphrase for share {s.index}: ", confirm=True)
                env = vault.seal(s.encode().encode(), pw, label=f"shamir share {s.index}")
                _write_json(out / f"share-{s.index}.json", env, private=True)
            else:
                _write_new(out / f"share-{s.index}.txt", s.encode() + "\n", private=True)
        print(f"wrote {len(shares)} shares to {out}", file=sys.stderr)
    else:
        for s in shares:
            print(s.encode())
    print(f"{args.threshold}-of-{args.shares}: any {args.threshold} shares recover the secret.", file=sys.stderr)
    return 0


def _share_from_arg(arg: str) -> str:
    p = Path(arg)
    if len(arg) < 200 and p.is_file():
        text = p.read_text(encoding="utf-8").strip()
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return text
        if vault.is_sealed(obj):
            return vault.open_sealed(obj, _passphrase(f"Passphrase for {obj.get('label') or arg}: ")).decode()
        raise CLIError(f"{arg}: unrecognised share file")
    return arg


def cmd_shamir_combine(args: argparse.Namespace) -> int:
    items = list(args.shares)
    if not items:
        items = [ln.strip() for ln in sys.stdin.read().splitlines() if ln.strip()]
    secret = shamir.combine(_share_from_arg(i) for i in items)
    if args.hex:
        print(secret.hex())
    else:
        try:
            print(secret.decode())
        except UnicodeDecodeError:
            raise CLIError("secret is not valid UTF-8 text; use --hex") from None
    return 0


# --- threshold schemes (frost / bls) ----------------------------------------


def _cmd_keygen(mod: Any, scheme: str, args: argparse.Namespace) -> int:
    imported = None
    if args.import_key:
        text = Path(args.import_key).read_text(encoding="utf-8").strip()
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raise CLIError("--import-key file must contain hex") from None
        if len(raw) != 32:
            raise CLIError("imported key must be exactly 32 bytes (64 hex chars)")
        imported = frost.scalar_from_ed25519_seed(raw) if scheme == "frost" else int.from_bytes(raw, "big")

    key_shares, pkg = mod.trusted_dealer_keygen(args.threshold, args.participants, secret=imported)
    assert all(mod.verify_key_share(k, pkg.vss_commitments) for k in key_shares)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    _write_json(out / "group.json", pkg.to_dict(), private=False)
    for ks in key_shares:
        payload: Any = ks.to_dict()
        if args.encrypt:
            pw = _passphrase(f"Passphrase for participant {ks.identifier}: ", confirm=True)
            payload = vault.seal(
                json.dumps(payload).encode(), pw, label=f"{scheme} participant {ks.identifier}"
            )
        _write_json(out / f"participant-{ks.identifier}.json", payload, private=True)

    print(f"group public key : {pkg.group_public_key.hex()}")
    print(f"threshold        : {args.threshold}-of-{args.participants}")
    print(f"wrote            : {out}{os.sep}group.json (public) + {args.participants} participant files (secret)")
    print(
        "WARNING: this machine saw the full key. Distribute the participant files to separate "
        "custodians/devices, then wipe them here. Use DKG to avoid a dealer altogether.",
        file=sys.stderr,
    )
    return 0


def _cmd_check(mod: Any, args: argparse.Namespace) -> int:
    ks = mod.KeyShare.from_dict(_load_secret_json(args.key))
    pkg = mod.PublicKeyPackage.from_dict(_load_json(args.public))
    ok = mod.verify_key_share(ks, pkg.vss_commitments)
    verdict = "VALID" if ok else "INVALID"
    print(f"participant {ks.identifier}: share is {verdict} for group {pkg.group_public_key.hex()}")
    return 0 if ok else 1


def _public_key_from(args: argparse.Namespace, mod: Any) -> bytes:
    if args.public_key:
        return bytes.fromhex(args.public_key)
    if args.public:
        return mod.PublicKeyPackage.from_dict(_load_json(args.public)).group_public_key
    raise CLIError("give --public-key HEX or --public group.json")


def _cmd_verify(mod: Any, args: argparse.Namespace) -> int:
    ok = mod.verify(_public_key_from(args, mod), _message(args), bytes.fromhex(args.signature))
    print("valid" if ok else "INVALID")
    return 0 if ok else 1


def _finish_signature(sig: bytes, args: argparse.Namespace) -> int:
    print(sig.hex())
    if args.out:
        _write_new(Path(args.out), sig.hex() + "\n", private=False)
    return 0


# frost ------------------------------------------------------------------------


def cmd_frost_commit(args: argparse.Namespace) -> int:
    ks = frost.KeyShare.from_dict(_load_secret_json(args.key))
    nonces, commitments = frost.commit(ks)
    _write_json(Path(args.out_nonces), nonces.to_dict(), private=True)
    _write_json(Path(args.out_commitments), commitments.to_dict(), private=False)
    print(f"round 1 done for participant {ks.identifier}. Send {args.out_commitments} to the coordinator.")
    print(f"Keep {args.out_nonces} secret: it is single-use and is deleted when you sign.", file=sys.stderr)
    return 0


def cmd_frost_sign(args: argparse.Namespace) -> int:
    ks = frost.KeyShare.from_dict(_load_secret_json(args.key))
    nonces = frost.SigningNonces.from_dict(_load_json(args.nonces))
    commitments = [frost.SigningCommitments.from_dict(d) for d in _load_many(args.commitments)]
    share = frost.sign(ks, nonces, commitments, _message(args))
    try:  # burn the nonce file *before* releasing the share: reuse would leak the key share
        os.remove(args.nonces)
    except OSError as exc:
        raise CLIError(f"could not delete the nonce file ({exc}); share withheld for safety") from exc
    _write_json(Path(args.out), share.to_dict(), private=False)
    print(f"signature share of participant {ks.identifier} written to {args.out}")
    return 0


def cmd_frost_aggregate(args: argparse.Namespace) -> int:
    pkg = frost.PublicKeyPackage.from_dict(_load_json(args.public))
    commitments = [frost.SigningCommitments.from_dict(d) for d in _load_many(args.commitments)]
    shares = [frost.SignatureShare.from_dict(d) for d in _load_many(args.shares)]
    sig = frost.aggregate(commitments, _message(args), shares, pkg)
    return _finish_signature(sig, args)


# bls ---------------------------------------------------------------------------


def cmd_bls_sign(args: argparse.Namespace) -> int:
    ks = bls.KeyShare.from_dict(_load_secret_json(args.key))
    partial = bls.partial_sign(ks, _message(args))
    _write_json(Path(args.out), partial.to_dict(), private=False)
    print(f"partial signature of participant {ks.identifier} written to {args.out}")
    return 0


def cmd_bls_aggregate(args: argparse.Namespace) -> int:
    pkg = bls.PublicKeyPackage.from_dict(_load_json(args.public))
    partials = [bls.PartialSignature.from_dict(d) for d in _load_many(args.partials)]
    sig = bls.aggregate(partials, _message(args), pkg, strict=args.strict)
    return _finish_signature(sig, args)


# --- argument parser ---------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="tw",
        description="Shamir secret sharing and threshold signatures (FROST Ed25519, BLS12-381) "
        "for wallet key protection.",
    )
    ap.add_argument("--version", action="version", version=f"thresholdwallet {__version__}")
    top = ap.add_subparsers(dest="family", required=True)

    # shamir
    sh = top.add_parser("shamir", help="Shamir secret sharing of a raw secret").add_subparsers(
        dest="cmd", required=True
    )
    p = sh.add_parser("split", help="split a secret read from stdin / hidden prompt")
    p.add_argument("-t", "--threshold", type=int, required=True)
    p.add_argument("-n", "--shares", type=int, required=True)
    p.add_argument("--hex", action="store_true", help="interpret the input as hex bytes instead of text")
    p.add_argument("--out", help="write one file per share into this directory instead of printing")
    p.add_argument("--encrypt", action="store_true", help="with --out: passphrase-encrypt every share file")
    p.set_defaults(func=cmd_shamir_split)
    p = sh.add_parser("combine", help="recombine shares (strings or files; stdin if none given)")
    p.add_argument("shares", nargs="*")
    p.add_argument("--hex", action="store_true", help="print the secret as hex")
    p.set_defaults(func=cmd_shamir_combine)

    # frost
    fr = top.add_parser("frost", help="threshold Ed25519 (FROST, RFC 9591)").add_subparsers(
        dest="cmd", required=True
    )
    bl = top.add_parser("bls", help="threshold BLS12-381").add_subparsers(dest="cmd", required=True)

    for sub, mod, scheme, keyhelp in (
        (fr, frost, "frost", "hex Ed25519 seed (32 bytes) of an existing wallet key"),
        (bl, bls, "bls", "hex BLS secret key (32 bytes, big-endian)"),
    ):
        p = sub.add_parser("keygen", help="trusted-dealer key generation")
        p.add_argument("-t", "--threshold", type=int, required=True)
        p.add_argument("-n", "--participants", type=int, required=True)
        p.add_argument("--out", required=True, help="output directory")
        p.add_argument("--encrypt", action="store_true", help="passphrase-encrypt each participant file")
        p.add_argument("--import-key", metavar="FILE", help=f"split an existing key from FILE: {keyhelp}")
        p.set_defaults(func=lambda a, m=mod, s=scheme: _cmd_keygen(m, s, a))

        p = sub.add_parser("check", help="verify a participant file against the group's VSS commitments")
        p.add_argument("--key", required=True)
        p.add_argument("--public", required=True, help="group.json")
        p.set_defaults(func=lambda a, m=mod: _cmd_check(m, a))

        p = sub.add_parser("verify", help="verify a signature")
        p.add_argument("--public-key", help="group public key (hex)")
        p.add_argument("--public", help="group.json")
        p.add_argument("--signature", required=True, help="signature (hex)")
        _add_message_args(p)
        p.set_defaults(func=lambda a, m=mod: _cmd_verify(m, a))

    p = fr.add_parser("commit", help="round 1: create one-time nonces and commitments")
    p.add_argument("--key", required=True)
    p.add_argument("--out-nonces", required=True)
    p.add_argument("--out-commitments", required=True)
    p.set_defaults(func=cmd_frost_commit)

    p = fr.add_parser("sign", help="round 2: create a signature share (consumes the nonce file)")
    p.add_argument("--key", required=True)
    p.add_argument("--nonces", required=True)
    p.add_argument("--commitments", nargs="+", required=True, help="commitment files of all signers")
    p.add_argument("--out", required=True)
    _add_message_args(p)
    p.set_defaults(func=cmd_frost_sign)

    p = fr.add_parser("aggregate", help="coordinator: combine signature shares into an Ed25519 signature")
    p.add_argument("--public", required=True, help="group.json")
    p.add_argument("--commitments", nargs="+", required=True)
    p.add_argument("--shares", nargs="+", required=True)
    p.add_argument("--out")
    _add_message_args(p)
    p.set_defaults(func=cmd_frost_aggregate)

    p = bl.add_parser("sign", help="create a partial signature (no interaction needed)")
    p.add_argument("--key", required=True)
    p.add_argument("--out", required=True)
    _add_message_args(p)
    p.set_defaults(func=cmd_bls_sign)

    p = bl.add_parser("aggregate", help="combine partial signatures into a BLS signature")
    p.add_argument("--public", required=True, help="group.json")
    p.add_argument("--partials", nargs="+", required=True)
    p.add_argument("--strict", action="store_true", help="verify every partial before combining")
    p.add_argument("--out")
    _add_message_args(p)
    p.set_defaults(func=cmd_bls_aggregate)

    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (
        CLIError,
        shamir.ShamirError,
        frost.FrostError,
        bls.BLSError,
        vault.VaultError,
        ed.InvalidPoint,
        OSError,
        ValueError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("aborted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
