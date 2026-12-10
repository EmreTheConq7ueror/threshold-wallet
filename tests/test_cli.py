import io
import json

import pytest

from thresholdwallet import ed25519 as ed
from thresholdwallet.cli import main


def run(capsys, *argv):
    code = main([str(a) for a in argv])
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def test_shamir_cli_roundtrip(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("abandon ability able about above\n"))
    code, out, _ = run(capsys, "shamir", "split", "-t", 3, "-n", 5)
    shares = out.split()
    assert code == 0 and len(shares) == 5
    code, out, _ = run(capsys, "shamir", "combine", shares[4], shares[0], shares[2])
    assert code == 0 and out.strip() == "abandon ability able about above"
    code, _, err = run(capsys, "shamir", "combine", shares[0], shares[1])
    assert code == 1 and "need 3 shares" in err


def test_shamir_cli_hex_and_encrypted_files(capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("TW_PASSPHRASE", "correct horse battery")
    monkeypatch.setattr("sys.stdin", io.StringIO("00ff10ab"))
    code, *_ = run(capsys, "shamir", "split", "-t", 2, "-n", 3, "--hex", "--out", tmp_path, "--encrypt")
    assert code == 0
    files = sorted(tmp_path.glob("share-*.json"))
    assert len(files) == 3
    assert "tws1-" not in files[0].read_text()  # encrypted at rest
    code, out, _ = run(capsys, "shamir", "combine", files[0], files[2], "--hex")
    assert code == 0 and out.strip() == "00ff10ab"


def test_frost_cli_full_flow_with_encrypted_keys(capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("TW_PASSPHRASE", "correct horse battery")
    d = tmp_path
    code, out, _ = run(capsys, "frost", "keygen", "-t", 2, "-n", 3, "--out", d, "--encrypt")
    assert code == 0
    group_pk = next(ln for ln in out.splitlines() if ln.startswith("group public key")).split(": ")[1]
    assert "secret_share" not in (d / "participant-1.json").read_text()

    for i in (1, 3):
        assert run(capsys, "frost", "check", "--key", d / f"participant-{i}.json", "--public", d / "group.json")[0] == 0
        code, *_ = run(
            capsys, "frost", "commit", "--key", d / f"participant-{i}.json",
            "--out-nonces", d / f"nonces-{i}.json", "--out-commitments", d / f"commit-{i}.json",
        )
        assert code == 0

    commits = [d / "commit-1.json", d / "commit-3.json"]
    for i in (1, 3):
        code, *_ = run(
            capsys, "frost", "sign", "--key", d / f"participant-{i}.json", "--nonces", d / f"nonces-{i}.json",
            "--commitments", *commits, "--message", "pay bob 5", "--out", d / f"share-{i}.json",
        )
        assert code == 0
        assert not (d / f"nonces-{i}.json").exists()  # single-use nonces are burned

    # nonce reuse is impossible: the file is gone
    code, _, err = run(
        capsys, "frost", "sign", "--key", d / "participant-1.json", "--nonces", d / "nonces-1.json",
        "--commitments", *commits, "--message", "pay bob 5000", "--out", d / "share-x.json",
    )
    assert code == 1 and "not found" in err

    code, out, _ = run(
        capsys, "frost", "aggregate", "--public", d / "group.json", "--commitments", *commits,
        "--shares", d / "share-1.json", d / "share-3.json", "--message", "pay bob 5",
    )
    sig = out.strip()
    assert code == 0 and len(sig) == 128
    assert ed.verify(bytes.fromhex(group_pk), b"pay bob 5", bytes.fromhex(sig))
    assert run(capsys, "frost", "verify", "--public", d / "group.json", "--signature", sig, "--message", "pay bob 5")[0] == 0
    assert run(capsys, "frost", "verify", "--public-key", group_pk, "--signature", sig, "--message", "pay bob 6")[0] == 1


def test_frost_import_existing_key(capsys, tmp_path):
    seed = bytes(range(1, 33))
    keyfile = tmp_path / "seed.hex"
    keyfile.write_text(seed.hex())
    code, out, _ = run(capsys, "frost", "keygen", "-t", 2, "-n", 3, "--out", tmp_path / "g", "--import-key", keyfile)
    assert code == 0 and ed.public_key(seed).hex() in out


def test_keygen_refuses_to_overwrite(capsys, tmp_path):
    assert run(capsys, "frost", "keygen", "-t", 2, "-n", 2, "--out", tmp_path)[0] == 0
    code, _, err = run(capsys, "frost", "keygen", "-t", 2, "-n", 2, "--out", tmp_path)
    assert code == 1 and "refusing to overwrite" in err


@pytest.mark.slow
def test_bls_cli_full_flow(capsys, tmp_path):
    d = tmp_path
    code, out, _ = run(capsys, "bls", "keygen", "-t", 2, "-n", 3, "--out", d)
    assert code == 0
    for i in (2, 3):
        code, *_ = run(capsys, "bls", "sign", "--key", d / f"participant-{i}.json", "--message", "hi", "--out", d / f"p{i}.json")
        assert code == 0
    code, out, _ = run(
        capsys, "bls", "aggregate", "--public", d / "group.json", "--partials", d / "p2.json", d / "p3.json",
        "--message", "hi", "--strict",
    )
    sig = out.strip()
    assert code == 0 and len(sig) == 192
    assert run(capsys, "bls", "verify", "--public", d / "group.json", "--signature", sig, "--message", "hi")[0] == 0
    assert run(capsys, "bls", "verify", "--public", d / "group.json", "--signature", sig, "--message", "ho")[0] == 1
    pkg = json.loads((d / "group.json").read_text())
    assert len(pkg["group_public_key"]) == 96
