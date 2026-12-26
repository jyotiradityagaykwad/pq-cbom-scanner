"""Unit and integration tests for pq-cbom-scanner."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

from pq_cbom.cert_scanner import analyze_x509_bytes, scan_cert_directory
from pq_cbom.cli import main as cli_main
from pq_cbom.demo import generate_demo_workspace
from pq_cbom.exporters import build_cyclonedx_cbom, build_sarif
from pq_cbom.fs_safe import atomic_write_text, sanitize_text
from pq_cbom.repo_scanner import scan_repository
from pq_cbom.rules import compute_readiness_summary
from pq_cbom.ssh_scanner import analyze_ssh_pub_text
from pq_cbom.tls_scanner import validate_host_port


def _make_cert(priv_key, cn: str = "test.local", days_valid: int = 30, days_offset: int = -1, sig_hash=None) -> bytes:
    now = datetime.now(timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(priv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=days_offset))
        .not_valid_after(now + timedelta(days=days_offset + days_valid))
        .sign(priv_key, sig_hash or hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )


def test_repo_scanner_detects_legacy_and_pqc_and_skips_private_keys(tmp_path: Path):
    f = tmp_path / "app.py"
    f.write_text(
        "\n".join(
            [
                "import hashlib",
                "h = hashlib.md5(b'x')",
                "p = 'TLSv1.0'",
                "k = 'ML-KEM-768'",
                "-----BEGIN RSA PRIVATE KEY-----",
                "MD5_FAKE_SECRET_LINE",
                "-----END RSA PRIVATE KEY-----",
            ]
        ),
        encoding="utf-8",
    )
    findings = scan_repository(tmp_path)
    rule_ids = {x.rule_id for x in findings}
    assert "PQ001" in rule_ids
    assert "PQ014" in rule_ids
    assert "PQ020" in rule_ids
    assert all("MD5_FAKE_SECRET_LINE" not in x.evidence for x in findings)


def test_cert_scanner_rsa_expiry_and_private_key_skip(tmp_path: Path):
    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    valid_pem = _make_cert(rk, days_valid=30, days_offset=-1)
    expired_pem = _make_cert(rk, days_valid=10, days_offset=-20)
    priv_pem = rk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    f_valid = analyze_x509_bytes(valid_pem, "valid.crt")
    assert any(f.rule_id == "PQ102" for f in f_valid)
    f_exp = analyze_x509_bytes(expired_pem, "expired.crt")
    assert any(f.rule_id == "PQ112" for f in f_exp)
    assert analyze_x509_bytes(priv_pem, "priv.pem") == []

    (tmp_path / "ok.crt").write_bytes(valid_pem)
    (tmp_path / "secret.pem").write_bytes(priv_pem)
    dir_findings = scan_cert_directory(tmp_path)
    assert len(dir_findings) == 1
    assert dir_findings[0].location == "ok.crt"


def test_ssh_scanner_and_tls_validation():
    ek = ed25519.Ed25519PrivateKey.generate()
    pub_ssh = ek.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    findings = analyze_ssh_pub_text(f"# comment\n{pub_ssh} user@host\n", "id_ed25519.pub")
    assert len(findings) == 1
    assert findings[0].rule_id == "PQ107"
    assert findings[0].asset_type == "ssh-public-key"

    assert validate_host_port("example.com", 443) == ("example.com", 443)
    with pytest.raises(ValueError):
        validate_host_port("127.0.0.1", 443, allow_private=False)
    assert validate_host_port("127.0.0.1", 443, allow_private=True) == ("127.0.0.1", 443)
    with pytest.raises(ValueError):
        validate_host_port("bad host; rm -rf", 443)
    with pytest.raises(ValueError):
        validate_host_port("example.com", 70000)


def test_exporters_and_fs_safety(tmp_path: Path):
    ws = generate_demo_workspace(tmp_path / "demo")
    findings = scan_repository(ws) + scan_cert_directory(ws)
    summary = compute_readiness_summary(findings)
    assert summary["readiness_grade"] == "CRITICAL"

    cbom = build_cyclonedx_cbom(findings, "demo")
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) == len(findings)

    sarif = build_sarif(findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(findings)

    assert "\x1b" not in sanitize_text("abc\x1b[31mdef\u202e")

    out = tmp_path / "out.json"
    atomic_write_text(out, "{}", force=False)
    with pytest.raises(FileExistsError):
        atomic_write_text(out, "{}", force=False)
    atomic_write_text(out, '{"ok":true}', force=True)
    assert json.loads(out.read_text(encoding="utf-8")) == {"ok": True}


def test_cli_end_to_end_and_fail_on(tmp_path: Path):
    ws = tmp_path / "ws"
    cbom = tmp_path / "cbom.json"
    sarif = tmp_path / "out.sarif"
    assert cli_main(["demo", "--out", str(ws), "--cbom-out", str(cbom), "--sarif-out", str(sarif)]) == 0
    assert cbom.exists() and sarif.exists()
    # Non-empty demo dir rejected
    assert cli_main(["demo", "--out", str(ws)]) == 1
    # --fail-on HIGH exits 2 on legacy findings
    assert cli_main(["scan", str(ws), "--fail-on", "HIGH"]) == 2
    assert cli_main(["scan", str(ws), "--json"]) == 0
    assert cli_main(["cert", str(ws / "certs/legacy_rsa2048.crt")]) == 0
