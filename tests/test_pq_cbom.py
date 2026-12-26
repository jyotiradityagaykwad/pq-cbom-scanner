"""Comprehensive unit, integration & adversarial regression tests for pq-cbom-scanner."""

from __future__ import annotations

import ipaddress
import json
import time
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
from pq_cbom.rules import SOURCE_RULES, CryptoFinding, compute_readiness_summary, nist_level_for_token
from pq_cbom.ssh_scanner import analyze_ssh_pub_text
from pq_cbom.tls_scanner import format_target, inspect_tls_endpoint, is_blocked_ip, validate_host_port


def _make_cert(priv_key, cn: str = "test.local", days_valid: int = 30, days_offset: int = -1) -> bytes:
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
        .sign(priv_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )


def test_rules_tls12_13_clean_no_redos_and_trailing_boundary_fixes():
    pq014 = next(r for r in SOURCE_RULES if r.rule_id == "PQ014")
    pq011 = next(r for r in SOURCE_RULES if r.rule_id == "PQ011")

    # Modern TLSv1.2 / TLSv1.3 MUST NOT trigger PQ014!
    for safe in ("TLSv1.2", "TLSv1.3", "ssl_protocols TLSv1.2 TLSv1.3;", "PROTOCOL_TLSv1_2"):
        assert pq014.pattern.search(safe) is None
    for weak in ("TLSv1.0", "TLSv1.1", "TLSv1", "SSLv3", "PROTOCOL_TLSv1_1"):
        assert pq014.pattern.search(weak) is not None

    # ReDoS timing regression (must finish in well under 0.1s!)
    t0 = time.perf_counter()
    pq014.pattern.search("ssl_protocols " * 2500)
    pq011.pattern.search("generateKeyPair " * 2500)
    assert (time.perf_counter() - t0) < 0.1

    # Trailing boundary regression checks
    by_id = {r.rule_id: r for r in SOURCE_RULES}
    assert by_id["PQ001"].pattern.search("md5()") is not None
    assert by_id["PQ001"].pattern.search("createHash('md5')") is not None
    assert by_id["PQ002"].pattern.search("createHash('sha-1')") is not None
    assert by_id["PQ003"].pattern.search("EVP_des_cbc()") is not None
    assert by_id["PQ003"].pattern.search("DES-CBC") is not None
    assert by_id["PQ010"].pattern.search("generateKeyPair('rsa', {})") is not None
    assert by_id["PQ011"].pattern.search("ec.ECDH()") is not None
    assert by_id["PQ012"].pattern.search("ec.ECDSA()") is not None
    assert by_id["PQ022"].pattern.search("AESGCM()") is not None

    # Exact NIST levels
    assert nist_level_for_token("PQ020", "ML-KEM-512") == 1
    assert nist_level_for_token("PQ020", "ML-KEM-768") == 3
    assert nist_level_for_token("PQ020", "ML-KEM-1024") == 5
    assert nist_level_for_token("PQ021", "ML-DSA-44") == 2
    assert nist_level_for_token("PQ021", "ML-DSA-87") == 5


def test_repo_scanner_pgp_putty_escaped_headers_redaction_and_severity_cap(tmp_path: Path):
    # PGP private key block must be skipped (zero base64 RC4 leak)
    pgp = tmp_path / "pgp.txt"
    pgp.write_text("-----BEGIN PGP PRIVATE KEY BLOCK-----\nabcd/RC4+efgh==\n-----END PGP PRIVATE KEY BLOCK-----\nMD5()\n", encoding="utf-8")
    (tmp_path / "pgp.cfg").write_text(pgp.read_text(encoding="utf-8"), encoding="utf-8")
    pgp_findings = scan_repository(tmp_path)
    assert all(f.rule_id != "PQ004" for f in pgp_findings)
    assert any(f.rule_id == "PQ001" for f in pgp_findings)

    # PuTTY .ppk-like text skipped entirely
    ppk = tmp_path / "key.cfg"
    ppk.write_text("PuTTY-User-Key-File-3: ssh-rsa\nPrivate-Lines: 1\nRC4\n", encoding="utf-8")
    assert all(f.location != "key.cfg" for f in scan_repository(tmp_path))

    # Inline escaped PEM header does NOT blind subsequent lines
    esc = tmp_path / "esc.py"
    esc.write_text('s = "-----BEGIN RSA PRIVATE KEY-----\\nabc\\n-----END RSA PRIVATE KEY-----"\nhashlib.md5(b"super_secret_pw")\n', encoding="utf-8")
    esc_f = [f for f in scan_repository(tmp_path) if f.location == "esc.py"]
    assert len(esc_f) == 1
    assert "super_secret_pw" not in esc_f[0].evidence

    # 60 INFO hits BEFORE a CRITICAL MD5 must NOT hide the CRITICAL finding!
    crowded = tmp_path / "crowded.py"
    crowded.write_text("AES-256-GCM\n" * 60 + "hashlib.md5(x)\n", encoding="utf-8")
    cf = [f for f in scan_repository(tmp_path) if f.location == "crowded.py"]
    assert any(f.severity == "CRITICAL" and f.rule_id == "PQ001" for f in cf)


def test_cert_scanner_multi_pem_bundle_not_yet_valid_and_private_skip(tmp_path: Path):
    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    valid_pem = _make_cert(rk, cn="leaf.local", days_valid=30, days_offset=-1)
    expired_pem = _make_cert(rk, cn="chain-exp.local", days_valid=10, days_offset=-20)
    future_pem = _make_cert(rk, cn="future.local", days_valid=10, days_offset=20)
    priv_pem = rk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    # Multi-cert bundle MUST audit BOTH certs (finds expired cert #2!)
    bundle = valid_pem + b"\n" + expired_pem
    bf = analyze_x509_bytes(bundle, "fullchain.pem")
    assert any(f.rule_id == "PQ112" and "cert2" in f.location for f in bf)

    assert any(f.rule_id == "PQ113" for f in analyze_x509_bytes(future_pem, "future.crt"))
    assert analyze_x509_bytes(priv_pem, "priv.pem") == []

    (tmp_path / "ok.crt").write_bytes(valid_pem)
    (tmp_path / "secret.pem").write_bytes(priv_pem)
    dir_findings = scan_cert_directory(tmp_path)
    assert len(dir_findings) == 1
    assert dir_findings[0].location == "ok.crt"


def test_ssh_options_prefix_and_tls_ssrf_guards():
    ek = ed25519.Ed25519PrivateKey.generate()
    pub_ssh = ek.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    txt = f'no-port-forwarding,command="/bin/true" {pub_ssh} deploy@host\nrestrict {pub_ssh} ops@host\n'
    findings = analyze_ssh_pub_text(txt, "authorized_keys")
    assert len(findings) == 2
    assert all(f.rule_id == "PQ107" for f in findings)

    # Non-global IPv4/IPv6 checks (CGNAT 100.64.0.1, loopback, 6to4 embedded loopback)
    assert is_blocked_ip(ipaddress.ip_address("100.64.0.1")) is True
    assert is_blocked_ip(ipaddress.ip_address("169.254.169.254")) is True
    assert is_blocked_ip(ipaddress.ip_address("2002:7f00:0001::")) is True
    assert is_blocked_ip(ipaddress.ip_address("::ffff:127.0.0.1")) is True
    assert format_target("::1", 443) == "[::1]:443"

    with pytest.raises(ValueError):
        validate_host_port("127.0.0.1", 443, allow_private=False)
    assert validate_host_port("[::1]", 443, allow_private=True) == ("::1", 443)
    with pytest.raises(ValueError):
        inspect_tls_endpoint("example.com", 443, timeout=float("nan"))
    with pytest.raises(ValueError):
        inspect_tls_endpoint("example.com", 443, timeout=True)  # type: ignore[arg-type]
    # DNS localhost must be blocked when allow_private=False!
    with pytest.raises(ValueError, match="non-global"):
        inspect_tls_endpoint("localhost", 443, allow_private=False)


def test_exporters_schema_ansi_strip_and_low_risk_grade(tmp_path: Path):
    ws = generate_demo_workspace(tmp_path / "demo")
    findings = scan_repository(ws) + scan_cert_directory(ws)
    assert compute_readiness_summary(findings)["readiness_grade"] == "CRITICAL"

    low_only = [CryptoFinding("PQ013", "AES-128", "source-code", "a b#c.py", 1, "LOW", "QUANTUM_WEAKENED", 1, "m", "rec")]
    assert compute_readiness_summary(low_only)["readiness_grade"] == "LOW_RISK"

    cbom = build_cyclonedx_cbom(findings, "demo")
    assert cbom["$schema"].endswith("bom-1.6.schema.json")
    assert cbom["bomFormat"] == "CycloneDX"
    assert "components" in cbom["metadata"]["tools"]

    sarif = build_sarif(low_only)
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert loc["uri"] == "a%20b%23c.py"
    assert loc["uriBaseId"] == "%SRCROOT%"

    # Full ANSI CSI and OSC escape sequences stripped
    assert sanitize_text("abc\x1b[31mdef\x1b]0;title\x07ghi\u202e") == "abcdefghi"

    out = tmp_path / "out.json"
    atomic_write_text(out, "{}", force=False)
    with pytest.raises(FileExistsError):
        atomic_write_text(out, "{}", force=False)
    atomic_write_text(out, '{"ok":true}', force=True)
    assert json.loads(out.read_text(encoding="utf-8")) == {"ok": True}


def test_cli_end_to_end_clean_json_stdout_and_missing_cert(tmp_path: Path, capsys):
    ws = tmp_path / "ws"
    cbom = tmp_path / "cbom.json"
    sarif = tmp_path / "out.sarif"
    assert cli_main(["demo", "--out", str(ws), "--cbom-out", str(cbom), "--sarif-out", str(sarif)]) == 0
    assert cbom.exists() and sarif.exists()
    assert cli_main(["demo", "--out", str(ws)]) == 1
    assert cli_main(["scan", str(ws), "--fail-on", "HIGH"]) == 2
    assert cli_main(["cert", str(tmp_path / "missing.crt")]) == 1

    # --json + --cbom-out must keep stdout strictly valid JSON (status goes to stderr!)
    cbom2 = tmp_path / "cbom2.json"
    capsys.readouterr()
    assert cli_main(["scan", str(ws), "--json", "--cbom-out", str(cbom2)]) == 0
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert "summary" in parsed and "findings" in parsed
    assert "Wrote CycloneDX" in captured.err
