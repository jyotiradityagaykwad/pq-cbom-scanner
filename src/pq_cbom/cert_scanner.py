"""X.509 certificate and public-key PQC vulnerability auditor."""

from __future__ import annotations

import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Set

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.hashes import MD5, SHA1, SHA224, SHA256, SHA384, SHA512

from .fs_safe import iter_safe_files, read_bounded_bytes, sanitize_text
from .rules import CryptoFinding

# Suppress deprecation warning when checking legacy DSA public keys on loaded certs
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from cryptography.hazmat.primitives.asymmetric import dsa

MAX_CERT_BYTES = 2 * 1024 * 1024  # 2 MiB (accommodates CA bundles)
MAX_CERTS_PER_FILE = 500
CERT_EXTS: Set[str] = {".crt", ".cer", ".pem", ".der"}


def classify_public_key(pub_key: object) -> tuple[str, str, str, int, str]:
    """Return (rule_id, algorithm, severity, nist_level, recommendation) for a public key."""
    cls_name = type(pub_key).__name__
    u = cls_name.upper()
    if "MLKEM" in u:
        lvl = 1 if "512" in u else (5 if "1024" in u else 3)
        return ("PQ201", cls_name.replace("PublicKey", ""), "INFO", lvl, "FIPS 203 ML-KEM key detected (quantum-resistant).")
    if "MLDSA" in u:
        lvl = 2 if "44" in u else (5 if "87" in u else 3)
        return ("PQ202", cls_name.replace("PublicKey", ""), "INFO", lvl, "FIPS 204 ML-DSA key detected (quantum-resistant).")
    if "SLHDSA" in u:
        lvl = 1 if "128" in u else (5 if "256" in u else 3)
        return ("PQ202", cls_name.replace("PublicKey", ""), "INFO", lvl, "FIPS 205 SLH-DSA key detected (quantum-resistant).")

    if isinstance(pub_key, rsa.RSAPublicKey):
        bits = pub_key.key_size
        if bits < 2048:
            return ("PQ101", f"RSA-{bits}", "CRITICAL", 0, f"RSA-{bits} is classically weak AND Shor-vulnerable. Replace with hybrid Ed25519+ML-DSA-65 or X25519+ML-KEM-768.")
        if bits < 3072:
            return ("PQ102", f"RSA-{bits}", "HIGH", 0, f"RSA-{bits} is vulnerable to future CRQCs (Shor's algorithm). Migrate to ML-KEM-768 / ML-DSA-65 hybrid.")
        return ("PQ103", f"RSA-{bits}", "MEDIUM", 0, f"RSA-{bits} has stronger classical margin but remains Shor-vulnerable. Plan hybrid PQC transition.")

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        if isinstance(pub_key, dsa.DSAPublicKey):
            return ("PQ104", f"DSA-{pub_key.key_size}", "CRITICAL", 0, "DSA is deprecated and Shor-vulnerable. Replace with Ed25519+ML-DSA-65 (FIPS 204).")

    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        curve = pub_key.curve.name
        bits = pub_key.key_size
        if bits < 256:
            return ("PQ105", f"EC-{curve}", "CRITICAL", 0, f"Weak curve {curve} (<256-bit) and Shor-vulnerable. Migrate to P-256/Ed25519 + ML-DSA-65.")
        return ("PQ106", f"EC-{curve}", "MEDIUM", 0, f"Classical elliptic-curve key ({curve}) is Shor-vulnerable. Plan hybrid ML-KEM-768 / ML-DSA-65 upgrade.")

    if isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return ("PQ107", cls_name.replace("PublicKey", ""), "MEDIUM", 0, "Modern classical signature key, but Shor-vulnerable for long-term archives. Hybridize with ML-DSA-65 (FIPS 204).")

    if isinstance(pub_key, (x25519.X25519PublicKey, x448.X448PublicKey)):
        return ("PQ108", cls_name.replace("PublicKey", ""), "MEDIUM", 0, "Modern classical KEM key, but faces HNDL quantum risk. Hybridize with ML-KEM-768 (FIPS 203).")

    return ("PQ199", sanitize_text(cls_name, 60), "LOW", 0, "Unrecognized public-key type; verify quantum resistance manually.")


def _audit_single_cert(cert: x509.Certificate, location: str) -> List[CryptoFinding]:
    findings: List[CryptoFinding] = []
    try:
        subj = sanitize_text(cert.subject.rfc4514_string(), 100)
    except Exception:
        subj = "<unparseable>"

    try:
        pub = cert.public_key()
        rule_id, algo, sev, level, rec = classify_public_key(pub)
    except (UnsupportedAlgorithm, ValueError) as exc:
        return [
            CryptoFinding(
                rule_id="PQ199",
                algorithm="UNKNOWN-CERT-KEY",
                asset_type="x509-cert",
                location=location,
                line=0,
                severity="LOW",
                quantum_status="UNKNOWN",
                nist_security_level=0,
                evidence=f"Subject={subj}; unsupported public key ({sanitize_text(exc, 60)})",
                recommendation="Inspect certificate public key manually with OpenSSL 3.5+.",
            )
        ]

    q_status = "PQC_HYBRID_READY" if sev == "INFO" else "QUANTUM_VULNERABLE"
    findings.append(
        CryptoFinding(
            rule_id=rule_id,
            algorithm=algo,
            asset_type="x509-cert",
            location=location,
            line=0,
            severity=sev,
            quantum_status=q_status,
            nist_security_level=level,
            evidence=f"Subject={subj}; public_key={algo}",
            recommendation=rec,
        )
    )

    try:
        sig_hash = cert.signature_hash_algorithm
    except (UnsupportedAlgorithm, ValueError):
        sig_hash = None

    if isinstance(sig_hash, (MD5, SHA1)):
        hname = "MD5" if isinstance(sig_hash, MD5) else "SHA-1"
        findings.append(
            CryptoFinding(
                rule_id="PQ110",
                algorithm=f"X509-SIG-{hname}",
                asset_type="x509-cert",
                location=location,
                line=0,
                severity="CRITICAL",
                quantum_status="BROKEN_CLASSICAL",
                nist_security_level=0,
                evidence=f"Certificate signed with broken hash {hname}",
                recommendation="Re-issue certificate using SHA-256/SHA-384 (and plan ML-DSA hybrid).",
                cwe="CWE-328",
            )
        )
    elif isinstance(sig_hash, SHA224):
        findings.append(
            CryptoFinding(
                rule_id="PQ111",
                algorithm="X509-SIG-SHA224",
                asset_type="x509-cert",
                location=location,
                line=0,
                severity="LOW",
                quantum_status="QUANTUM_WEAKENED",
                nist_security_level=1,
                evidence="Certificate signed with SHA-224",
                recommendation="Upgrade to SHA-256/SHA-384 for stronger post-quantum collision margin.",
            )
        )
    elif isinstance(sig_hash, (SHA256, SHA384, SHA512)):
        pass

    now = datetime.now(timezone.utc)
    if cert.not_valid_after_utc < now:
        findings.append(
            CryptoFinding(
                rule_id="PQ112",
                algorithm="X509-EXPIRED",
                asset_type="x509-cert",
                location=location,
                line=0,
                severity="HIGH",
                quantum_status="UNKNOWN",
                nist_security_level=0,
                evidence=f"Certificate expired on {cert.not_valid_after_utc.strftime('%Y-%m-%d')}",
                recommendation="Rotate and renew certificate immediately.",
                cwe="CWE-298",
            )
        )
    elif cert.not_valid_before_utc > now:
        findings.append(
            CryptoFinding(
                rule_id="PQ113",
                algorithm="X509-NOT-YET-VALID",
                asset_type="x509-cert",
                location=location,
                line=0,
                severity="MEDIUM",
                quantum_status="UNKNOWN",
                nist_security_level=0,
                evidence=f"Certificate not valid until {cert.not_valid_before_utc.strftime('%Y-%m-%d')}",
                recommendation="Verify certificate validity window and host clock synchronization.",
                cwe="CWE-298",
            )
        )
    return findings


def analyze_x509_bytes(data: bytes, location: str) -> List[CryptoFinding]:
    """Parse PEM (including multi-cert bundles) or DER X.509 certificate bytes safely."""
    if b"BEGIN " in data and b"PRIVATE KEY-----" in data:
        return []
    certs: List[x509.Certificate] = []
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            certs = x509.load_pem_x509_certificates(data)[:MAX_CERTS_PER_FILE]
        else:
            certs = [x509.load_der_x509_certificate(data)]
    except Exception:
        return []

    findings: List[CryptoFinding] = []
    for idx, cert in enumerate(certs):
        lbl = location if len(certs) == 1 else f"{location}#cert{idx + 1}"
        findings.extend(_audit_single_cert(cert, lbl))
    return findings


def scan_cert_file(path: Path, root: Path | None = None, strict: bool = False) -> List[CryptoFinding]:
    loc = sanitize_text((path.relative_to(root).as_posix() if root else path.name), 300)
    try:
        raw = read_bounded_bytes(path, MAX_CERT_BYTES)
    except (OSError, ValueError):
        if strict:
            raise
        return []
    return analyze_x509_bytes(raw, loc)


def scan_cert_directory(root: Path, max_files: int = 10_000) -> List[CryptoFinding]:
    root_res = root.resolve()
    findings: List[CryptoFinding] = []
    for p in iter_safe_files(root_res, max_files=max_files):
        if p.suffix.lower() in CERT_EXTS:
            findings.extend(scan_cert_file(p, root_res))
    return findings
