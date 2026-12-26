"""Post-Quantum Cryptography (PQC) risk taxonomy & NIST migration rules."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, List

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
QUANTUM_STATUSES = {
    "BROKEN_CLASSICAL",
    "QUANTUM_VULNERABLE",
    "QUANTUM_WEAKENED",
    "PQC_HYBRID_READY",
    "QUANTUM_SAFE",
    "UNKNOWN",
}


@dataclass
class CryptoFinding:
    rule_id: str
    algorithm: str
    asset_type: str          # "source-code" | "x509-cert" | "ssh-public-key" | "tls-endpoint"
    location: str            # relative path or host:port
    line: int                # 1-based line number, or 0 for non-text assets
    severity: str            # CRITICAL | HIGH | MEDIUM | LOW | INFO
    quantum_status: str      # BROKEN_CLASSICAL | QUANTUM_VULNERABLE | QUANTUM_WEAKENED | PQC_HYBRID_READY | QUANTUM_SAFE
    nist_security_level: int # 0..5
    evidence: str            # short sanitized snippet/description (never logs private key material)
    recommendation: str
    cwe: str = "CWE-327"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SourceRule:
    rule_id: str
    algorithm: str
    pattern: re.Pattern[str]
    severity: str
    quantum_status: str
    nist_level: int
    recommendation: str
    cwe: str = "CWE-327"


# Linear-time, word-bounded patterns (no nested backtracking quantifiers -> ReDoS-safe)
SOURCE_RULES: List[SourceRule] = [
    SourceRule(
        rule_id="PQ001",
        algorithm="MD5",
        pattern=re.compile(r"\b(?:hashlib\.md5|md5\s*\(|createHash\s*\(\s*['\"]md5['\"]|MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]|EVP_md5|MD5_CTX)\b", re.IGNORECASE),
        severity="CRITICAL",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace MD5 with SHA-256 or SHA-3-256 (integrity) or Argon2id/scrypt (passwords).",
        cwe="CWE-328",
    ),
    SourceRule(
        rule_id="PQ002",
        algorithm="SHA-1",
        pattern=re.compile(r"\b(?:hashlib\.sha1|sha1\s*\(|createHash\s*\(\s*['\"]sha-?1['\"]|MessageDigest\.getInstance\s*\(\s*['\"]SHA-?1['\"]|EVP_sha1)\b", re.IGNORECASE),
        severity="HIGH",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace SHA-1 with SHA-256, SHA-384, or SHA-3-256.",
        cwe="CWE-328",
    ),
    SourceRule(
        rule_id="PQ003",
        algorithm="DES/3DES",
        pattern=re.compile(r"\b(?:DES3|3DES|TripleDES|DESede|DES_CBC|DES_ECB|EVP_des_)\b", re.IGNORECASE),
        severity="CRITICAL",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace DES/3DES with AES-256-GCM or ChaCha20-Poly1305.",
    ),
    SourceRule(
        rule_id="PQ004",
        algorithm="RC4",
        pattern=re.compile(r"\b(?:ARC4|RC4|EVP_rc4)\b", re.IGNORECASE),
        severity="CRITICAL",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace RC4 immediately with AES-256-GCM or ChaCha20-Poly1305.",
    ),
    SourceRule(
        rule_id="PQ005",
        algorithm="AES-ECB",
        pattern=re.compile(r"\b(?:MODE_ECB|AES[_/-]ECB|AES/ECB/)\b", re.IGNORECASE),
        severity="HIGH",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace ECB mode with authenticated AES-256-GCM (unique 96-bit nonce + AAD).",
        cwe="CWE-327",
    ),
    SourceRule(
        rule_id="PQ010",
        algorithm="RSA",
        pattern=re.compile(r"\b(?:rsa\.generate_private_key|RSA\.generate|generateKeyPair\s*\(\s*['\"]rsa['\"]|RSA_generate_key|KeyPairGenerator\.getInstance\s*\(\s*['\"]RSA['\"])\b", re.IGNORECASE),
        severity="HIGH",
        quantum_status="QUANTUM_VULNERABLE",
        nist_level=0,
        recommendation="Plan migration from RSA (Shor-vulnerable, HNDL risk) to hybrid X25519+ML-KEM-768 (FIPS 203) for KEM or Ed25519+ML-DSA-65 (FIPS 204) for signatures.",
    ),
    SourceRule(
        rule_id="PQ011",
        algorithm="ECDH/X25519-Classical",
        pattern=re.compile(r"\b(?:X25519PrivateKey\.generate|ec\.ECDH\s*\(|createECDH\s*\(|generateKeyPair.*ecdh)\b", re.IGNORECASE),
        severity="MEDIUM",
        quantum_status="QUANTUM_VULNERABLE",
        nist_level=0,
        recommendation="Long-term confidentiality faces Harvest-Now-Decrypt-Later (HNDL). Wrap or hybridize with ML-KEM-768 (FIPS 203).",
    ),
    SourceRule(
        rule_id="PQ012",
        algorithm="ECDSA/Ed25519-Classical",
        pattern=re.compile(r"\b(?:ec\.ECDSA\s*\(|Ed25519PrivateKey\.generate|DSA\.generate|dsa\.generate_private_key)\b", re.IGNORECASE),
        severity="MEDIUM",
        quantum_status="QUANTUM_VULNERABLE",
        nist_level=0,
        recommendation="For long-lived signatures (firmware, PKI, archives), hybridize with ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205).",
    ),
    SourceRule(
        rule_id="PQ013",
        algorithm="AES-128",
        pattern=re.compile(r"\b(?:AES[-_]128[-_](?:GCM|CBC|CTR)|aes-128-gcm|aes-128-cbc)\b", re.IGNORECASE),
        severity="LOW",
        quantum_status="QUANTUM_WEAKENED",
        nist_level=1,
        recommendation="Grover's algorithm halves symmetric key margin (~64-bit). Upgrade sensitive long-term data to AES-256-GCM.",
    ),
    SourceRule(
        rule_id="PQ014",
        algorithm="TLS-1.0/1.1",
        pattern=re.compile(r"\b(?:TLSv1(?:\.0|\.1)?|PROTOCOL_TLSv1(?:_1)?|SSLv2|SSLv3|ssl_protocols\s+[^;\n]*(?:TLSv1(?:\s|;)|TLSv1\.1|SSLv[23]))\b", re.IGNORECASE),
        severity="CRITICAL",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Disable SSLv2/SSLv3/TLS 1.0/1.1; enforce TLS 1.3 with hybrid X25519MLKEM768 group support.",
        cwe="CWE-326",
    ),
    SourceRule(
        rule_id="PQ020",
        algorithm="ML-KEM (FIPS 203)",
        pattern=re.compile(r"\b(?:MLKEM(?:512|768|1024)|ML-KEM-(?:512|768|1024)|X25519MLKEM768)\b", re.IGNORECASE),
        severity="INFO",
        quantum_status="PQC_HYBRID_READY",
        nist_level=3,
        recommendation="Post-quantum KEM detected (FIPS 203). Ensure hybrid pairing, proper key sizes, and authenticated AEAD.",
        cwe="CWE-000",
    ),
    SourceRule(
        rule_id="PQ021",
        algorithm="ML-DSA/SLH-DSA (FIPS 204/205)",
        pattern=re.compile(r"\b(?:MLDSA(?:44|65|87)|ML-DSA-(?:44|65|87)|SLH-DSA)\b", re.IGNORECASE),
        severity="INFO",
        quantum_status="PQC_HYBRID_READY",
        nist_level=3,
        recommendation="Post-quantum signature algorithm detected (FIPS 204/205). Pin verifier public keys out-of-band.",
        cwe="CWE-000",
    ),
    SourceRule(
        rule_id="PQ022",
        algorithm="AES-256-GCM / ChaCha20",
        pattern=re.compile(r"\b(?:AESGCM\s*\(|AES-256-GCM|aes-256-gcm|ChaCha20Poly1305)\b", re.IGNORECASE),
        severity="INFO",
        quantum_status="QUANTUM_SAFE",
        nist_level=5,
        recommendation="256-bit AEAD cipher detected (quantum-resistant symmetric margin). Ensure unique nonces and strict AAD binding.",
        cwe="CWE-000",
    ),
]


def compute_readiness_summary(findings: List[CryptoFinding]) -> Dict[str, Any]:
    """Summarize findings into counts and an overall PQC readiness verdict."""
    sev_counts = {k: 0 for k in SEVERITY_ORDER}
    status_counts = {k: 0 for k in QUANTUM_STATUSES}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        status_counts[f.quantum_status] = status_counts.get(f.quantum_status, 0) + 1

    if sev_counts["CRITICAL"] > 0:
        grade = "CRITICAL"
    elif sev_counts["HIGH"] > 0:
        grade = "HIGH_RISK"
    elif sev_counts["MEDIUM"] > 0:
        grade = "TRANSITION_NEEDED"
    elif status_counts["PQC_HYBRID_READY"] > 0 or status_counts["QUANTUM_SAFE"] > 0:
        grade = "PQC_READY"
    else:
        grade = "CLEAN_OR_UNSCANNED"

    return {
        "total_findings": len(findings),
        "severity_counts": sev_counts,
        "quantum_status_counts": status_counts,
        "readiness_grade": grade,
    }
