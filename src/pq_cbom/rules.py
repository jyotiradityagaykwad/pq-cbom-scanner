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
    asset_type: str           # "source-code" | "x509-cert" | "ssh-public-key" | "tls-endpoint"
    location: str             # relative path or host:port
    line: int                 # 1-based line number, or 0 for non-text assets
    severity: str             # CRITICAL | HIGH | MEDIUM | LOW | INFO
    quantum_status: str       # BROKEN_CLASSICAL | QUANTUM_VULNERABLE | QUANTUM_WEAKENED | PQC_HYBRID_READY | QUANTUM_SAFE
    nist_security_level: int  # 0..5
    evidence: str             # sanitized/redacted match context (never logs private key material)
    recommendation: str
    cwe: str = "CWE-327"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SourceRule:
    rule_id: str
    algorithm: str
    short_name: str
    pattern: re.Pattern[str]
    severity: str
    quantum_status: str
    nist_level: int
    recommendation: str
    cwe: str = "CWE-327"


# Strict linear-time regexes (no `.*` / `[^;\n]*` backtracking -> ReDoS-safe).
# Word boundaries placed per branch (never trailing `\b` after `(`, `'`, `"`, or `_`).
SOURCE_RULES: List[SourceRule] = [
    SourceRule(
        rule_id="PQ001",
        algorithm="MD5",
        short_name="WeakHashMD5",
        pattern=re.compile(
            r"\bhashlib\.md5\b|\bmd5\s*\(|\bcreateHash\s*\(\s*['\"]md5['\"]|"
            r"\bMessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]|\bEVP_md5\b|\bMD5_CTX\b",
            re.IGNORECASE,
        ),
        severity="CRITICAL",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace MD5 with SHA-256 or SHA-3-256 (integrity) or Argon2id/scrypt (passwords).",
        cwe="CWE-328",
    ),
    SourceRule(
        rule_id="PQ002",
        algorithm="SHA-1",
        short_name="WeakHashSHA1",
        pattern=re.compile(
            r"\bhashlib\.sha1\b|\bsha1\s*\(|\bcreateHash\s*\(\s*['\"]sha-?1['\"]|"
            r"\bMessageDigest\.getInstance\s*\(\s*['\"]SHA-?1['\"]|\bEVP_sha1\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace SHA-1 with SHA-256, SHA-384, or SHA-3-256.",
        cwe="CWE-328",
    ),
    SourceRule(
        rule_id="PQ003",
        algorithm="DES/3DES",
        short_name="LegacyCipherDES",
        pattern=re.compile(
            r"\b(?:DES3|3DES|TripleDES|DESede|DES[-_](?:CBC|ECB)|EVP_des_[a-z0-9_]+)\b",
            re.IGNORECASE,
        ),
        severity="CRITICAL",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace DES/3DES with AES-256-GCM or ChaCha20-Poly1305.",
    ),
    SourceRule(
        rule_id="PQ004",
        algorithm="RC4",
        short_name="LegacyCipherRC4",
        pattern=re.compile(r"\b(?:ARC4|RC4|EVP_rc4[a-z0-9_]*)\b", re.IGNORECASE),
        severity="CRITICAL",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace RC4 immediately with AES-256-GCM or ChaCha20-Poly1305.",
    ),
    SourceRule(
        rule_id="PQ005",
        algorithm="AES-ECB",
        short_name="InsecureModeECB",
        pattern=re.compile(r"\b(?:MODE_ECB|AES[_/-]ECB)\b", re.IGNORECASE),
        severity="HIGH",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Replace ECB mode with authenticated AES-256-GCM (unique 96-bit nonce + AAD).",
        cwe="CWE-327",
    ),
    SourceRule(
        rule_id="PQ010",
        algorithm="RSA",
        short_name="QuantumVulnerableRSA",
        pattern=re.compile(
            r"\brsa\.generate_private_key\b|\bRSA\.generate\b|"
            r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]rsa['\"]|\bRSA_generate_key\b|"
            r"\bKeyPairGenerator\.getInstance\s*\(\s*['\"]RSA['\"]",
            re.IGNORECASE,
        ),
        severity="HIGH",
        quantum_status="QUANTUM_VULNERABLE",
        nist_level=0,
        recommendation="Migrate RSA (Shor-vulnerable, HNDL risk) to hybrid X25519+ML-KEM-768 (FIPS 203) or Ed25519+ML-DSA-65 (FIPS 204).",
    ),
    SourceRule(
        rule_id="PQ011",
        algorithm="ECDH/X25519-Classical",
        short_name="QuantumVulnerableECDH",
        pattern=re.compile(
            r"\bX25519PrivateKey\.generate\b|\bec\.ECDH\s*\(|\bcreateECDH\s*\(|"
            r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"](?:ec|ecdh|x25519|x448)['\"]",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        quantum_status="QUANTUM_VULNERABLE",
        nist_level=0,
        recommendation="Long-term confidentiality faces Harvest-Now-Decrypt-Later (HNDL). Hybridize with ML-KEM-768 (FIPS 203).",
    ),
    SourceRule(
        rule_id="PQ012",
        algorithm="ECDSA/Ed25519-Classical",
        short_name="QuantumVulnerableSignature",
        pattern=re.compile(
            r"\bec\.ECDSA\s*\(|\bEd25519PrivateKey\.generate\b|\bDSA\.generate\b|\bdsa\.generate_private_key\b",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        quantum_status="QUANTUM_VULNERABLE",
        nist_level=0,
        recommendation="For long-lived signatures (firmware, PKI, archives), hybridize with ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205).",
    ),
    SourceRule(
        rule_id="PQ013",
        algorithm="AES-128",
        short_name="GroverWeakenedAES128",
        pattern=re.compile(r"\b(?:AES[-_]128[-_](?:GCM|CBC|CTR)|aes-128-gcm|aes-128-cbc)\b", re.IGNORECASE),
        severity="LOW",
        quantum_status="QUANTUM_WEAKENED",
        nist_level=1,
        recommendation="Grover's algorithm halves symmetric margin (~64-bit). Upgrade sensitive long-term data to AES-256-GCM.",
    ),
    SourceRule(
        rule_id="PQ014",
        algorithm="TLS-1.0/1.1",
        short_name="DeprecatedTLSProtocol",
        # Negative lookahead guarantees TLSv1.2 and TLSv1.3 NEVER match!
        pattern=re.compile(
            r"(?<![A-Za-z0-9_])(?:TLSv1(?:\.[01])?(?![.\d_])|PROTOCOL_TLSv1(?:_[01])?(?!\w)|SSLv[23](?!\w))",
            re.IGNORECASE,
        ),
        severity="CRITICAL",
        quantum_status="BROKEN_CLASSICAL",
        nist_level=0,
        recommendation="Disable SSLv2/SSLv3/TLS 1.0/1.1; enforce TLS 1.3 with hybrid X25519MLKEM768 group support.",
        cwe="CWE-326",
    ),
    SourceRule(
        rule_id="PQ020",
        algorithm="ML-KEM (FIPS 203)",
        short_name="PostQuantumMLKEM",
        pattern=re.compile(
            r"\b(?:MLKEM(?:512|768|1024)|ML-KEM-(?:512|768|1024)|X25519MLKEM768|mlkem768x25519|sntrup761x25519)\b",
            re.IGNORECASE,
        ),
        severity="INFO",
        quantum_status="PQC_HYBRID_READY",
        nist_level=3,
        recommendation="Post-quantum KEM detected (FIPS 203 / hybrid). Ensure hybrid pairing and authenticated AEAD.",
        cwe="CWE-000",
    ),
    SourceRule(
        rule_id="PQ021",
        algorithm="ML-DSA/SLH-DSA (FIPS 204/205)",
        short_name="PostQuantumSignature",
        pattern=re.compile(r"\b(?:MLDSA(?:44|65|87)|ML-DSA-(?:44|65|87)|SLH-DSA(?:-(?:128|192|256)[sf])?)\b", re.IGNORECASE),
        severity="INFO",
        quantum_status="PQC_HYBRID_READY",
        nist_level=3,
        recommendation="Post-quantum signature algorithm detected (FIPS 204/205). Pin verifier public keys out-of-band.",
        cwe="CWE-000",
    ),
    SourceRule(
        rule_id="PQ022",
        algorithm="AES-256-GCM / ChaCha20",
        short_name="SymmetricAEAD",
        pattern=re.compile(r"\bAESGCM\s*\(|\b(?:AES-256-GCM|aes-256-gcm|ChaCha20Poly1305)\b", re.IGNORECASE),
        severity="INFO",
        quantum_status="QUANTUM_SAFE",
        nist_level=5,
        recommendation="AEAD cipher detected. Ensure 256-bit key for Grover margin, unique nonces, and strict AAD binding.",
        cwe="CWE-000",
    ),
]


def nist_level_for_token(rule_id: str, matched: str) -> int:
    """Return exact NIST quantum security level for parameterized PQC/AEAD tokens."""
    u = matched.upper()
    if rule_id == "PQ020":
        if "512" in u:
            return 1
        if "1024" in u:
            return 5
        return 3
    if rule_id == "PQ021":
        if "44" in u:
            return 2
        if "128" in u:
            return 1
        if "87" in u or "256" in u:
            return 5
        return 3
    if rule_id == "PQ022":
        return 5 if ("256" in u or "CHACHA" in u) else 3
    return 0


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
    elif sev_counts["LOW"] > 0 or status_counts["QUANTUM_WEAKENED"] > 0:
        grade = "LOW_RISK"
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
