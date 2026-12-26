"""OpenSSH public-key PQC vulnerability auditor (never reads private keys)."""

from __future__ import annotations

from pathlib import Path
from typing import List

from cryptography.hazmat.primitives.serialization import load_ssh_public_key

from .cert_scanner import classify_public_key
from .fs_safe import iter_safe_files, read_bounded_bytes, sanitize_text
from .rules import CryptoFinding

MAX_SSH_PUB_BYTES = 64 * 1024


def analyze_ssh_pub_text(text: str, location: str) -> List[CryptoFinding]:
    """Audit one or more OpenSSH public keys (e.g., `.pub` or `authorized_keys`)."""
    findings: List[CryptoFinding] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "PRIVATE KEY" in line.upper():
            continue
        try:
            pub = load_ssh_public_key(line.encode("ascii", errors="ignore"))
        except Exception:
            continue
        rule_id, algo, sev, level, rec = classify_public_key(pub)
        # SSH-specific note for ssh-rsa SHA-1 risk
        if algo.startswith("RSA-"):
            rec = rec + " Prefer ssh-ed25519 or OpenSSH hybrid post-quantum key exchange (sntrup761x25519 / mlkem768x25519)."
        findings.append(
            CryptoFinding(
                rule_id=rule_id,
                algorithm=f"SSH-{algo}",
                asset_type="ssh-public-key",
                location=location,
                line=line_no,
                severity=sev,
                quantum_status="PQC_HYBRID_READY" if sev == "INFO" else "QUANTUM_VULNERABLE",
                nist_security_level=level,
                evidence=f"OpenSSH public key ({algo}) on line {line_no}",
                recommendation=rec,
            )
        )
    return findings


def scan_ssh_directory(root: Path, max_files: int = 10_000) -> List[CryptoFinding]:
    root_res = root.resolve()
    findings: List[CryptoFinding] = []
    for p in iter_safe_files(root_res, max_files=max_files):
        if p.suffix.lower() == ".pub" or p.name == "authorized_keys":
            try:
                raw = read_bounded_bytes(p, MAX_SSH_PUB_BYTES)
            except (OSError, ValueError):
                continue
            loc = sanitize_text(p.relative_to(root_res).as_posix(), 300)
            findings.extend(analyze_ssh_pub_text(raw.decode("utf-8", errors="ignore"), loc))
    return findings
