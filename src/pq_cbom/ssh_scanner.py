"""OpenSSH public-key PQC vulnerability auditor (supports authorized_keys options)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional

from cryptography.hazmat.primitives.serialization import load_ssh_public_key

from .cert_scanner import classify_public_key
from .fs_safe import iter_safe_files, read_bounded_bytes, sanitize_text
from .rules import CryptoFinding

MAX_SSH_PUB_BYTES = 1 * 1024 * 1024  # 1 MiB supports large authorized_keys files
_KEYTYPE_RE = re.compile(r"^(?:ssh-|ecdsa-sha2-|sk-)")


def _extract_ssh_key_tokens(line: str) -> Optional[str]:
    """Strip optional authorized_keys prefix options (respecting quotes/escapes)."""
    i = 0
    n = len(line)
    in_quotes = False
    escaped = False
    while i < n:
        ch = line[i]
        if in_quotes:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            i += 1
            continue
        if ch == '"':
            in_quotes = True
            i += 1
            continue
        if ch.isspace():
            rest = line[i:].lstrip()
            parts = rest.split()
            if len(parts) >= 2 and _KEYTYPE_RE.match(parts[0]):
                return f"{parts[0]} {parts[1]}"
            i += 1
            continue
        i += 1
    parts = line.split()
    if len(parts) >= 2 and _KEYTYPE_RE.match(parts[0]):
        return f"{parts[0]} {parts[1]}"
    return None


def analyze_ssh_pub_text(text: str, location: str) -> List[CryptoFinding]:
    """Audit OpenSSH public keys (`.pub` or `authorized_keys`), skipping private keys."""
    findings: List[CryptoFinding] = []
    in_priv_block = False
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if "BEGIN " in upper and "PRIVATE KEY" in upper:
            in_priv_block = "END " not in upper
            continue
        if "END " in upper and "PRIVATE KEY" in upper:
            in_priv_block = False
            continue
        if in_priv_block:
            continue

        key_blob = _extract_ssh_key_tokens(line)
        if not key_blob:
            continue
        try:
            pub = load_ssh_public_key(key_blob.encode("ascii"))
        except Exception:
            continue

        rule_id, algo, sev, level, rec = classify_public_key(pub)
        if algo.startswith("RSA-"):
            rec += " Prefer ssh-ed25519 or OpenSSH hybrid PQC key exchange (mlkem768x25519 / sntrup761x25519)."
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
