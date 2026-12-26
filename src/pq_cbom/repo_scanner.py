"""Static source-code and configuration cryptographic algorithm scanner."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Set

from .fs_safe import iter_safe_files, read_bounded_bytes, sanitize_text
from .rules import SEVERITY_ORDER, SOURCE_RULES, CryptoFinding, nist_level_for_token

MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024
MAX_FINDINGS_PER_FILE = 50
MAX_LINE_SCAN_CHARS = 16_384

TEXT_EXTS: Set[str] = {
    ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx",
    ".go", ".rs", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cs",
    ".rb", ".php", ".sh", ".ps1",
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json", ".xml", ".env",
}
SPECIAL_FILENAMES_LOWER: Set[str] = {"nginx.conf", "sshd_config", "ssl.conf", "dockerfile", "caddyfile"}

# Anchored PEM/PGP private key header/footer patterns (prevents string-ref blinding!)
_PRIV_BEGIN_RE = re.compile(r"^\s*-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----\s*$", re.IGNORECASE)
_PRIV_END_RE = re.compile(r"^\s*-----END\s+[A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----\s*$", re.IGNORECASE)
_PUTTY_PRIV_RE = re.compile(r"^\s*PuTTY-User-Key-File-\d+:", re.IGNORECASE)
_QUOTED_LIT_RE = re.compile(r"""(['"])(?:\\.|(?!\1).){8,}\1""")


def _is_scannable_text(path: Path) -> bool:
    name_l = path.name.lower()
    return path.suffix.lower() in TEXT_EXTS or name_l in SPECIAL_FILENAMES_LOWER or name_l.startswith("dockerfile.")


def _decode_text(raw: bytes) -> str | None:
    """Decode UTF-8 or BOM-marked UTF-16/UTF-32 text; skip binary blobs."""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="ignore")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="ignore")


def _redact_evidence(matched: str) -> str:
    """Emit minimal matched token (masks inline string literals to prevent secret leaks)."""
    cleaned = _QUOTED_LIT_RE.sub(lambda m: f"{m.group(1)}<redacted>{m.group(1)}", matched)
    return sanitize_text(cleaned, 100)


def scan_text_file(path: Path, root: Path) -> List[CryptoFinding]:
    """Scan a single text source/config file without leaking private keys or inline secrets."""
    try:
        raw = read_bounded_bytes(path, MAX_TEXT_FILE_BYTES)
    except (OSError, ValueError):
        return []
    text = _decode_text(raw)
    if text is None:
        return []

    rel = sanitize_text(path.relative_to(root).as_posix(), 300)
    findings: List[CryptoFinding] = []
    in_priv_block = False

    # Use \n / \r\n splitting so line numbers match editors & SARIF
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for line_no, line in enumerate(lines, start=1):
        # Skip PuTTY private key files entirely
        if line_no == 1 and _PUTTY_PRIV_RE.match(line):
            return []
        if _PRIV_BEGIN_RE.match(line):
            in_priv_block = True
            continue
        if _PRIV_END_RE.match(line):
            in_priv_block = False
            continue
        if in_priv_block:
            continue
        # Skip lines containing inline escaped PEM private key blocks
        upper = line.upper()
        if "BEGIN " in upper and "PRIVATE KEY" in upper and "END " in upper:
            continue

        stripped = line.strip()
        if not stripped:
            continue
        scan_slice = stripped[:MAX_LINE_SCAN_CHARS]

        for rule in SOURCE_RULES:
            m = rule.pattern.search(scan_slice)
            if not m:
                continue
            matched = m.group(0)
            nist_lvl = nist_level_for_token(rule.rule_id, matched) if rule.nist_level > 0 else 0
            findings.append(
                CryptoFinding(
                    rule_id=rule.rule_id,
                    algorithm=rule.algorithm,
                    asset_type="source-code",
                    location=rel,
                    line=line_no,
                    severity=rule.severity,
                    quantum_status=rule.quantum_status,
                    nist_security_level=nist_lvl,
                    evidence=f"match={_redact_evidence(matched)}",
                    recommendation=rule.recommendation,
                    cwe=rule.cwe,
                )
            )

    # Sort by severity BEFORE capping so INFO/LOW hits can never hide CRITICAL MD5/RC4!
    if len(findings) > MAX_FINDINGS_PER_FILE:
        findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line, f.rule_id))
        findings = findings[:MAX_FINDINGS_PER_FILE]
    return findings


def scan_repository(root: Path, max_files: int = 10_000) -> List[CryptoFinding]:
    root_res = root.resolve()
    findings: List[CryptoFinding] = []
    for p in iter_safe_files(root_res, max_files=max_files):
        if _is_scannable_text(p):
            findings.extend(scan_text_file(p, root_res))
    return findings
