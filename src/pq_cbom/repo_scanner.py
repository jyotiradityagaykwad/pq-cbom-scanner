"""Static source-code and configuration cryptographic algorithm scanner."""

from __future__ import annotations

from pathlib import Path
from typing import List, Set

from .fs_safe import iter_safe_files, read_bounded_bytes, sanitize_text
from .rules import SOURCE_RULES, CryptoFinding

MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per source/config file
MAX_FINDINGS_PER_FILE = 50

TEXT_EXTS: Set[str] = {
    ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx",
    ".go", ".rs", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cs",
    ".rb", ".php", ".sh", ".ps1",
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json", ".xml", ".env",
}
SPECIAL_FILENAMES: Set[str] = {"nginx.conf", "sshd_config", "ssl.conf", "Dockerfile", "Caddyfile"}


def _is_scannable_text(path: Path) -> bool:
    return path.suffix.lower() in TEXT_EXTS or path.name in SPECIAL_FILENAMES


def scan_text_file(path: Path, root: Path) -> List[CryptoFinding]:
    """Scan a single UTF-8 source/config file without logging secret key blocks."""
    try:
        raw = read_bounded_bytes(path, MAX_TEXT_FILE_BYTES)
    except (OSError, ValueError):
        return []
    # Skip binary blobs disguised with text extensions
    if b"\x00" in raw[:4096]:
        return []

    rel = sanitize_text(path.relative_to(root).as_posix(), 300)
    text = raw.decode("utf-8", errors="ignore")
    findings: List[CryptoFinding] = []
    in_priv_block = False

    for line_no, line in enumerate(text.splitlines(), start=1):
        upper = line.upper()
        if "PRIVATE KEY-----" in upper:
            in_priv_block = "BEGIN " in upper
            continue
        if in_priv_block:
            continue
        stripped = line.strip()
        if not stripped:
            continue

        for rule in SOURCE_RULES:
            if rule.pattern.search(stripped):
                snippet = sanitize_text(stripped, 120)
                findings.append(
                    CryptoFinding(
                        rule_id=rule.rule_id,
                        algorithm=rule.algorithm,
                        asset_type="source-code",
                        location=rel,
                        line=line_no,
                        severity=rule.severity,
                        quantum_status=rule.quantum_status,
                        nist_security_level=rule.nist_level,
                        evidence=snippet,
                        recommendation=rule.recommendation,
                        cwe=rule.cwe,
                    )
                )
                if len(findings) >= MAX_FINDINGS_PER_FILE:
                    return findings
    return findings


def scan_repository(root: Path, max_files: int = 10_000) -> List[CryptoFinding]:
    """Scan an authorized repository or configuration folder for crypto assets."""
    root_res = root.resolve()
    findings: List[CryptoFinding] = []
    for p in iter_safe_files(root_res, max_files=max_files):
        if _is_scannable_text(p):
            findings.extend(scan_text_file(p, root_res))
    return findings
