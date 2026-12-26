"""Kali-native CLI entry point for pq-cbom-scanner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .cert_scanner import CERT_EXTS, scan_cert_file
from .demo import generate_demo_workspace
from .exporters import build_cyclonedx_cbom, build_sarif
from .fs_safe import atomic_write_text, iter_safe_files, sanitize_text
from .repo_scanner import _is_scannable_text, scan_text_file
from .rules import SEVERITY_ORDER, CryptoFinding, compute_readiness_summary
from .ssh_scanner import MAX_SSH_PUB_BYTES, analyze_ssh_pub_text
from .tls_scanner import format_target, inspect_tls_endpoint


def _sort_findings(findings: List[CryptoFinding]) -> List[CryptoFinding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.location, f.line, f.rule_id))


def _scan_dir_single_pass(root: Path, max_files: int = 10_000) -> List[CryptoFinding]:
    """Single safe walk dispatching text, cert, and SSH public-key files cleanly."""
    from .fs_safe import read_bounded_bytes

    root_res = root.resolve()
    findings: List[CryptoFinding] = []
    for p in iter_safe_files(root_res, max_files=max_files):
        if _is_scannable_text(p):
            findings.extend(scan_text_file(p, root_res))
        elif p.suffix.lower() in CERT_EXTS:
            findings.extend(scan_cert_file(p, root_res))
        elif p.suffix.lower() == ".pub" or p.name == "authorized_keys":
            try:
                raw = read_bounded_bytes(p, MAX_SSH_PUB_BYTES)
            except (OSError, ValueError):
                continue
            loc = sanitize_text(p.relative_to(root_res).as_posix(), 300)
            findings.extend(analyze_ssh_pub_text(raw.decode("utf-8", errors="ignore"), loc))
    return _sort_findings(findings)


def _print_table(findings: List[CryptoFinding], target: str) -> None:
    summary = compute_readiness_summary(findings)
    print(f"\npq-cbom-scanner v{__version__} — target: {sanitize_text(target, 200)}")
    print(
        f"Readiness Grade: {summary['readiness_grade']} | "
        f"Findings: {summary['total_findings']} "
        f"(CRIT={summary['severity_counts']['CRITICAL']} "
        f"HIGH={summary['severity_counts']['HIGH']} "
        f"MED={summary['severity_counts']['MEDIUM']} "
        f"LOW={summary['severity_counts']['LOW']} "
        f"INFO={summary['severity_counts']['INFO']})\n"
    )
    for f in findings:
        loc = f"{f.location}:{f.line}" if f.line > 0 else f.location
        print(
            f"  [{f.severity:<8s}] {sanitize_text(f.rule_id, 16)}  "
            f"{sanitize_text(f.algorithm, 28):<28s} {f.quantum_status:<20s} {sanitize_text(loc, 120)}"
        )
        print(f"             -> {sanitize_text(f.recommendation, 180)}")
    print()


def _export_outputs(
    findings: List[CryptoFinding],
    target: str,
    cbom_out: Optional[Path],
    sarif_out: Optional[Path],
    force: bool,
    to_stderr: bool = False,
) -> None:
    stream = sys.stderr if to_stderr else sys.stdout
    if cbom_out:
        cbom = build_cyclonedx_cbom(findings, sanitize_text(target, 200))
        atomic_write_text(cbom_out, json.dumps(cbom, indent=2, allow_nan=False), force=force)
        print(f"Wrote CycloneDX 1.6 CBOM: {sanitize_text(cbom_out, 200)}", file=stream)
    if sarif_out:
        sarif = build_sarif(findings)
        atomic_write_text(sarif_out, json.dumps(sarif, indent=2, allow_nan=False), force=force)
        print(f"Wrote SARIF 2.1.0 report: {sanitize_text(sarif_out, 200)}", file=stream)


def _check_fail_on(findings: List[CryptoFinding], fail_on: str) -> int:
    if fail_on != "NONE":
        cutoff = SEVERITY_ORDER[fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 9) <= cutoff for f in findings):
            return 2
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pq-cbom",
        description="Kali-native Post-Quantum Cryptography (PQC) inventory, CycloneDX 1.6 CBOM, SARIF 2.1.0, and authorized TLS/X.509/SSH auditor.",
    )
    parser.add_argument("--version", action="version", version=f"pq-cbom-scanner {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan a local repo/config folder for source, X.509, and SSH crypto assets.")
    p_scan.add_argument("target", type=Path, help="Authorized directory to scan.")
    p_scan.add_argument("--cbom-out", type=Path, help="Write CycloneDX 1.6 CBOM JSON.")
    p_scan.add_argument("--sarif-out", type=Path, help="Write SARIF 2.1.0 JSON.")
    p_scan.add_argument("--json", action="store_true", help="Print findings as JSON to stdout.")
    p_scan.add_argument("--force", action="store_true", help="Allow overwriting output files.")
    p_scan.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "NONE"], default="NONE")

    p_cert = sub.add_parser("cert", help="Audit a single public X.509 certificate file (.crt/.cer/.pem/.der).")
    p_cert.add_argument("target", type=Path)
    p_cert.add_argument("--json", action="store_true")

    p_tls = sub.add_parser("tls", help="Audit an authorized TLS endpoint's version, cipher, and certificate.")
    p_tls.add_argument("host", type=str)
    p_tls.add_argument("--port", type=int, default=443)
    p_tls.add_argument("--timeout", type=float, default=5.0)
    p_tls.add_argument("--allow-private", action="store_true", help="Allow scanning RFC1918/loopback lab endpoints.")
    p_tls.add_argument("--cbom-out", type=Path)
    p_tls.add_argument("--sarif-out", type=Path)
    p_tls.add_argument("--json", action="store_true")
    p_tls.add_argument("--force", action="store_true")
    p_tls.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "NONE"], default="NONE")

    p_demo = sub.add_parser("demo", help="Generate a synthetic vulnerable-vs-PQC workspace and scan it.")
    p_demo.add_argument("--out", type=Path, default=Path("demo_workspace"))
    p_demo.add_argument("--cbom-out", type=Path)
    p_demo.add_argument("--sarif-out", type=Path)
    p_demo.add_argument("--force", action="store_true")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "scan":
            findings = _scan_dir_single_pass(args.target)
            if args.json:
                print(json.dumps({"summary": compute_readiness_summary(findings), "findings": [f.to_dict() for f in findings]}, indent=2, allow_nan=False))
            else:
                _print_table(findings, str(args.target))
            _export_outputs(findings, str(args.target), args.cbom_out, args.sarif_out, args.force, to_stderr=args.json)
            return _check_fail_on(findings, args.fail_on)

        if args.cmd == "cert":
            findings = _sort_findings(scan_cert_file(args.target, strict=True))
            if args.json:
                print(json.dumps([f.to_dict() for f in findings], indent=2, allow_nan=False))
            else:
                _print_table(findings, str(args.target))
            return 0

        if args.cmd == "tls":
            findings = _sort_findings(inspect_tls_endpoint(args.host, args.port, args.timeout, allow_private=args.allow_private))
            target_lbl = format_target(args.host.strip("[]"), args.port)
            if args.json:
                print(json.dumps({"summary": compute_readiness_summary(findings), "findings": [f.to_dict() for f in findings]}, indent=2, allow_nan=False))
            else:
                _print_table(findings, target_lbl)
            _export_outputs(findings, target_lbl, args.cbom_out, args.sarif_out, args.force, to_stderr=args.json)
            return _check_fail_on(findings, args.fail_on)

        if args.cmd == "demo":
            ws = generate_demo_workspace(args.out)
            findings = _scan_dir_single_pass(ws)
            _print_table(findings, str(ws))
            _export_outputs(findings, str(ws), args.cbom_out, args.sarif_out, args.force)
            return 0

    except (ValueError, FileNotFoundError, FileExistsError, OSError) as exc:
        print(f"ERROR: {sanitize_text(exc, 240)}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
