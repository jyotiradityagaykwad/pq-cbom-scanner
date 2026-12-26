"""CycloneDX 1.6 CBOM and SARIF 2.1.0 exporters."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from . import __version__
from .rules import CryptoFinding, compute_readiness_summary


def build_cyclonedx_cbom(findings: List[CryptoFinding], target: str) -> Dict[str, Any]:
    """Export findings as a CycloneDX 1.6-compatible Cryptographic Bill of Materials (CBOM)."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    components: List[Dict[str, Any]] = []
    for idx, f in enumerate(findings, start=1):
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-{idx:04d}-{f.rule_id}",
                "name": f.algorithm,
                "description": f.recommendation,
                "cryptoProperties": {
                    "assetType": "algorithm" if f.asset_type == "source-code" else "certificate" if f.asset_type == "x509-cert" else "related-crypto-material",
                    "algorithmProperties": {
                        "nistQuantumSecurityLevel": f.nist_security_level,
                    },
                },
                "evidence": {
                    "occurrences": [
                        {
                            "location": f.location,
                            **({"line": f.line} if f.line > 0 else {}),
                        }
                    ]
                },
                "properties": [
                    {"name": "pq-cbom:ruleId", "value": f.rule_id},
                    {"name": "pq-cbom:severity", "value": f.severity},
                    {"name": "pq-cbom:quantumStatus", "value": f.quantum_status},
                    {"name": "pq-cbom:assetType", "value": f.asset_type},
                    {"name": "pq-cbom:cwe", "value": f.cwe},
                    {"name": "pq-cbom:evidence", "value": f.evidence},
                ],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [
                {
                    "vendor": "Cyber Shadow Matrix",
                    "name": "pq-cbom-scanner",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "application",
                "name": target,
            },
            "properties": [
                {"name": "pq-cbom:readinessGrade", "value": compute_readiness_summary(findings)["readiness_grade"]},
            ],
        },
        "components": components,
    }


def _sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def build_sarif(findings: List[CryptoFinding]) -> Dict[str, Any]:
    """Export findings as SARIF 2.1.0 for GitHub Code Scanning & CI pipelines."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.algorithm,
                "shortDescription": {"text": f"{f.algorithm} ({f.quantum_status})"},
                "fullDescription": {"text": f.recommendation},
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
                "properties": {
                    "cwe": f.cwe,
                    "quantumStatus": f.quantum_status,
                    "nistSecurityLevel": f.nist_security_level,
                },
            }

        phys: Dict[str, Any] = {
            "artifactLocation": {"uri": f.location},
        }
        if f.line > 0:
            phys["region"] = {"startLine": f.line}

        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"[{f.severity} / {f.quantum_status}] {f.evidence} — {f.recommendation}"},
                "locations": [{"physicalLocation": phys}],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pq-cbom-scanner",
                        "version": __version__,
                        "informationUri": "https://github.com/jyotiradityagaykwad/pq-cbom-scanner",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
