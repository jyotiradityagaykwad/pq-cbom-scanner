# pq-cbom-scanner — Post-Quantum Crypto Inventory & CBOM Auditor

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >= 3.10](https://img.shields.io/badge/Python-%3E%3D3.10-brightgreen.svg)](pyproject.toml)

**Author:** Jyotiraditya Gaykwad ([ORCID: `0009-0004-2679-378X`](https://orcid.org/0009-0004-2679-378X)) — Cyber Shadow Matrix (MSME-Registered), Faizpur, Maharashtra, India

A **Kali-native, defensive CLI** that builds a **Post-Quantum Cryptography (PQC) inventory** across source code, configs, X.509 certificates, OpenSSH public keys, and authorized TLS endpoints — exporting **CycloneDX 1.6 CBOM JSON** and **SARIF 2.1.0** for GitHub Code Scanning.

Only **one** runtime dependency: `cryptography` (standard on Kali Linux).

---

## Install (Kali Linux / Linux / Windows)

```bash
git clone https://github.com/jyotiradityagaykwad/pq-cbom-scanner.git
cd pq-cbom-scanner
pip install -e ".[dev]"
```

---

## Quickstart

```bash
# Run the built-in vulnerable-vs-PQC demo (zero real secrets)
pq-cbom demo --out demo_workspace --cbom-out cbom.json --sarif-out report.sarif

# Scan your own repository & fail CI on CRITICAL/HIGH classical breaks
pq-cbom scan ./my-app --cbom-out cbom.json --sarif-out report.sarif --fail-on HIGH

# Audit a single public X.509 certificate
pq-cbom cert ./certs/server.crt

# Audit an authorized TLS endpoint (private/loopback IPs blocked unless --allow-private)
pq-cbom tls example.com --port 443
```

---

## Security & Privacy Guarantees
- **Never reads or logs private keys** (`PRIVATE KEY` blocks are skipped in source, X.509, and SSH scanners).
- **Safe traversal:** Skips symlinks and Windows NTFS junctions; enforces per-file size caps.
- **Atomic non-symlink writes:** Refuses to overwrite existing CBOM/SARIF outputs unless `--force` is passed.
- **ANSI/control-char sanitization:** Strips terminal escape sequences from untrusted filenames/metadata.
- **Strict authorized scope:** `tls` validates hostnames/ports and blocks RFC1918/loopback targets unless `--allow-private` is explicitly passed.

See [METHODOLOGY.md](METHODOLOGY.md) for rule definitions and honest limitations.
