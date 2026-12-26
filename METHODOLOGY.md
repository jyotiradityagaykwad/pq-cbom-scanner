# Methodology & Honest Limits (`pq-cbom-scanner v1.0.0`)

## Detection Layers
1. **Source & Config Pattern Scanner (`repo_scanner.py`):** Word-bounded, ReDoS-safe regex rules detecting broken classical algorithms (`MD5`, `SHA-1`, `DES/3DES`, `RC4`, `AES-ECB`, `SSLv2/v3/TLS 1.0/1.1`), Shor-vulnerable asymmetric usage (`RSA`, `DSA`, `ECDH`/`X25519`, `ECDSA`/`Ed25519`), Grover-weakened `AES-128`, and PQC-ready indicators (`ML-KEM` FIPS 203, `ML-DSA` FIPS 204, `SLH-DSA` FIPS 205, `AES-256-GCM`, `ChaCha20-Poly1305`).
2. **X.509 Certificate Auditor (`cert_scanner.py`):** Parses public PEM/DER certificates (ignores private keys), classifies key type & size, detects weak signature hashes (`MD5`, `SHA-1`, `SHA-224`), flags expired certs, and recognizes native `ML-KEM`/`ML-DSA` keys when OpenSSL 3.5+ / `cryptography>=48` exposes them.
3. **OpenSSH Public-Key Auditor (`ssh_scanner.py`):** Parses `.pub` and `authorized_keys` entries (never private keys) and classifies classical vs. PQC risk.
4. **Authorized TLS Endpoint Auditor (`tls_scanner.py`):** Single TLS handshake inspecting negotiated protocol version, symmetric cipher key size, and leaf certificate.

## Honest Limitations
- **Pattern scanning is heuristic (not AST/dataflow analysis):** A regex match can flag comments or test fixtures, and cannot trace dynamically constructed algorithm names.
- **Standard Python `ssl` does not report negotiated TLS 1.3 key-exchange group name directly** (e.g., `X25519MLKEM768` vs `X25519`) across all platforms; pair with `openssl s_client -groups X25519MLKEM768` when verifying edge PQC group negotiation.
- **Readiness grade reflects scanned assets only** — it is not a formal compliance certification or full FIPS 140-3 audit.
