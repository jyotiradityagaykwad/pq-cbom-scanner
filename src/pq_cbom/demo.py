"""Synthetic vulnerable-vs-PQC demo fixture generator for workshops & CI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID


from .fs_safe import is_reparse_or_symlink


def generate_demo_workspace(out_dir: Path) -> Path:
    """Create a fresh synthetic workspace mixing legacy, classical, and PQC-ready artifacts."""
    if out_dir.exists() and is_reparse_or_symlink(out_dir):
        raise FileExistsError(f"Refusing to create demo inside symlink/reparse point: {out_dir}")
    if out_dir.is_symlink():
        raise FileExistsError(f"Refusing to create demo inside symlink: {out_dir}")
    if out_dir.exists():
        if not out_dir.is_dir() or any(out_dir.iterdir()):
            raise FileExistsError(f"Demo output directory must be empty or non-existent: {out_dir}")
    else:
        out_dir.mkdir(parents=True, exist_ok=False)

    # 1. Legacy vulnerable Python app snippet
    (out_dir / "legacy_auth.py").write_text(
        "\n".join(
            [
                "import hashlib",
                "from cryptography.hazmat.primitives.asymmetric import rsa",
                "",
                "def weak_hash(pw: bytes) -> str:",
                "    return hashlib.md5(pw).hexdigest()",
                "",
                "def legacy_key():",
                "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                "",
                "LEGACY_PROTO = 'TLSv1.1'",
                "",
            ]
        ),
        encoding="utf-8",
    )

    # 2. Modern hybrid PQC snippet
    (out_dir / "modern_pqc.py").write_text(
        "\n".join(
            [
                "from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa",
                "from cryptography.hazmat.primitives.ciphers.aead import AESGCM",
                "",
                "ALGO_KEM = 'ML-KEM-768'",
                "ALGO_SIG = 'ML-DSA-65'",
                "CIPHER = 'AES-256-GCM'",
                "",
            ]
        ),
        encoding="utf-8",
    )

    # 3. Synthetic self-signed RSA-2048 X.509 certificate (public cert only!)
    now = datetime.now(timezone.utc)
    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo-legacy.local")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(rk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(rk, hashes.SHA256())
    )
    (out_dir / "certs").mkdir()
    (out_dir / "certs/legacy_rsa2048.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    # 4. Synthetic OpenSSH Ed25519 public key (no private key saved!)
    ek = ed25519.Ed25519PrivateKey.generate()
    pub_ssh = ek.public_key().public_bytes(
        serialization.Encoding.OpenSSH,
        serialization.PublicFormat.OpenSSH,
    )
    (out_dir / "ssh").mkdir()
    (out_dir / "ssh/deploy_demo.pub").write_bytes(pub_ssh + b" demo@csm-lab\n")

    return out_dir
