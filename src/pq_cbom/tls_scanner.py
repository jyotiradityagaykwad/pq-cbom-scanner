"""Authorized TLS endpoint cipher, certificate, and PQC key-exchange auditor."""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import ssl
from typing import List, Optional

from .cert_scanner import analyze_x509_bytes
from .fs_safe import sanitize_text
from .rules import CryptoFinding

_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$"
)


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for any non-global, private, CGNAT, loopback, link-local, or embedded private IP."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and is_blocked_ip(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and is_blocked_ip(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if is_blocked_ip(server_ip) or is_blocked_ip(client_ip):
                return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def format_target(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def validate_host_port(host: str, port: int, allow_private: bool = False) -> tuple[str, int]:
    """Validate authorized target hostname/IP (including IPv6 brackets) and TCP port."""
    clean_host = host.strip()
    if clean_host.startswith("[") and clean_host.endswith("]"):
        clean_host = clean_host[1:-1]
    if not clean_host or len(clean_host) > 253 or any(ch.isspace() for ch in clean_host):
        raise ValueError("Invalid hostname.")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("Port must be an integer in 1..65535.")

    is_ip = False
    try:
        ip = ipaddress.ip_address(clean_host)
        is_ip = True
        if not allow_private and is_blocked_ip(ip):
            raise ValueError("Refusing non-global/private/loopback IP without --allow-private.")
    except ValueError as exc:
        if "Refusing non-global" in str(exc):
            raise
    if not is_ip and not _HOSTNAME_RE.match(clean_host):
        raise ValueError(f"Invalid hostname syntax: {sanitize_text(clean_host, 80)}")
    return clean_host, port


def _resolve_and_validate(host: str, port: int, allow_private: bool) -> tuple[int, tuple]:
    """Resolve DNS ONCE, validate ALL returned IPs, and return target sockaddr (prevents DNS rebinding)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"DNS lookup returned no addresses for {sanitize_text(host, 80)}")
    for fam, socktype, proto, canonname, sockaddr in infos:
        ip_str = sockaddr[0]
        ip = ipaddress.ip_address(ip_str)
        if not allow_private and is_blocked_ip(ip):
            raise ValueError(f"Refusing resolved non-global IP {ip_str} for {sanitize_text(host, 80)} without --allow-private.")
    fam, _st, _pr, _cn, sockaddr = infos[0]
    return fam, sockaddr


def inspect_tls_endpoint(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    allow_private: bool = False,
) -> List[CryptoFinding]:
    """Connect once to a validated resolved IP of an authorized TLS endpoint and audit protocol & cert."""
    clean_host, clean_port = validate_host_port(host, port, allow_private=allow_private)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or not (0 < timeout <= 30)
    ):
        raise ValueError("Timeout must be a finite number in (0, 30] seconds.")

    fam, sockaddr = _resolve_and_validate(clean_host, clean_port, allow_private=allow_private)
    loc = format_target(clean_host, clean_port)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    with socket.socket(fam, socket.SOCK_STREAM) as raw_sock:
        raw_sock.settimeout(timeout)
        raw_sock.connect(sockaddr)
        with ctx.wrap_socket(raw_sock, server_hostname=clean_host) as tls_sock:
            tls_ver = tls_sock.version() or "UNKNOWN"
            cipher_info = tls_sock.cipher() or ("UNKNOWN", "UNKNOWN", 0)
            cipher_name, _, secret_bits = cipher_info
            der_cert: Optional[bytes] = tls_sock.getpeercert(binary_form=True)

    findings: List[CryptoFinding] = []
    if tls_ver == "TLSv1.3":
        findings.append(
            CryptoFinding(
                rule_id="PQ301",
                algorithm="TLSv1.3",
                asset_type="tls-endpoint",
                location=loc,
                line=0,
                severity="INFO",
                quantum_status="QUANTUM_WEAKENED",
                nist_security_level=3,
                evidence=f"Negotiated {tls_ver} cipher={sanitize_text(cipher_name, 80)} ({secret_bits}-bit)",
                recommendation="Verify server enables hybrid PQC key exchange group (X25519MLKEM768) in OpenSSL 3.5+ / BoringSSL / Cloudflare.",
                cwe="CWE-000",
            )
        )
    elif tls_ver == "TLSv1.2":
        findings.append(
            CryptoFinding(
                rule_id="PQ302",
                algorithm="TLSv1.2",
                asset_type="tls-endpoint",
                location=loc,
                line=0,
                severity="MEDIUM",
                quantum_status="QUANTUM_VULNERABLE",
                nist_security_level=0,
                evidence=f"Negotiated {tls_ver} cipher={sanitize_text(cipher_name, 80)} ({secret_bits}-bit)",
                recommendation="Upgrade endpoint to TLS 1.3 with hybrid X25519MLKEM768 key exchange to mitigate HNDL risk.",
                cwe="CWE-326",
            )
        )
    else:
        findings.append(
            CryptoFinding(
                rule_id="PQ303",
                algorithm=sanitize_text(tls_ver, 30),
                asset_type="tls-endpoint",
                location=loc,
                line=0,
                severity="CRITICAL",
                quantum_status="BROKEN_CLASSICAL",
                nist_security_level=0,
                evidence=f"Weak/legacy TLS protocol {sanitize_text(tls_ver, 30)}",
                recommendation="Disable legacy TLS versions and enforce TLS 1.3.",
                cwe="CWE-326",
            )
        )

    if secret_bits and secret_bits < 256:
        findings.append(
            CryptoFinding(
                rule_id="PQ304",
                algorithm=sanitize_text(cipher_name, 60),
                asset_type="tls-endpoint",
                location=loc,
                line=0,
                severity="LOW",
                quantum_status="QUANTUM_WEAKENED",
                nist_security_level=1,
                evidence=f"Cipher suite uses {secret_bits}-bit symmetric key",
                recommendation="Prefer TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256 for post-quantum Grover margin.",
            )
        )

    if der_cert:
        findings.extend(analyze_x509_bytes(der_cert, loc))
    return findings
