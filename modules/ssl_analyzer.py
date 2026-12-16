"""
URLGuard SSL/TLS Certificate Analyzer.

Validates SSL/TLS certificates, checks expiration, detects hostname
mismatches, and extracts certificate metadata using ssl, socket, and
cryptography.
"""

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend

from config import CONNECT_TIMEOUT
from security.validator import resolve_and_validate_host


def _extract_name_str(name: x509.Name) -> str:
    parts = []
    for attr in name:
        parts.append("{0}={1}".format(attr.oid._name, attr.value))
    return ", ".join(parts)


def _parse_der_cert(der_bytes: bytes) -> Dict[str, Any]:
    cert = x509.load_der_x509_certificate(der_bytes, default_backend())

    # Support both cryptography <42 (not_valid_before) and >=42 (not_valid_before_utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)

    now = datetime.now(timezone.utc)
    days_remaining = (not_after - now).days

    sans: List[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass

    return {
        "subject": _extract_name_str(cert.subject),
        "issuer": _extract_name_str(cert.issuer),
        "not_before": not_before.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "not_after": not_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "days_remaining": days_remaining,
        "expired": days_remaining < 0,
        "san_domains": sans[:20],
        "serial_number": hex(cert.serial_number),
    }


def analyze_ssl(hostname: str, port: int = 443, scheme: str = "https") -> Dict[str, Any]:
    """
    Inspect the SSL/TLS certificate of a hostname after SSRF DNS validation.
    """
    clean_host = (hostname or "").lower().rstrip(".")
    result: Dict[str, Any] = {
        "hostname": clean_host,
        "port": port,
        "https_enabled": scheme.lower() == "https",
        "valid": False,
        "tls_version": None,
        "certificate": None,
        "error": None,
        "findings": [],
    }

    if scheme.lower() != "https":
        result["error"] = "Target URL uses HTTP; SSL/TLS certificate check skipped."
        return result

    dns_ok, _, dns_reason = resolve_and_validate_host(clean_host, port)
    if not dns_ok:
        result["error"] = dns_reason
        return result

    findings: List[Dict[str, str]] = []

    # Step 1: Strict verification handshake
    strict_ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean_host, port), timeout=CONNECT_TIMEOUT) as sock:
            with strict_ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                result["valid"] = True
                result["tls_version"] = ssock.version()
                der_cert = ssock.getpeercert(binary_form=True)
                if der_cert:
                    result["certificate"] = _parse_der_cert(der_cert)
    except ssl.CertificateError as exc:
        result["error"] = "Certificate validation failed: {0}".format(exc)
        findings.append({
            "id": "ssl_cert_invalid",
            "title": "SSL/TLS certificate validation failed",
            "severity": "HIGH",
            "evidence": str(exc),
        })
    except ssl.SSLError as exc:
        result["error"] = "SSL/TLS error: {0}".format(exc)
        findings.append({
            "id": "ssl_error",
            "title": "SSL/TLS handshake or certificate error",
            "severity": "HIGH",
            "evidence": str(exc),
        })
    except OSError as exc:
        result["error"] = "Connection failed during SSL check: {0}".format(exc)
        findings.append({
            "id": "ssl_connection_failed",
            "title": "Unable to establish TLS connection",
            "severity": "MEDIUM",
            "evidence": str(exc),
        })

    # Step 2: If strict validation failed, try fetching the peer cert without verification
    # purely to inspect expiration/issuer details for reporting.
    if not result["valid"] and result["certificate"] is None:
        diag_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        diag_ctx.check_hostname = False
        diag_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((clean_host, port), timeout=CONNECT_TIMEOUT) as sock:
                with diag_ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                    result["tls_version"] = ssock.version()
                    der_cert = ssock.getpeercert(binary_form=True)
                    if der_cert:
                        result["certificate"] = _parse_der_cert(der_cert)
        except (OSError, ssl.SSLError, ssl.CertificateError):
            pass

    cert_info: Optional[Dict[str, Any]] = result["certificate"]
    if cert_info:
        if cert_info.get("expired"):
            findings.append({
                "id": "ssl_expired",
                "title": "SSL/TLS certificate is expired",
                "severity": "HIGH",
                "evidence": "Certificate expired on {0}.".format(cert_info.get("not_after")),
            })
        elif cert_info.get("days_remaining", 999) <= 14:
            findings.append({
                "id": "ssl_expiring_soon",
                "title": "SSL/TLS certificate expiring soon",
                "severity": "LOW",
                "evidence": "Certificate expires in {0} days ({1}).".format(
                    cert_info.get("days_remaining"), cert_info.get("not_after")
                ),
            })

    result["findings"] = findings
    return result
