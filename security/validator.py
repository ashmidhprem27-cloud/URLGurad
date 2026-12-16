"""
URLGuard Security Validator (SSRF Prevention & Input Sanitization).

Validates URLs, enforces scheme and port restrictions, blocks private,
loopback, link-local, multicast, reserved, and cloud-metadata IP ranges,
and resolves DNS prior to outbound connections.
"""

import ipaddress
import re
import socket
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import ParseResult, urlparse

from config import ALLOWED_PORTS, ALLOWED_SCHEMES

# Cloud metadata & internal hostnames explicitly blocked
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "169.254.169.254",
    "100.100.100.200",
}

# Carrier-Grade NAT (100.64.0.0/10) and documentation/benchmarking ranges
EXTRA_BLOCKED_NETWORKS = [
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT / Alibaba Cloud metadata
    ipaddress.ip_network("192.0.0.0/24"),    # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1
    ipaddress.ip_network("198.18.0.0/15"),   # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"), # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def is_ip_safe(ip_str: str) -> Tuple[bool, str]:
    """
    Check whether an IP address is publicly routable and safe to connect to.

    Blocks loopback, private, link-local (including cloud metadata), multicast,
    reserved, unspecified, CGNAT, and IPv4-mapped unsafe IPv6 addresses.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, "Invalid IP address format: {0}".format(ip_str)

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return is_ip_safe(str(ip_obj.ipv4_mapped))

    if ip_obj.is_loopback:
        return False, "Blocked loopback IP: {0}".format(ip_str)
    if ip_obj.is_private:
        return False, "Blocked private IP: {0}".format(ip_str)
    if ip_obj.is_link_local:
        return False, "Blocked link-local/metadata IP: {0}".format(ip_str)
    if ip_obj.is_multicast:
        return False, "Blocked multicast IP: {0}".format(ip_str)
    if ip_obj.is_reserved:
        return False, "Blocked reserved IP: {0}".format(ip_str)
    if ip_obj.is_unspecified:
        return False, "Blocked unspecified IP: {0}".format(ip_str)

    if isinstance(ip_obj, ipaddress.IPv4Address):
        for net in EXTRA_BLOCKED_NETWORKS:
            if ip_obj in net:
                return False, "Blocked special-use IP range ({0}): {1}".format(net, ip_str)

    return True, "Publicly routable IP"


def validate_url_syntax(url: str) -> Tuple[bool, str, Optional[ParseResult]]:
    """
    Validate URL syntax, scheme, port, and absence of embedded credentials
    or control characters.
    """
    if not isinstance(url, str):
        return False, "URL must be a string.", None

    cleaned = url.strip()
    if not cleaned:
        return False, "URL cannot be empty.", None

    if _CONTROL_CHAR_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
        return False, "URL contains whitespace or control characters.", None

    if len(cleaned) > 2048:
        return False, "URL exceeds maximum allowed length (2048 characters).", None

    try:
        parsed = urlparse(cleaned)
    except ValueError as exc:
        return False, "Malformed URL: {0}".format(exc), None

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, "Unsupported or unsafe URL scheme '{0}'. Only http and https are allowed.".format(
            parsed.scheme or "none"
        ), None

    if not parsed.netloc or not parsed.hostname:
        return False, "URL is missing a valid hostname.", None

    if parsed.username is not None or parsed.password is not None:
        return False, "URLs with embedded credentials (user:pass@host) are blocked.", None

    try:
        port = parsed.port
    except ValueError:
        return False, "URL contains an invalid port number.", None

    if port is not None and port not in ALLOWED_PORTS:
        return False, "Port {0} is not allowed. Only ports {1} are permitted.".format(
            port, ALLOWED_PORTS
        ), None

    hostname = parsed.hostname.lower().rstrip(".")
    if hostname in BLOCKED_HOSTNAMES:
        return False, "Blocked internal or metadata hostname: {0}".format(hostname), None

    # If hostname is a literal IP, validate it immediately
    try:
        ipaddress.ip_address(hostname)
        safe, reason = is_ip_safe(hostname)
        if not safe:
            return False, reason, None
    except ValueError:
        pass  # Not a literal IP; will be checked via DNS resolution

    return True, "Valid URL syntax", parsed


def resolve_and_validate_host(hostname: str, port: int = 443) -> Tuple[bool, List[str], str]:
    """
    Resolve a hostname via DNS and verify that ALL resolved IP addresses
    are safe, publicly routable addresses (SSRF protection).
    """
    clean_host = hostname.lower().rstrip(".")
    if clean_host in BLOCKED_HOSTNAMES:
        return False, [], "Blocked internal or metadata hostname: {0}".format(clean_host)

    # Check if literal IP first
    try:
        ipaddress.ip_address(clean_host)
        safe, reason = is_ip_safe(clean_host)
        if not safe:
            return False, [], reason
        return True, [clean_host], "Literal IP validated"
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, [], "DNS resolution failed for '{0}': {1}".format(clean_host, exc)
    except OSError as exc:
        return False, [], "Network error resolving '{0}': {1}".format(clean_host, exc)

    resolved_ips: List[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0]
        # Strip IPv6 scope ID if present (e.g., fe80::1%eth0)
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        return False, [], "No IP addresses resolved for '{0}'.".format(clean_host)

    for ip_str in resolved_ips:
        safe, reason = is_ip_safe(ip_str)
        if not safe:
            return False, resolved_ips, "SSRF protection blocked resolved IP ({0})".format(reason)

    return True, resolved_ips, "All resolved IPs are publicly routable"


def validate_target_url(url: str, resolve_dns: bool = True) -> Dict[str, Any]:
    """
    Perform complete URL validation (syntax + optional DNS SSRF validation).

    Returns a structured dict with keys:
      valid (bool), reason (str), url (str), parsed (ParseResult|None), resolved_ips (list[str])
    """
    ok, reason, parsed = validate_url_syntax(url)
    if not ok or parsed is None:
        return {
            "valid": False,
            "reason": reason,
            "url": url,
            "parsed": None,
            "resolved_ips": [],
        }

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    resolved_ips: List[str] = []

    if resolve_dns:
        dns_ok, resolved_ips, dns_reason = resolve_and_validate_host(parsed.hostname or "", port)
        if not dns_ok:
            return {
                "valid": False,
                "reason": dns_reason,
                "url": url.strip(),
                "parsed": parsed,
                "resolved_ips": resolved_ips,
            }

    return {
        "valid": True,
        "reason": "URL passed validation and SSRF checks.",
        "url": url.strip(),
        "parsed": parsed,
        "resolved_ips": resolved_ips,
    }
