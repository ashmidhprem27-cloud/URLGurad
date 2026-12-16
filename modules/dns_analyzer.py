"""
URLGuard DNS Analyzer.

Performs DNS lookups for A, AAAA, MX, NS, and TXT records using dnspython,
and checks resolved IP addresses for private, reserved, or suspicious ranges.
"""

from typing import Any, Dict, List

import dns.exception
import dns.resolver

from security.validator import is_ip_safe

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT")


def analyze_dns(hostname: str, timeout: float = 3.0) -> Dict[str, Any]:
    """
    Query DNS records (A, AAAA, MX, NS, TXT) for a hostname and flag unsafe IPs.
    """
    clean_host = (hostname or "").lower().rstrip(".")
    records: Dict[str, List[str]] = {rtype: [] for rtype in RECORD_TYPES}
    unsafe_ips: List[Dict[str, str]] = []
    findings: List[Dict[str, str]] = []
    errors: List[str] = []

    if not clean_host:
        return {
            "hostname": clean_host,
            "records": records,
            "unsafe_ips": unsafe_ips,
            "errors": ["Empty hostname provided."],
            "findings": findings,
        }

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout + 2.0

    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(clean_host, rtype)
            for rdata in answers:
                val = rdata.to_text().strip('"')
                records[rtype].append(val)
                if rtype in ("A", "AAAA"):
                    safe, reason = is_ip_safe(val)
                    if not safe:
                        unsafe_ips.append({"ip": val, "reason": reason})
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException as exc:
            errors.append("{0}: {1}".format(rtype, exc))

    if unsafe_ips:
        findings.append({
            "id": "dns_unsafe_ip",
            "title": "DNS resolves to private or reserved IP address",
            "severity": "CRITICAL",
            "evidence": "; ".join("{0} ({1})".format(item["ip"], item["reason"]) for item in unsafe_ips),
        })

    if not records["A"] and not records["AAAA"]:
        findings.append({
            "id": "dns_no_address_records",
            "title": "No A or AAAA DNS records found",
            "severity": "MEDIUM",
            "evidence": "Hostname '{0}' did not resolve to any IPv4 or IPv6 address.".format(clean_host),
        })

    return {
        "hostname": clean_host,
        "records": records,
        "unsafe_ips": unsafe_ips,
        "errors": errors,
        "findings": findings,
    }
