"""
URLGuard URL Structure & Heuristic Analyzer.

Inspects URL syntax, protocol, IP-literal usage, URL shorteners,
suspicious keywords, punycode/IDN, misleading subdomains, and
typosquatting indicators.
"""

import ipaddress
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

import tldextract

from config import (
    PROTECTED_BRANDS,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)

# Use offline-safe tldextract instance (bundled PSL snapshot, no unexpected network call)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if len(b) == 0:
        return len(a)

    previous_row = list(range(len(b) + 1))
    for i, ch_a in enumerate(a):
        current_row = [i + 1]
        for j, ch_b in enumerate(b):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (ch_a != ch_b)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def analyze_url(url: str) -> Dict[str, Any]:
    """
    Analyse a URL for structural, lexical, and phishing/typosquatting indicators.
    """
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path_and_query = "{0}?{1}".format(parsed.path or "", parsed.query or "").lower()

    ext = _TLD_EXTRACTOR(hostname)
    registered_domain = ext.registered_domain.lower() if ext.registered_domain else hostname
    sld = ext.domain.lower()
    subdomain = ext.subdomain.lower()
    tld = ext.suffix.lower()

    is_ip = _is_ip_literal(hostname)
    is_https = scheme == "https"
    is_shortener = registered_domain in URL_SHORTENERS or hostname in URL_SHORTENERS

    findings: List[Dict[str, str]] = []

    if not is_https:
        findings.append({
            "id": "url_http_no_tls",
            "title": "Unencrypted HTTP protocol used",
            "severity": "MEDIUM",
            "evidence": "URL uses 'http://' instead of 'https://'.",
        })

    if is_ip:
        findings.append({
            "id": "url_ip_literal",
            "title": "IP-based URL detected",
            "severity": "MEDIUM",
            "evidence": "Hostname is a raw IP address ({0}) instead of a domain name.".format(hostname),
        })

    if is_shortener:
        findings.append({
            "id": "url_shortener",
            "title": "URL shortener service detected",
            "severity": "LOW",
            "evidence": "Domain '{0}' is a known URL shortener, which can obscure the final destination.".format(
                registered_domain
            ),
        })

    if len(url) > 120:
        findings.append({
            "id": "url_excessive_length",
            "title": "Unusually long URL",
            "severity": "LOW",
            "evidence": "URL length is {0} characters (> 120).".format(len(url)),
        })

    if "xn--" in hostname:
        findings.append({
            "id": "url_punycode",
            "title": "Punycode / IDN domain detected",
            "severity": "MEDIUM",
            "evidence": "Hostname '{0}' contains 'xn--' (possible IDN homograph attack).".format(hostname),
        })

    subdomain_parts = [p for p in subdomain.split(".") if p] if subdomain else []
    if len(subdomain_parts) >= 3:
        findings.append({
            "id": "url_deep_subdomains",
            "title": "Excessive subdomain nesting",
            "severity": "MEDIUM",
            "evidence": "Hostname has {0} subdomain levels: '{1}'.".format(len(subdomain_parts), subdomain),
        })

    if sld.count("-") >= 3:
        findings.append({
            "id": "url_excessive_hyphens",
            "title": "Multiple hyphens in domain name",
            "severity": "LOW",
            "evidence": "Domain '{0}' contains {1} hyphens.".format(sld, sld.count("-")),
        })

    if tld in SUSPICIOUS_TLDS:
        findings.append({
            "id": "url_suspicious_tld",
            "title": "High-risk or commonly abused TLD",
            "severity": "LOW",
            "evidence": "Top-level domain '.{0}' is frequently associated with abuse.".format(tld),
        })

    # Keyword detection across hostname and path
    matched_keywords = []
    full_lower = url.lower()
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in full_lower:
            matched_keywords.append(kw)

    if matched_keywords:
        # Check if a brand keyword appears in subdomain while registered domain is different
        brand_in_subdomain = [
            b for b in PROTECTED_BRANDS if b in subdomain and b != sld
        ]
        if brand_in_subdomain:
            findings.append({
                "id": "url_misleading_subdomain",
                "title": "Misleading brand name in subdomain",
                "severity": "HIGH",
                "evidence": "Brand keyword(s) {0} appear in subdomain '{1}' for unrelated domain '{2}'.".format(
                    ", ".join(brand_in_subdomain), subdomain, registered_domain
                ),
            })
        elif len(matched_keywords) >= 2:
            findings.append({
                "id": "url_suspicious_keywords",
                "title": "Multiple phishing-related keywords in URL",
                "severity": "MEDIUM",
                "evidence": "Detected keywords: {0}".format(", ".join(matched_keywords[:6])),
            })

    # Typosquatting check against protected brands
    if sld and not is_ip:
        # Strip digits/hyphens for lookalike comparison
        normalized_sld = re.sub(r"[-0-9]", "", sld)
        for brand in PROTECTED_BRANDS:
            if sld == brand:
                continue
            dist = _levenshtein(sld, brand)
            if 1 <= dist <= 2 and len(sld) >= 4:
                findings.append({
                    "id": "url_typosquatting",
                    "title": "Potential typosquatting domain detected",
                    "severity": "HIGH",
                    "evidence": "Domain '{0}' closely resembles protected brand '{1}' (edit distance {2}).".format(
                        registered_domain, brand, dist
                    ),
                })
                break
            if brand in sld and sld != brand:
                findings.append({
                    "id": "url_brand_impersonation",
                    "title": "Brand name embedded in domain",
                    "severity": "MEDIUM",
                    "evidence": "Domain '{0}' embeds brand name '{1}'.".format(registered_domain, brand),
                })
                break
            if normalized_sld == brand and sld != brand:
                findings.append({
                    "id": "url_typosquatting",
                    "title": "Potential typosquatting domain (character substitution/hyphen)",
                    "severity": "HIGH",
                    "evidence": "Domain '{0}' normalizes to '{1}'.".format(registered_domain, brand),
                })
                break

    return {
        "url": url,
        "scheme": scheme,
        "hostname": hostname,
        "subdomain": subdomain,
        "domain": sld,
        "tld": tld,
        "registered_domain": registered_domain,
        "is_https": is_https,
        "is_ip": is_ip,
        "is_shortener": is_shortener,
        "path_and_query": path_and_query,
        "matched_keywords": matched_keywords,
        "findings": findings,
    }
