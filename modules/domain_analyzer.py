"""
URLGuard Domain & Registration Analyzer.

Extracts domain/subdomain components and retrieves WHOIS registration
metadata (registrar, creation date, expiration date, domain age) when available.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import tldextract

try:
    import whois as python_whois
except Exception:
    python_whois = None

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)


def _normalize_date(value: Any) -> Optional[datetime]:
    """Convert a WHOIS date field (datetime, list, or None) to UTC-naive datetime."""
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value
    return None


def analyze_domain(url: str, lookup_whois: bool = True) -> Dict[str, Any]:
    """
    Extract domain components and optionally query WHOIS registration details.
    """
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    ext = _TLD_EXTRACTOR(hostname)
    registered_domain = ext.registered_domain.lower() if ext.registered_domain else hostname

    result: Dict[str, Any] = {
        "hostname": hostname,
        "subdomain": ext.subdomain or "",
        "domain": ext.domain or "",
        "suffix": ext.suffix or "",
        "registered_domain": registered_domain,
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "domain_age_days": None,
        "whois_error": None,
        "findings": [],
    }

    if not lookup_whois or not registered_domain or python_whois is None:
        if python_whois is None and lookup_whois:
            result["whois_error"] = "python-whois library is not installed."
        return result

    findings: List[Dict[str, str]] = []
    try:
        w = python_whois.whois(registered_domain)
        registrar = getattr(w, "registrar", None)
        if isinstance(registrar, list):
            registrar = registrar[0] if registrar else None

        created = _normalize_date(getattr(w, "creation_date", None))
        expires = _normalize_date(getattr(w, "expiration_date", None))

        result["registrar"] = str(registrar) if registrar else None
        result["creation_date"] = created.strftime("%Y-%m-%d") if created else None
        result["expiration_date"] = expires.strftime("%Y-%m-%d") if expires else None

        if created:
            age_days = (datetime.utcnow() - created).days
            result["domain_age_days"] = max(age_days, 0)
            if age_days < 30:
                findings.append({
                    "id": "domain_very_new",
                    "title": "Newly registered domain (< 30 days)",
                    "severity": "HIGH",
                    "evidence": "Domain '{0}' was created {1} days ago ({2}).".format(
                        registered_domain, age_days, result["creation_date"]
                    ),
                })
            elif age_days < 90:
                findings.append({
                    "id": "domain_recent",
                    "title": "Recently registered domain (< 90 days)",
                    "severity": "MEDIUM",
                    "evidence": "Domain '{0}' was created {1} days ago ({2}).".format(
                        registered_domain, age_days, result["creation_date"]
                    ),
                })
    except Exception as exc:
        result["whois_error"] = "WHOIS lookup unavailable: {0}".format(exc)

    result["findings"] = findings
    return result
