"""
URLGuard Redirect Chain Analyzer.

Traces HTTP redirects hop-by-hop with SSRF revalidation on every destination,
detects redirect loops, excessive redirects, protocol downgrades, and
cross-domain redirects.
"""

from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

import tldextract

from config import MAX_REDIRECTS, SUSPICIOUS_TLDS
from security.safe_requests import safe_get

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)


def _get_registered_domain(url: str) -> str:
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    ext = _TLD_EXTRACTOR(host)
    return ext.registered_domain.lower() if ext.registered_domain else host


def analyze_redirects(url: str, max_redirects: int = MAX_REDIRECTS) -> Dict[str, Any]:
    """
    Follow HTTP redirects manually up to `max_redirects` hops and analyse
    the resulting redirect chain.
    """
    chain: List[Dict[str, Any]] = []
    findings: List[Dict[str, str]] = []
    visited = []
    current_url = url
    final_url = url
    loop_detected = False
    excessive = False
    error = None

    initial_domain = _get_registered_domain(url)
    initial_scheme = (urlparse(url).scheme or "").lower()

    for hop in range(max_redirects + 1):
        if current_url in visited:
            loop_detected = True
            error = "Redirect loop detected at '{0}'.".format(current_url)
            break
        visited.append(current_url)

        resp, req_err = safe_get(current_url, follow_redirects=False)
        if req_err or resp is None:
            error = req_err
            break

        final_url = current_url
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location", "").strip()
            if not location:
                error = "Redirect status {0} without Location header.".format(resp.status_code)
                break

            next_url = urljoin(current_url, location)
            chain.append({
                "hop": hop + 1,
                "from_url": current_url,
                "to_url": next_url,
                "status_code": resp.status_code,
            })

            if hop >= max_redirects:
                excessive = True
                error = "Exceeded maximum redirect limit ({0}).".format(max_redirects)
                break

            current_url = next_url
            continue

        # Non-redirect final response reached
        break

    final_domain = _get_registered_domain(final_url)
    final_scheme = (urlparse(final_url).scheme or "").lower()

    if loop_detected:
        findings.append({
            "id": "redirect_loop",
            "title": "HTTP redirect loop detected",
            "severity": "HIGH",
            "evidence": error or "Circular redirect chain detected.",
        })

    if excessive or len(chain) >= 3:
        findings.append({
            "id": "redirect_excessive",
            "title": "Excessive HTTP redirects",
            "severity": "MEDIUM",
            "evidence": "Observed {0} redirect hop(s).".format(len(chain)),
        })

    if chain and final_domain and initial_domain and final_domain != initial_domain:
        ext = _TLD_EXTRACTOR(final_domain)
        severity = "HIGH" if ext.suffix.lower() in SUSPICIOUS_TLDS else "MEDIUM"
        findings.append({
            "id": "redirect_cross_domain",
            "title": "Redirect to unrelated external domain",
            "severity": severity,
            "evidence": "Initial domain '{0}' redirected to '{1}'.".format(initial_domain, final_domain),
        })

    if initial_scheme == "https" and final_scheme == "http":
        findings.append({
            "id": "redirect_https_downgrade",
            "title": "HTTPS-to-HTTP protocol downgrade in redirect",
            "severity": "HIGH",
            "evidence": "Secure URL downgraded from HTTPS to unencrypted HTTP at '{0}'.".format(final_url),
        })

    return {
        "initial_url": url,
        "final_url": final_url,
        "hop_count": len(chain),
        "chain": chain,
        "loop_detected": loop_detected,
        "excessive": excessive,
        "error": error,
        "findings": findings,
    }
