"""
URLGuard Google Safe Browsing Threat Intelligence Client.

Queries Google Safe Browsing Lookup API v4 for known malware, phishing
(social engineering), and unwanted software URLs.
"""

from typing import Any, Dict, List, Optional

import requests

from config import API_TIMEOUT, GOOGLE_SAFE_BROWSING_API_KEY, USER_AGENT


def check_google_safe_browsing(
    url: str,
    api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Query Google Safe Browsing API v4 for threat matches on the target URL.
    """
    key = (api_key if api_key is not None else GOOGLE_SAFE_BROWSING_API_KEY).strip()
    result: Dict[str, Any] = {
        "service": "Google Safe Browsing",
        "status": "skipped",
        "matches": [],
        "error": None,
        "findings": [],
    }

    if not key:
        result["error"] = "GOOGLE_SAFE_BROWSING_API_KEY not configured."
        return result

    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key={0}".format(key)
    payload = {
        "client": {
            "clientId": "urlguard-cli",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    headers = {"User-Agent": USER_AGENT}

    try:
        resp = requests.post(endpoint, json=payload, headers=headers, timeout=API_TIMEOUT)
    except requests.exceptions.Timeout:
        result["status"] = "error"
        result["error"] = "Google Safe Browsing request timed out."
        return result
    except requests.exceptions.RequestException as exc:
        result["status"] = "error"
        result["error"] = "Google Safe Browsing request failed: {0}".format(exc)
        return result

    if resp.status_code == 429:
        result["status"] = "rate_limited"
        result["error"] = "Google Safe Browsing rate limit exceeded."
        return result
    if resp.status_code != 200:
        result["status"] = "error"
        result["error"] = "Google Safe Browsing returned HTTP {0}.".format(resp.status_code)
        return result

    try:
        data = resp.json()
    except ValueError:
        result["status"] = "error"
        result["error"] = "Invalid JSON response from Google Safe Browsing."
        return result

    matches = data.get("matches", []) or []
    threat_types = sorted({m.get("threatType", "UNKNOWN") for m in matches})

    result["status"] = "checked"
    result["matches"] = matches

    findings: List[Dict[str, str]] = []
    if matches:
        findings.append({
            "id": "ti_gsb_match",
            "title": "Google Safe Browsing flagged URL as unsafe",
            "severity": "CRITICAL",
            "evidence": "Matched threat type(s): {0}".format(", ".join(threat_types)),
        })

    result["findings"] = findings
    return result
