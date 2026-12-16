"""
URLGuard URLhaus Threat Intelligence Client.

Queries abuse.ch URLhaus API to check if a URL is known to distribute malware.
"""

from typing import Any, Dict, List, Optional

import requests

from config import API_TIMEOUT, URLHAUS_AUTH_KEY, USER_AGENT


def check_urlhaus(url: str, auth_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Query URLhaus API for malware distribution indicators on the target URL.
    """
    key = (auth_key if auth_key is not None else URLHAUS_AUTH_KEY).strip()
    result: Dict[str, Any] = {
        "service": "URLhaus",
        "status": "error",
        "listed": False,
        "threat": None,
        "url_status": None,
        "tags": [],
        "error": None,
        "findings": [],
    }

    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
    headers = {"User-Agent": USER_AGENT}
    if key:
        headers["Auth-Key"] = key

    try:
        resp = requests.post(
            endpoint,
            data={"url": url},
            headers=headers,
            timeout=API_TIMEOUT,
        )
    except requests.exceptions.Timeout:
        result["error"] = "URLhaus request timed out."
        return result
    except requests.exceptions.RequestException as exc:
        result["error"] = "URLhaus request failed: {0}".format(exc)
        return result

    if resp.status_code == 429:
        result["status"] = "rate_limited"
        result["error"] = "URLhaus API rate limit exceeded."
        return result
    if resp.status_code == 401:
        result["status"] = "skipped"
        result["error"] = "URLhaus Auth-Key required or invalid (HTTP 401)."
        return result
    if resp.status_code != 200:
        result["error"] = "URLhaus returned HTTP {0}.".format(resp.status_code)
        return result

    try:
        data = resp.json()
    except ValueError:
        result["error"] = "Invalid JSON response from URLhaus."
        return result

    query_status = data.get("query_status", "")
    result["status"] = "checked"

    findings: List[Dict[str, str]] = []
    if query_status == "ok":
        result["listed"] = True
        result["threat"] = data.get("threat") or "malware_download"
        result["url_status"] = data.get("url_status") or "unknown"
        result["tags"] = data.get("tags") or []

        findings.append({
            "id": "ti_urlhaus_listed",
            "title": "URL listed in URLhaus malware database",
            "severity": "CRITICAL",
            "evidence": "Threat: {0}, Status: {1}, Tags: {2}".format(
                result["threat"],
                result["url_status"],
                ", ".join(result["tags"]) if result["tags"] else "none",
            ),
        })

    result["findings"] = findings
    return result
