"""
URLGuard VirusTotal Threat Intelligence Client.

Queries VirusTotal API v3 for URL reputation using an environment-provided
API key, with graceful handling of missing keys, rate limits, and errors.
"""

import base64
from typing import Any, Dict, List, Optional

import requests

from config import API_TIMEOUT, USER_AGENT, VIRUSTOTAL_API_KEY


def _encode_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def check_virustotal(url: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Query VirusTotal API v3 for the given URL.
    """
    key = (api_key if api_key is not None else VIRUSTOTAL_API_KEY).strip()
    result: Dict[str, Any] = {
        "service": "VirusTotal",
        "status": "skipped",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "error": None,
        "findings": [],
    }

    if not key:
        result["error"] = "VIRUSTOTAL_API_KEY not configured."
        return result

    url_id = _encode_url_id(url)
    endpoint = "https://www.virustotal.com/api/v3/urls/{0}".format(url_id)
    headers = {
        "x-apikey": key,
        "User-Agent": USER_AGENT,
    }

    try:
        resp = requests.get(endpoint, headers=headers, timeout=API_TIMEOUT)
    except requests.exceptions.Timeout:
        result["status"] = "error"
        result["error"] = "VirusTotal request timed out."
        return result
    except requests.exceptions.RequestException as exc:
        result["status"] = "error"
        result["error"] = "VirusTotal request failed: {0}".format(exc)
        return result

    if resp.status_code == 404:
        result["status"] = "not_found"
        return result
    if resp.status_code == 429:
        result["status"] = "rate_limited"
        result["error"] = "VirusTotal API rate limit exceeded."
        return result
    if resp.status_code in (401, 403):
        result["status"] = "error"
        result["error"] = "VirusTotal API authentication failed (HTTP {0}).".format(resp.status_code)
        return result
    if resp.status_code != 200:
        result["status"] = "error"
        result["error"] = "VirusTotal returned HTTP {0}.".format(resp.status_code)
        return result

    try:
        payload = resp.json()
        stats = (
            payload.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
    except ValueError:
        result["status"] = "error"
        result["error"] = "Invalid JSON response from VirusTotal."
        return result

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    undetected = int(stats.get("undetected", 0))

    result["status"] = "checked"
    result["malicious"] = malicious
    result["suspicious"] = suspicious
    result["harmless"] = harmless
    result["undetected"] = undetected

    findings: List[Dict[str, str]] = []
    if malicious >= 3:
        findings.append({
            "id": "ti_virustotal_malicious",
            "title": "VirusTotal flagged URL as malicious",
            "severity": "CRITICAL",
            "evidence": "{0} security vendor(s) flagged this URL as malicious ({1} suspicious).".format(
                malicious, suspicious
            ),
        })
    elif malicious > 0:
        findings.append({
            "id": "ti_virustotal_malicious",
            "title": "VirusTotal vendor(s) flagged URL as malicious",
            "severity": "HIGH",
            "evidence": "{0} vendor(s) flagged as malicious, {1} as suspicious.".format(
                malicious, suspicious
            ),
        })
    elif suspicious >= 2:
        findings.append({
            "id": "ti_virustotal_suspicious",
            "title": "VirusTotal vendors flagged URL as suspicious",
            "severity": "MEDIUM",
            "evidence": "{0} vendor(s) flagged this URL as suspicious.".format(suspicious),
        })

    result["findings"] = findings
    return result
