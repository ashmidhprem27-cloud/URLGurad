"""
URLGuard Report Generator.

Generates structured TXT and JSON security assessment reports and saves
them under output/reports/ (or a user-specified path).
"""

import json
import os
import re
from datetime import datetime
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from config import APP_NAME, REPORTS_DIR, VERSION


def _safe_filename(url: str) -> str:
    host = (urlparse(url).hostname or "target").lower()
    slug = re.sub(r"[^a-z0-9._-]+", "_", host).strip("_") or "target"
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return "urlguard_{0}_{1}".format(slug, ts)


def format_txt_report(results: Dict[str, Any]) -> str:
    """Format scan results into a readable plain-text report."""
    risk = results.get("risk_assessment", {})
    url_info = results.get("url_analysis", {})
    dns_info = results.get("dns_analysis", {})
    ssl_info = results.get("ssl_analysis", {})
    redir_info = results.get("redirect_analysis", {})
    domain_info = results.get("domain_analysis", {})
    ti_info = results.get("threat_intel", {})

    lines = [
        "=" * 64,
        "{0} v{1} - Security Assessment Report".format(APP_NAME, VERSION),
        "=" * 64,
        "Target URL  : {0}".format(results.get("url", "N/A")),
        "Scan Date   : {0}".format(results.get("scan_date", "N/A")),
        "Scan Mode   : {0}".format("FULL" if results.get("full_scan") else "STANDARD"),
        "Risk Score  : {0}/100".format(risk.get("risk_score", 0)),
        "Risk Level  : {0}".format(risk.get("risk_level", "LOW")),
        "",
        "Assessment Summary:",
        "  {0}".format(risk.get("explanation", "")),
        "",
        "-" * 64,
        "FINDINGS & EVIDENCE",
        "-" * 64,
    ]

    findings = risk.get("findings", [])
    if not findings:
        lines.append("  No suspicious indicators or known threats detected.")
    else:
        for idx, item in enumerate(findings, start=1):
            lines.append("  {0}. [{1}] {2}".format(
                idx, item.get("severity", "LOW"), item.get("title", "")
            ))
            lines.append("     Evidence: {0}".format(item.get("evidence", "")))

    lines.extend([
        "",
        "-" * 64,
        "TECHNICAL DETAILS",
        "-" * 64,
        "  Registered Domain : {0}".format(url_info.get("registered_domain", "N/A")),
        "  HTTPS Enabled     : {0}".format(url_info.get("is_https", False)),
    ])

    if domain_info.get("registrar") or domain_info.get("creation_date"):
        lines.append("  Registrar         : {0}".format(domain_info.get("registrar") or "N/A"))
        lines.append("  Created           : {0} (Age: {1} days)".format(
            domain_info.get("creation_date") or "N/A",
            domain_info.get("domain_age_days") if domain_info.get("domain_age_days") is not None else "N/A",
        ))

    records = dns_info.get("records", {})
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        vals = records.get(rtype, [])
        if vals:
            lines.append("  DNS {0:<4}          : {1}".format(rtype, ", ".join(vals[:5])))

    if ssl_info.get("https_enabled"):
        lines.append("  SSL Valid         : {0}".format(ssl_info.get("valid", False)))
        cert = ssl_info.get("certificate") or {}
        if cert:
            lines.append("  SSL Issuer        : {0}".format(cert.get("issuer", "N/A")))
            lines.append("  SSL Expires       : {0}".format(cert.get("not_after", "N/A")))

    chain = redir_info.get("chain", [])
    if chain:
        lines.append("  Redirect Hops     : {0}".format(len(chain)))
        for hop in chain:
            lines.append("    [{0}] {1} -> {2}".format(
                hop.get("status_code"), hop.get("from_url"), hop.get("to_url")
            ))

    if ti_info:
        lines.append("  Threat Intel      :")
        for svc_key in ("virustotal", "google_safe_browsing", "urlhaus"):
            svc = ti_info.get(svc_key, {})
            if svc:
                lines.append("    - {0}: {1}".format(
                    svc.get("service", svc_key),
                    svc.get("status", "unknown").upper(),
                ))

    lines.extend([
        "",
        "-" * 64,
        "RECOMMENDATIONS",
        "-" * 64,
    ])
    for rec in risk.get("recommendations", []):
        lines.append("  - {0}".format(rec))

    lines.append("=" * 64)
    return "\n".join(lines) + "\n"


def save_report(
    results: Dict[str, Any],
    output_path: Optional[str] = None,
    save_json: bool = False,
) -> Dict[str, str]:
    """
    Save TXT (and optionally JSON) report to disk.
    Returns dict with 'txt_path' and optional 'json_path'.
    """
    if not os.path.exists(REPORTS_DIR):
        os.makedirs(REPORTS_DIR, exist_ok=True)

    base_name = _safe_filename(results.get("url", "target"))
    if output_path:
        if os.path.isabs(output_path) or os.path.dirname(output_path):
            txt_path = output_path
        else:
            txt_path = os.path.join(REPORTS_DIR, output_path)
    else:
        txt_path = os.path.join(REPORTS_DIR, base_name + ".txt")

    parent = os.path.dirname(os.path.abspath(txt_path))
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)

    saved: Dict[str, str] = {}

    if txt_path.lower().endswith(".json"):
        with open(txt_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, default=str)
        saved["json_path"] = txt_path
    else:
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write(format_txt_report(results))
        saved["txt_path"] = txt_path

        if save_json:
            json_path = os.path.splitext(txt_path)[0] + ".json"
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2, default=str)
            saved["json_path"] = json_path

    return saved
