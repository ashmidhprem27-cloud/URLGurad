"""
URLGuard Custom Risk Assessment Engine.

Aggregates findings across all analysis layers, avoids double-counting
correlated indicators, prioritises confirmed threat intelligence matches,
assigns a 0-100 risk score and risk level (LOW, MODERATE, HIGH, CRITICAL),
and generates clear explanations and actionable recommendations.
"""

from typing import Any, Dict, List, Tuple

SEVERITY_WEIGHTS: Dict[str, int] = {
    "LOW": 8,
    "MEDIUM": 18,
    "HIGH": 30,
    "CRITICAL": 45,
}

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

# Group correlated finding IDs so overlapping signals do not double-count at 100%
CORRELATION_GROUPS: Dict[str, str] = {
    "url_http_no_tls": "transport_security",
    "redirect_https_downgrade": "transport_security",
    "content_insecure_password_form": "transport_security",
    "url_typosquatting": "brand_impersonation",
    "url_brand_impersonation": "brand_impersonation",
    "url_misleading_subdomain": "brand_impersonation",
    "ti_virustotal_malicious": "threat_intel_malicious",
    "ti_gsb_match": "threat_intel_malicious",
    "ti_urlhaus_listed": "threat_intel_malicious",
    "content_dangerous_download_links": "dangerous_files",
    "file_dangerous_extension": "dangerous_files",
    "file_dangerous_mime": "dangerous_files",
    "file_mime_mismatch": "dangerous_files",
}


def _categorise_score(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MODERATE"
    return "LOW"


def _build_recommendations(findings: List[Dict[str, str]], risk_level: str) -> List[str]:
    recs: List[str] = []
    ids = {f.get("id", "") for f in findings}

    if risk_level in ("HIGH", "CRITICAL"):
        recs.append("Do NOT visit this URL, submit credentials, or download any files from it.")

    if any(fid.startswith("ti_") for fid in ids):
        recs.append("Block or quarantine the URL/domain in your firewall, proxy, or DNS filter.")

    if "url_http_no_tls" in ids or "redirect_https_downgrade" in ids or "content_insecure_password_form" in ids:
        recs.append("Avoid submitting any sensitive information over unencrypted HTTP.")

    if any(fid.startswith("ssl_") for fid in ids):
        recs.append("Do not trust the site's identity until its SSL/TLS certificate issues are resolved.")

    if any(fid.startswith("redirect_") for fid in ids):
        recs.append("Investigate the full redirect chain before trusting the destination.")

    if any(fid.startswith("file_") or fid == "content_dangerous_download_links" for fid in ids):
        recs.append("Verify file integrity (SHA-256) and scan downloads in an isolated sandbox before opening.")

    if "url_typosquatting" in ids or "url_misleading_subdomain" in ids or "url_brand_impersonation" in ids:
        recs.append("Verify the official domain independently; this URL exhibits brand impersonation indicators.")

    if not recs:
        if findings:
            recs.append("Exercise standard caution and verify the website before submitting sensitive data.")
        else:
            recs.append("No known threats detected, but always verify legitimacy before entering credentials.")

    return recs


def assess_risk(analysis_results: Dict[str, Any]) -> Dict[str, Any]:
    """
    Calculate overall risk score (0-100), risk level, explanation, and
    recommendations from all module outputs.
    """
    raw_findings: List[Dict[str, str]] = []
    for section_key in (
        "url_analysis",
        "domain_analysis",
        "dns_analysis",
        "ssl_analysis",
        "redirect_analysis",
        "content_analysis",
        "file_analysis",
    ):
        section = analysis_results.get(section_key) or {}
        raw_findings.extend(section.get("findings", []))

    ti_section = analysis_results.get("threat_intel") or {}
    for service_key in ("virustotal", "google_safe_browsing", "urlhaus"):
        svc = ti_section.get(service_key) or {}
        raw_findings.extend(svc.get("findings", []))

    # Deduplicate findings by (id, evidence)
    seen = set()
    unique_findings: List[Dict[str, str]] = []
    for item in raw_findings:
        key = (item.get("id", ""), item.get("evidence", ""))
        if key not in seen:
            seen.add(key)
            unique_findings.append(item)

    # Sort highest severity first
    unique_findings.sort(
        key=lambda f: SEVERITY_ORDER.get(f.get("severity", "LOW"), 0),
        reverse=True,
    )

    # Score with correlation-group diminishing returns to avoid double-counting
    group_counts: Dict[str, int] = {}
    score_float = 0.0
    ti_confirmed_malicious = False

    for finding in unique_findings:
        fid = finding.get("id", "unknown")
        severity = finding.get("severity", "LOW").upper()
        base_weight = SEVERITY_WEIGHTS.get(severity, 8)

        if fid in ("ti_virustotal_malicious", "ti_gsb_match", "ti_urlhaus_listed"):
            ti_confirmed_malicious = True

        group = CORRELATION_GROUPS.get(fid, fid)
        count = group_counts.get(group, 0)
        group_counts[group] = count + 1

        if count == 0:
            score_float += base_weight
        elif count == 1:
            score_float += base_weight * 0.4
        else:
            score_float += base_weight * 0.15

    total_score = int(round(min(max(score_float, 0.0), 100.0)))

    # Threat intelligence priority floor
    if ti_confirmed_malicious and total_score < 75:
        total_score = 75

    risk_level = _categorise_score(total_score)

    if not unique_findings:
        explanation = (
            "No known threats or suspicious indicators were detected during this scan. "
            "Note: absence of findings does not guarantee a website is 100% safe."
        )
    else:
        top_titles = [f.get("title", "") for f in unique_findings[:3]]
        explanation = (
            "Assigned risk score {0}/100 ({1}) based on {2} finding(s), "
            "including: {3}."
        ).format(total_score, risk_level, len(unique_findings), "; ".join(top_titles))

    recommendations = _build_recommendations(unique_findings, risk_level)

    return {
        "risk_score": total_score,
        "risk_level": risk_level,
        "finding_count": len(unique_findings),
        "findings": unique_findings,
        "explanation": explanation,
        "recommendations": recommendations,
    }
