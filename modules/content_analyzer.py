"""
URLGuard Website Content Analyzer.

Safely parses HTML using BeautifulSoup4 without executing any JavaScript.
Detects suspicious JavaScript patterns, hidden iframes, risky HTML forms,
external scripts, and potentially dangerous download links.
"""

import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

import tldextract
from bs4 import BeautifulSoup

from config import DANGEROUS_EXTENSIONS, SUSPICIOUS_TLDS

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)

# Static regex patterns for suspicious client-side JS (never executed)
_SUSPICIOUS_JS_PATTERNS = [
    ("eval_call", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("unescape_call", re.compile(r"\bunescape\s*\(", re.IGNORECASE)),
    ("from_char_code", re.compile(r"String\.fromCharCode\s*\(", re.IGNORECASE)),
    ("atob_decode", re.compile(r"\batob\s*\(", re.IGNORECASE)),
    ("document_write", re.compile(r"document\.write\s*\(", re.IGNORECASE)),
    ("activex_object", re.compile(r"ActiveXObject\s*\(", re.IGNORECASE)),
    ("hex_obfuscation", re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")),
]


def _get_registered_domain(url: str) -> str:
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    ext = _TLD_EXTRACTOR(host)
    return ext.registered_domain.lower() if ext.registered_domain else host


def _is_hidden_style(style: str) -> bool:
    s = (style or "").lower().replace(" ", "")
    return (
        "display:none" in s
        or "visibility:hidden" in s
        or "opacity:0" in s
        or "width:0" in s
        or "height:0" in s
    )


def analyze_content(html: str, base_url: str) -> Dict[str, Any]:
    """
    Statically analyse HTML content for phishing and malware indicators.
    """
    if not html:
        return {
            "base_url": base_url,
            "title": None,
            "external_scripts": [],
            "hidden_iframes": [],
            "forms": [],
            "download_links": [],
            "suspicious_js_hits": [],
            "findings": [],
        }

    soup = BeautifulSoup(html, "html.parser")
    base_domain = _get_registered_domain(base_url)
    title_tag = soup.find("title")
    page_title = title_tag.get_text(strip=True)[:120] if title_tag else None

    findings: List[Dict[str, str]] = []

    # 1. Script & suspicious JS analysis
    external_scripts: List[str] = []
    suspicious_js_hits: List[str] = []

    for script in soup.find_all("script"):
        src = (script.get("src") or "").strip()
        if src:
            abs_src = urljoin(base_url, src)
            script_domain = _get_registered_domain(abs_src)
            if script_domain and script_domain != base_domain and abs_src not in external_scripts:
                external_scripts.append(abs_src)
        else:
            code = script.string or script.get_text() or ""
            for label, pattern in _SUSPICIOUS_JS_PATTERNS:
                if pattern.search(code) and label not in suspicious_js_hits:
                    suspicious_js_hits.append(label)

    if suspicious_js_hits:
        findings.append({
            "id": "content_suspicious_js",
            "title": "Suspicious or obfuscated JavaScript patterns detected",
            "severity": "MEDIUM",
            "evidence": "Matched static JS patterns: {0}".format(", ".join(suspicious_js_hits)),
        })

    suspicious_ext_scripts = [
        s for s in external_scripts
        if _TLD_EXTRACTOR(_get_registered_domain(s)).suffix.lower() in SUSPICIOUS_TLDS
    ]
    if suspicious_ext_scripts:
        findings.append({
            "id": "content_suspicious_external_script",
            "title": "External script loaded from high-risk TLD",
            "severity": "HIGH",
            "evidence": "Script URL(s): {0}".format(", ".join(suspicious_ext_scripts[:3])),
        })
    elif len(external_scripts) >= 5:
        findings.append({
            "id": "content_many_external_scripts",
            "title": "Multiple external scripts loaded from third-party domains",
            "severity": "LOW",
            "evidence": "Loaded {0} external scripts from non-origin domains.".format(len(external_scripts)),
        })

    # 2. Hidden iframe detection
    hidden_iframes: List[str] = []
    for iframe in soup.find_all("iframe"):
        width = str(iframe.get("width", "")).strip()
        height = str(iframe.get("height", "")).strip()
        style = str(iframe.get("style", ""))
        src = urljoin(base_url, str(iframe.get("src", "")).strip()) if iframe.get("src") else "(inline)"

        if width in ("0", "0px") or height in ("0", "0px") or _is_hidden_style(style):
            hidden_iframes.append(src)

    if hidden_iframes:
        findings.append({
            "id": "content_hidden_iframe",
            "title": "Hidden iframe detected in HTML",
            "severity": "HIGH",
            "evidence": "Hidden iframe source(s): {0}".format(", ".join(hidden_iframes[:3])),
        })

    # 3. Form & credential harvesting analysis
    forms_info: List[Dict[str, Any]] = []
    for form in soup.find_all("form"):
        action_raw = (form.get("action") or "").strip()
        action_url = urljoin(base_url, action_raw) if action_raw else base_url
        method = (form.get("method") or "GET").upper()
        has_password = form.find("input", {"type": re.compile(r"^password$", re.I)}) is not None
        action_domain = _get_registered_domain(action_url)
        action_scheme = (urlparse(action_url).scheme or "").lower()

        forms_info.append({
            "action": action_url,
            "method": method,
            "has_password": has_password,
            "external_action": bool(action_domain and action_domain != base_domain),
        })

        if has_password and action_scheme == "http":
            findings.append({
                "id": "content_insecure_password_form",
                "title": "Password form submits over unencrypted HTTP",
                "severity": "HIGH",
                "evidence": "Form with password field submits to '{0}'.".format(action_url),
            })
        elif has_password and action_domain and action_domain != base_domain:
            findings.append({
                "id": "content_external_credential_form",
                "title": "Password form submits to external domain",
                "severity": "HIGH",
                "evidence": "Form on '{0}' submits credentials to '{1}'.".format(base_domain, action_url),
            })

    # 4. Dangerous download link detection
    download_links: List[str] = []
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        if not href or href.startswith(("#", "javascript:", "mailto:")):
            continue
        abs_href = urljoin(base_url, href)
        path_lower = (urlparse(abs_href).path or "").lower()
        has_download_attr = anchor.has_attr("download")
        is_dangerous_ext = any(path_lower.endswith(ext) for ext in DANGEROUS_EXTENSIONS)
        if is_dangerous_ext or has_download_attr:
            if abs_href not in download_links:
                download_links.append(abs_href)

    dangerous_only = [
        link for link in download_links
        if any((urlparse(link).path or "").lower().endswith(ext) for ext in DANGEROUS_EXTENSIONS)
    ]
    if dangerous_only:
        findings.append({
            "id": "content_dangerous_download_links",
            "title": "Potentially dangerous downloadable file links detected",
            "severity": "HIGH",
            "evidence": "Detected executable/script link(s): {0}".format(", ".join(dangerous_only[:3])),
        })

    return {
        "base_url": base_url,
        "title": page_title,
        "external_scripts": external_scripts,
        "hidden_iframes": hidden_iframes,
        "forms": forms_info,
        "download_links": download_links,
        "suspicious_js_hits": suspicious_js_hits,
        "findings": findings,
    }
