"""
URLGuard File Analyzer.

Inspects downloadable files safely (never executing them): checks file
extensions, MIME types (via python-magic or magic-byte fallback), enforces
file size caps, and computes SHA-256 hashes.
"""

import hashlib
import os
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from config import DANGEROUS_EXTENSIONS, DANGEROUS_MIME_TYPES, MAX_FILE_BYTES
from security.safe_requests import safe_get

try:
    import magic  # type: ignore
except ImportError:
    magic = None


def _detect_mime_fallback(data: bytes, content_type: str = "") -> str:
    """Detect MIME type using magic bytes when python-magic is unavailable."""
    if data.startswith(b"MZ"):
        return "application/x-dosexec"
    if data.startswith(b"\x7fELF"):
        return "application/x-executable"
    if data.startswith(b"%PDF"):
        return "application/pdf"
    if data.startswith(b"PK\x03\x04"):
        return "application/zip"
    if data.startswith(b"#!") and (b"sh" in data[:64] or b"bash" in data[:64]):
        return "application/x-sh"
    if content_type:
        return content_type.split(";", 1)[0].strip().lower()
    return "application/octet-stream"


def detect_mime_type(data: bytes, content_type: str = "") -> str:
    """Determine MIME type using python-magic if available, else magic bytes."""
    if magic is not None and data:
        try:
            detected = magic.from_buffer(data[:4096], mime=True)
            if detected:
                return str(detected).lower()
        except Exception:
            pass
    return _detect_mime_fallback(data, content_type)


def analyze_file_url(url: str, max_bytes: int = MAX_FILE_BYTES) -> Dict[str, Any]:
    """
    Safely download (up to max_bytes) and statically inspect a file URL.
    Never executes any downloaded content.
    """
    path = urlparse(url).path or ""
    _, ext = os.path.splitext(path.lower())

    info: Dict[str, Any] = {
        "url": url,
        "extension": ext,
        "mime_type": None,
        "size_bytes": 0,
        "truncated": False,
        "sha256": None,
        "dangerous_extension": ext in DANGEROUS_EXTENSIONS,
        "error": None,
        "findings": [],
    }

    findings: List[Dict[str, str]] = []
    if ext in DANGEROUS_EXTENSIONS:
        findings.append({
            "id": "file_dangerous_extension",
            "title": "Dangerous file extension ({0})".format(ext),
            "severity": "HIGH",
            "evidence": "{0} ({1}) at '{2}'.".format(DANGEROUS_EXTENSIONS[ext], ext, url),
        })

    resp, err = safe_get(url, max_bytes=max_bytes, follow_redirects=True)
    if err or resp is None:
        info["error"] = err
        info["findings"] = findings
        return info

    data = resp.content
    info["size_bytes"] = len(data)
    info["truncated"] = resp.truncated
    info["sha256"] = hashlib.sha256(data).hexdigest()

    content_type = resp.headers.get("Content-Type", "")
    mime = detect_mime_type(data, content_type)
    info["mime_type"] = mime

    if mime in DANGEROUS_MIME_TYPES:
        findings.append({
            "id": "file_dangerous_mime",
            "title": "Executable or high-risk MIME type detected",
            "severity": "HIGH",
            "evidence": "Detected MIME type '{0}' (SHA-256: {1}).".format(mime, info["sha256"]),
        })

    # Detect masquerading (e.g., .pdf/.jpg/.txt that is actually an executable)
    benign_exts = {".pdf", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".csv"}
    if ext in benign_exts and mime in DANGEROUS_MIME_TYPES:
        findings.append({
            "id": "file_mime_mismatch",
            "title": "File extension and MIME type mismatch (masquerading)",
            "severity": "CRITICAL",
            "evidence": "File '{0}' claims extension '{1}' but has MIME '{2}'.".format(url, ext, mime),
        })

    info["findings"] = findings
    return info


def analyze_downloadable_files(
    urls: List[str],
    max_files: int = 3,
    max_bytes: int = MAX_FILE_BYTES,
) -> Dict[str, Any]:
    """
    Analyse up to `max_files` downloadable file URLs and aggregate findings.
    """
    files: List[Dict[str, Any]] = []
    findings: List[Dict[str, str]] = []

    for file_url in urls[:max_files]:
        res = analyze_file_url(file_url, max_bytes=max_bytes)
        files.append(res)
        findings.extend(res.get("findings", []))

    return {
        "inspected_count": len(files),
        "files": files,
        "findings": findings,
    }
