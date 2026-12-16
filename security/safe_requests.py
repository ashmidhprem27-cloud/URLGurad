"""
URLGuard Safe HTTP Client.

Wraps `requests.Session` with strict SSRF revalidation on every redirect hop,
connection/read timeouts, response size limits, and disabled automatic redirects.
"""

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

import requests

from config import (
    CONNECT_TIMEOUT,
    MAX_HTML_BYTES,
    MAX_REDIRECTS,
    READ_TIMEOUT,
    USER_AGENT,
)
from security.validator import validate_target_url


class UnsafeTargetError(Exception):
    """Raised when a target URL or redirect destination fails SSRF/security checks."""


class SafeHTTPResponse:
    """Container for a safely fetched HTTP response and its metadata."""

    def __init__(
        self,
        url: str,
        status_code: int,
        headers: Dict[str, str],
        content: bytes,
        truncated: bool = False,
        redirect_chain: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self.url = url
        self.status_code = status_code
        self.headers = headers
        self.content = content
        self.truncated = truncated
        self.redirect_chain = redirect_chain or []

    @property
    def text(self) -> str:
        """Decode content safely as UTF-8 with replacement for invalid bytes."""
        return self.content.decode("utf-8", errors="replace")


def _create_session() -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    return session


def safe_get(
    url: str,
    max_bytes: int = MAX_HTML_BYTES,
    follow_redirects: bool = True,
    max_redirects: int = MAX_REDIRECTS,
    verify_ssl: bool = True,
) -> Tuple[Optional[SafeHTTPResponse], Optional[str]]:
    """
    Perform a controlled HTTP GET request with SSRF validation on the initial
    URL and every redirect hop, plus strict byte and timeout limits.

    Returns (SafeHTTPResponse, None) on success, or (None, error_message) on failure.
    """
    session = _create_session()
    current_url = url
    visited_urls = []
    redirect_chain: List[Dict[str, Any]] = []

    try:
        for hop in range(max_redirects + 1):
            validation = validate_target_url(current_url, resolve_dns=True)
            if not validation["valid"]:
                return None, "Blocked URL '{0}': {1}".format(current_url, validation["reason"])

            if current_url in visited_urls:
                return None, "Redirect loop detected at '{0}'.".format(current_url)
            visited_urls.append(current_url)

            try:
                resp = session.get(
                    current_url,
                    timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                    allow_redirects=False,
                    stream=True,
                    verify=verify_ssl,
                )
            except requests.exceptions.SSLError as exc:
                return None, "SSL/TLS verification error for '{0}': {1}".format(current_url, exc)
            except requests.exceptions.Timeout:
                return None, "Connection or read timed out for '{0}'.".format(current_url)
            except requests.exceptions.RequestException as exc:
                return None, "HTTP request failed for '{0}': {1}".format(current_url, exc)

            # Handle HTTP redirects manually so every hop is revalidated
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location", "").strip()
                resp.close()

                if not location:
                    return None, "Redirect status {0} without Location header.".format(resp.status_code)

                next_url = urljoin(current_url, location)
                redirect_chain.append({
                    "hop": hop + 1,
                    "from_url": current_url,
                    "to_url": next_url,
                    "status_code": resp.status_code,
                })

                if not follow_redirects:
                    return SafeHTTPResponse(
                        url=current_url,
                        status_code=resp.status_code,
                        headers=dict(resp.headers),
                        content=b"",
                        truncated=False,
                        redirect_chain=redirect_chain,
                    ), None

                if hop >= max_redirects:
                    return None, "Exceeded maximum redirect limit ({0}).".format(max_redirects)

                current_url = next_url
                continue

            # Non-redirect response: stream up to max_bytes
            chunks: List[bytes] = []
            total_read = 0
            truncated = False
            try:
                for chunk in resp.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    remaining = max_bytes - total_read
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total_read += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total_read += len(chunk)
            finally:
                resp.close()

            return SafeHTTPResponse(
                url=current_url,
                status_code=resp.status_code,
                headers=dict(resp.headers),
                content=b"".join(chunks),
                truncated=truncated,
                redirect_chain=redirect_chain,
            ), None

        return None, "Exceeded maximum redirect limit ({0}).".format(max_redirects)
    finally:
        session.close()


def safe_head_or_range_check(
    url: str,
    verify_ssl: bool = True,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Safely inspect headers of a URL (using HEAD, falling back to a small GET)
    without downloading large payloads.
    """
    validation = validate_target_url(url, resolve_dns=True)
    if not validation["valid"]:
        return None, "Blocked URL '{0}': {1}".format(url, validation["reason"])

    session = _create_session()
    try:
        try:
            resp = session.head(
                url,
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                allow_redirects=False,
                verify=verify_ssl,
            )
            info = {
                "url": url,
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
            }
            resp.close()
            return info, None
        except requests.exceptions.RequestException as exc:
            return None, "HEAD request failed for '{0}': {1}".format(url, exc)
    finally:
        session.close()
