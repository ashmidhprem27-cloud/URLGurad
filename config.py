"""
URLGuard Configuration Module.

Centralizes application constants, security limits, threat-detection
heuristics, file paths, and environment-based API credentials.
"""

import os
from typing import Dict, List, Tuple

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


APP_NAME = "URLGuard"
VERSION = "1.0.0"

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
REPORTS_DIR = os.path.join(OUTPUT_DIR, "reports")
DB_PATH = os.path.join(OUTPUT_DIR, "urlguard_history.db")

# Network & Security Limits
ALLOWED_SCHEMES: Tuple[str, ...] = ("http", "https")
ALLOWED_PORTS: Tuple[int, ...] = (80, 443)
CONNECT_TIMEOUT: int = 5
READ_TIMEOUT: int = 10
MAX_REDIRECTS: int = 5
MAX_HTML_BYTES: int = 2 * 1024 * 1024      # 2 MB cap for HTML content
MAX_FILE_BYTES: int = 10 * 1024 * 1024     # 10 MB cap for file inspection
API_TIMEOUT: int = 10

USER_AGENT: str = "URLGuard/1.0 (CLI Security Analyzer)"

# Threat Intelligence API Keys (from environment variables only)
VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
GOOGLE_SAFE_BROWSING_API_KEY: str = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
URLHAUS_AUTH_KEY: str = os.getenv("URLHAUS_AUTH_KEY", "").strip()

# Heuristic Datasets
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "lnkd.in", "soo.gd", "clck.ru",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work",
    "click", "link", "info", "ru", "su", "pw", "cc", "zip", "mov",
    "buzz", "monster", "icu", "cam", "cfd", "sbs",
}

SUSPICIOUS_KEYWORDS: List[str] = [
    "login", "signin", "sign-in", "verify", "verification", "update",
    "secure", "security", "account", "banking", "confirm", "password",
    "credential", "wallet", "suspend", "suspended", "urgent", "invoice",
    "paypal", "microsoft", "apple", "google", "amazon", "netflix",
    "webscr", "recover", "unlock", "billing", "support-desk",
]

PROTECTED_BRANDS: List[str] = [
    "google", "microsoft", "apple", "amazon", "paypal", "facebook",
    "instagram", "netflix", "github", "linkedin", "dropbox", "chase",
    "wellsfargo", "bankofamerica", "citibank", "binance", "coinbase",
    "cloudflare", "yahoo", "outlook", "office365", "adobe",
]

DANGEROUS_EXTENSIONS: Dict[str, str] = {
    ".exe": "Windows Executable",
    ".dll": "Windows Dynamic Link Library",
    ".bat": "Windows Batch Script",
    ".cmd": "Windows Command Script",
    ".ps1": "PowerShell Script",
    ".vbs": "VBScript File",
    ".js": "JavaScript File",
    ".jse": "Encoded JScript File",
    ".hta": "HTML Application",
    ".msi": "Windows Installer",
    ".scr": "Windows Screensaver Executable",
    ".pif": "Program Information File",
    ".jar": "Java Archive",
    ".apk": "Android Package",
    ".sh": "Shell Script",
    ".elf": "Linux ELF Binary",
    ".deb": "Debian Package",
    ".rpm": "RPM Package",
    ".iso": "Disk Image",
    ".img": "Disk Image",
    ".docm": "Macro-Enabled Word Document",
    ".xlsm": "Macro-Enabled Excel Workbook",
    ".pptm": "Macro-Enabled PowerPoint",
}

DANGEROUS_MIME_TYPES = {
    "application/x-dosexec",
    "application/x-msdownload",
    "application/x-executable",
    "application/x-sh",
    "application/x-shellscript",
    "application/x-bat",
    "application/x-msi",
    "application/java-archive",
    "application/vnd.android.package-archive",
    "application/x-iso9660-image",
    "application/hta",
}
