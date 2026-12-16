# URLGuard – Multi-Layer URL Threat Analysis and Risk Assessment Tool

URLGuard is a Python-based command-line cybersecurity tool designed to analyse URLs for phishing indicators, suspicious redirects, SSL/TLS misconfigurations, malicious HTML/JavaScript patterns, dangerous downloadable files, and threat intelligence matches—rendering clear, colour-coded assessments directly in the Kali Linux terminal.

> **Disclaimer:** Only scan URLs and domains that you own or are explicitly authorised to assess. Absence of findings does not guarantee a website is 100% safe.

---

## 1. Project Objectives

- Demonstrate practical Python security engineering, networking, DNS, SSL/TLS, HTTP, and static content inspection.
- Enforce strong self-protection against Server-Side Request Forgery (SSRF), redirect loops, oversized payloads, and untrusted code execution.
- Provide an independent, explainable risk-scoring engine (0–100) with actionable recommendations, TXT/JSON reporting, and SQLite scan history.

---

## 2. Features

- **URL Validation & Lexical Analysis:** Protocol checks (`http`/`https`), IP-literal detection, URL shortener detection, punycode (`xn--`), deep subdomains, suspicious TLDs, phishing keywords, and Levenshtein-based typosquatting detection.
- **DNS & Domain Analysis:** `A`, `AAAA`, `MX`, `NS`, and `TXT` record lookups (`dnspython`), private/reserved IP flagging, `tldextract` domain parsing, and optional WHOIS domain age checks (`--full`).
- **SSL/TLS Certificate Analysis:** Strict certificate validation, expiry/remaining days inspection, hostname mismatch detection, and issuer/SAN extraction (`ssl` + `cryptography`).
- **Redirect Chain Analysis:** Manual hop-by-hop redirect tracing with SSRF revalidation on every hop, loop detection, excessive redirect detection, cross-domain tracking, and HTTPS-to-HTTP downgrade detection.
- **Static Website Content Analysis:** Safe HTML parsing (`BeautifulSoup4`) without executing JavaScript—detects obfuscated JS patterns, hidden iframes, insecure/external password forms, third-party scripts, and dangerous download links.
- **File Analysis (`--full`):** Safe size-capped download, SHA-256 hashing, `python-magic` / magic-byte MIME detection, and extension-vs-MIME masquerading detection. Never executes downloaded files.
- **Threat Intelligence Integration:** VirusTotal API v3, Google Safe Browsing API v4, and abuse.ch URLhaus—configured strictly via environment variables with `--no-external-apis` offline/privacy mode.
- **Custom Risk Assessment Engine:** Deduplicates findings, applies correlation-group diminishing returns to avoid double-counting, prioritises confirmed threat intel matches, and scores 0–100 (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`).
- **Rich CLI, Reports & SQLite History:** Colourful terminal tables, TXT/JSON reports in `output/reports/`, scan history (`--history`), retrieval (`--show ID`), and comparison (`--compare ID1 ID2`).

---

## 3. Technology Stack

- **Python 3**
- **Requests** & **BeautifulSoup4** (controlled HTTP & static HTML parsing)
- **dnspython** & **tldextract** & **python-whois** (DNS & domain metadata)
- **ssl**, **socket**, **cryptography** (TLS inspection)
- **hashlib** & **python-magic** (SHA-256 & MIME inspection)
- **Rich** (terminal UI)
- **SQLite3** (scan history)
- **Argparse** (CLI)
- **Pytest** (automated testing)

---

## 4. Installation

### Kali Linux

```bash
# 1. Update packages and install system dependencies (libmagic for python-magic)
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip libmagic1

# 2. Clone the repository and enter the directory
git clone https://github.com/ashmidhprem27-cloud/URLGurad.git
cd URLGurad

# 3. Create and activate a Python virtual environment
python3 -m venv venv
source venv/bin/activate

# 4. Install Python dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

### Windows (PowerShell)

```powershell
# 1. Clone the repository and enter the directory
git clone https://github.com/ashmidhprem27-cloud/URLGurad.git
cd URLGurad

# 2. Create and activate a Python virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 3. Install Python dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## 5. API Key Configuration

Copy `.env.example` to `.env` and add your keys (never commit `.env` to Git):

```bash
cp .env.example .env
```

Environment variables supported:
- `VIRUSTOTAL_API_KEY` – VirusTotal API v3 key
- `GOOGLE_SAFE_BROWSING_API_KEY` – Google Safe Browsing API v4 key
- `URLHAUS_AUTH_KEY` – Optional URLhaus Auth-Key

You can also run URLGuard without any API keys using `--no-external-apis`.

---

## 6. Usage Examples

```bash
# Basic scan
python3 urlguard.py -u https://example.com

# Full deep scan (includes WHOIS domain age and downloadable file inspection)
python3 urlguard.py -u https://example.com --full

# Save report to a custom filename (and export JSON)
python3 urlguard.py -u https://example.com -o custom_report.txt --json

# Scan multiple URLs from a file
python3 urlguard.py -l urls.txt

# Offline / privacy mode (skip VirusTotal, Google Safe Browsing, URLhaus)
python3 urlguard.py -u https://example.com --no-external-apis

# View scan history, inspect a past scan, or compare two scans
python3 urlguard.py --history
python3 urlguard.py --show 1
python3 urlguard.py --compare 1 2
```

---

## 7. Sample Terminal Output

```text
╭──────────────────────────────────────────────────────────────────╮
│ URLGuard - URL Threat Analysis Tool (v1.0.0)                     │
│ Target: https://example.com                                      │
╰──────────────────────────────────────────────────────────────────╯
[+] URL Validation: PASSED
[+] DNS Analysis: COMPLETED
[+] SSL/TLS Analysis: COMPLETED
[!] Redirect Analysis: SUSPICIOUS REDIRECT FOUND
[+] Website Content Analysis: COMPLETED
[+] File Analysis: COMPLETED
[+] VirusTotal: CHECKED
[+] Google Safe Browsing: CHECKED
[+] URLhaus: CHECKED

──────────────────────── RISK ASSESSMENT ─────────────────────────
Risk Score: 35/100
Risk Level: MODERATE
```

---

## 8. Project Architecture

```text
URLGuard/
├── urlguard.py                 # CLI entrypoint & orchestration pipeline
├── config.py                   # Constants, limits, heuristic lists, env config
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variable template
├── security/
│   ├── validator.py            # SSRF protection, IP/DNS/scheme/port validation
│   └── safe_requests.py        # Timeout, byte-capped, redirect-revalidating HTTP client
├── modules/
│   ├── url_analyzer.py         # Lexical, keyword, shortener, typosquatting checks
│   ├── domain_analyzer.py      # TLD extraction & WHOIS domain age checks
│   ├── dns_analyzer.py         # A, AAAA, MX, NS, TXT lookups & IP safety checks
│   ├── ssl_analyzer.py         # TLS verification, expiry & hostname checks
│   ├── redirect_analyzer.py    # Hop-by-hop redirect chain & downgrade analysis
│   ├── content_analyzer.py     # Static HTML/JS/iframe/form/link analysis
│   └── file_analyzer.py        # Safe file download, SHA-256 & MIME inspection
├── intelligence/
│   ├── virustotal.py           # VirusTotal API v3 client
│   ├── google_safe_browsing.py # Google Safe Browsing API v4 client
│   └── urlhaus.py              # abuse.ch URLhaus API client
├── analysis/
│   ├── risk_engine.py          # Weighted, correlation-aware 0-100 risk engine
│   └── reporter.py             # TXT and JSON report generator
├── database/
│   └── database.py             # SQLite scan history & comparison
├── tests/
│   └── test_urlguard.py        # Automated pytest suite
└── output/
    └── reports/                # Saved TXT/JSON assessment reports
```

---

## 9. Running Tests

```bash
pytest tests -v
```

---

## 10. Security Limitations & Future Improvements

- **Static Analysis Only:** URLGuard intentionally does not execute JavaScript in a headless browser, so heavily obfuscated client-side DOM-only phishing kits may evade static regex checks.
- **DNS Rebinding Window:** Pre-flight DNS validation blocks private/metadata IPs at resolution time, though an attacker with a 0-second TTL could attempt TOCTOU rebinding unless socket connections are pinned to the validated IP.
- **Future Improvements:** Pinning resolved IPs at the socket layer, adding async concurrent scanning for `-l` lists, and integrating Certificate Transparency log checks.
