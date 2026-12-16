#!/usr/bin/env python3
"""
URLGuard - Multi-Layer URL Threat Analysis and Risk Assessment Tool.

Command-line interface for analysing URLs for phishing indicators,
suspicious redirects, SSL/TLS issues, risky content, and threat intelligence
matches, with Rich terminal output, TXT/JSON reporting, and SQLite history.
"""

import argparse
import os
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

# Ensure project root is on sys.path when invoked directly
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from analysis.reporter import save_report
from analysis.risk_engine import assess_risk
from config import APP_NAME, VERSION
from database.database import ScanDatabase
from intelligence.google_safe_browsing import check_google_safe_browsing
from intelligence.urlhaus import check_urlhaus
from intelligence.virustotal import check_virustotal
from modules.content_analyzer import analyze_content
from modules.dns_analyzer import analyze_dns
from modules.domain_analyzer import analyze_domain
from modules.file_analyzer import analyze_downloadable_files
from modules.redirect_analyzer import analyze_redirects
from modules.ssl_analyzer import analyze_ssl
from modules.url_analyzer import analyze_url
from security.safe_requests import safe_get
from security.validator import validate_target_url

console = Console()

RISK_COLORS = {
    "LOW": "green",
    "MODERATE": "yellow",
    "HIGH": "orange1",
    "CRITICAL": "bold red",
}


def scan_url(
    target_url: str,
    full_scan: bool = False,
    no_external_apis: bool = False,
    output_path: Optional[str] = None,
    save_json: bool = False,
    db: Optional[ScanDatabase] = None,
) -> Dict[str, Any]:
    """
    Execute the full URLGuard multi-layer analysis pipeline on a single URL.
    """
    console.print()
    console.print(Panel.fit(
        "[bold cyan]{0}[/bold cyan] - URL Threat Analysis Tool (v{1})\n[dim]Target:[/dim] {2}".format(
            APP_NAME, VERSION, target_url
        ),
        border_style="cyan",
    ))

    # 1. URL & SSRF Validation
    validation = validate_target_url(target_url, resolve_dns=True)
    if not validation["valid"]:
        console.print("[bold red][-] URL Validation: FAILED[/bold red] ({0})".format(validation["reason"]))
        return {
            "url": target_url,
            "valid": False,
            "error": validation["reason"],
            "scan_date": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

    console.print("[green][+] URL Validation: PASSED[/green]")
    parsed = validation["parsed"]
    hostname = (parsed.hostname or "").lower().rstrip(".")
    scheme = (parsed.scheme or "https").lower()
    port = parsed.port or (443 if scheme == "https" else 80)

    # 2. URL Structure & Heuristics
    url_analysis = analyze_url(target_url)

    # 3. Domain & Registration (WHOIS in --full mode)
    domain_analysis = analyze_domain(target_url, lookup_whois=full_scan)

    # 4. DNS Analysis
    dns_analysis = analyze_dns(hostname)
    console.print("[green][+] DNS Analysis: COMPLETED[/green]")

    # 5. SSL/TLS Analysis
    ssl_analysis = analyze_ssl(hostname, port=port, scheme=scheme)
    if ssl_analysis.get("findings"):
        console.print("[yellow][!] SSL/TLS Analysis: ISSUES DETECTED[/yellow]")
    else:
        console.print("[green][+] SSL/TLS Analysis: COMPLETED[/green]")

    # 6. Redirect Analysis
    redirect_analysis = analyze_redirects(target_url)
    if redirect_analysis.get("findings"):
        console.print("[yellow][!] Redirect Analysis: SUSPICIOUS REDIRECT FOUND[/yellow]")
    else:
        console.print("[green][+] Redirect Analysis: COMPLETED[/green]")

    # 7. Website Content Analysis (on final URL)
    final_url = redirect_analysis.get("final_url") or target_url
    resp, fetch_err = safe_get(final_url, follow_redirects=False)
    if resp is not None and not fetch_err:
        content_analysis = analyze_content(resp.text, final_url)
        console.print("[green][+] Website Content Analysis: COMPLETED[/green]")
    else:
        content_analysis = {
            "base_url": final_url,
            "error": fetch_err,
            "download_links": [],
            "findings": [],
        }
        console.print("[yellow][!] Website Content Analysis: SKIPPED[/yellow] ({0})".format(fetch_err))

    # 8. File Analysis
    download_links = content_analysis.get("download_links", [])
    if download_links and full_scan:
        file_analysis = analyze_downloadable_files(download_links)
        console.print("[green][+] File Analysis: COMPLETED[/green] ({0} file(s) inspected)".format(
            file_analysis.get("inspected_count", 0)
        ))
    else:
        file_analysis = {"inspected_count": 0, "files": [], "findings": []}
        console.print("[green][+] File Analysis: COMPLETED[/green] ({0} downloadable link(s) found)".format(
            len(download_links)
        ))

    # 9. Threat Intelligence (unless disabled)
    threat_intel: Dict[str, Any] = {}
    if no_external_apis:
        console.print("[dim][*] Threat Intelligence: SKIPPED (--no-external-apis)[/dim]")
    else:
        vt = check_virustotal(target_url)
        gsb = check_google_safe_browsing(target_url)
        uh = check_urlhaus(target_url)
        threat_intel = {
            "virustotal": vt,
            "google_safe_browsing": gsb,
            "urlhaus": uh,
        }
        for svc in (vt, gsb, uh):
            st = svc.get("status", "skipped").upper()
            color = "red" if svc.get("findings") else ("green" if st == "CHECKED" else "dim")
            console.print("[{0}][+] {1}: {2}[/{0}]".format(color, svc.get("service"), st))

    results: Dict[str, Any] = {
        "url": target_url,
        "valid": True,
        "scan_date": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "full_scan": full_scan,
        "url_analysis": url_analysis,
        "domain_analysis": domain_analysis,
        "dns_analysis": dns_analysis,
        "ssl_analysis": ssl_analysis,
        "redirect_analysis": redirect_analysis,
        "content_analysis": content_analysis,
        "file_analysis": file_analysis,
        "threat_intel": threat_intel,
    }

    # 10. Risk Assessment
    risk_assessment = assess_risk(results)
    results["risk_assessment"] = risk_assessment

    _render_summary(results)

    # 11. Save Report & History
    saved_paths = save_report(results, output_path=output_path, save_json=save_json)
    primary_report = saved_paths.get("txt_path") or saved_paths.get("json_path")
    results["report_paths"] = saved_paths

    if db is not None:
        scan_id = db.save_scan(
            url=target_url,
            risk_score=risk_assessment["risk_score"],
            risk_level=risk_assessment["risk_level"],
            finding_count=risk_assessment["finding_count"],
            results=results,
            report_path=primary_report,
        )
        results["scan_id"] = scan_id

    console.print("\n[green]Report saved successfully:[/green] {0}".format(primary_report))
    if "json_path" in saved_paths and "txt_path" in saved_paths:
        console.print("[green]JSON report saved:[/green] {0}".format(saved_paths["json_path"]))

    return results


def _render_summary(results: Dict[str, Any]) -> None:
    """Display the Risk Assessment, Findings, Redirects, and Recommendations."""
    risk = results.get("risk_assessment", {})
    score = risk.get("risk_score", 0)
    level = risk.get("risk_level", "LOW")
    color = RISK_COLORS.get(level, "white")

    console.print()
    console.rule("[bold]RISK ASSESSMENT[/bold]")
    console.print("Risk Score: [{0}]{1}/100[/{0}]".format(color, score))
    console.print("Risk Level: [{0}]{1}[/{0}]".format(color, level))
    console.print("[dim]{0}[/dim]".format(risk.get("explanation", "")))

    findings = risk.get("findings", [])
    if findings:
        table = Table(title="Security Findings", show_lines=True)
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Finding", style="white")
        table.add_column("Evidence", style="dim")
        for f in findings:
            sev = f.get("severity", "LOW")
            sev_color = RISK_COLORS.get(sev, "white")
            table.add_row(
                "[{0}]{1}[/{0}]".format(sev_color, sev),
                f.get("title", ""),
                f.get("evidence", ""),
            )
        console.print()
        console.print(table)
    else:
        console.print("\n[green]Findings:[/green] No known threats or suspicious indicators detected.")

    chain = (results.get("redirect_analysis") or {}).get("chain", [])
    if chain:
        console.print("\n[bold]Redirect Chain:[/bold]")
        for hop in chain:
            console.print("  {0}. [{1}] {2} -> {3}".format(
                hop.get("hop"), hop.get("status_code"), hop.get("from_url"), hop.get("to_url")
            ))

    console.print("\n[bold]Recommendations:[/bold]")
    for rec in risk.get("recommendations", []):
        console.print("  - {0}".format(rec))


def _show_history(db: ScanDatabase) -> None:
    rows = db.get_history(limit=25)
    if not rows:
        console.print("[yellow]No scan history found.[/yellow]")
        return

    table = Table(title="URLGuard Scan History")
    table.add_column("ID", justify="right", style="cyan")
    table.add_column("Date (UTC)", style="dim")
    table.add_column("Score", justify="right")
    table.add_column("Level", style="bold")
    table.add_column("Findings", justify="right")
    table.add_column("Target URL", style="white")

    for r in rows:
        lvl = r["risk_level"]
        color = RISK_COLORS.get(lvl, "white")
        table.add_row(
            str(r["id"]),
            r["scan_date"],
            "{0}/100".format(r["risk_score"]),
            "[{0}]{1}[/{0}]".format(color, lvl),
            str(r["finding_count"]),
            r["url"],
        )
    console.print(table)


def _compare_scans(db: ScanDatabase, id1: int, id2: int) -> None:
    diff = db.compare_scans(id1, id2)
    if diff is None:
        console.print("[red]One or both scan IDs ({0}, {1}) were not found.[/red]".format(id1, id2))
        return

    s1, s2 = diff["scan_1"], diff["scan_2"]
    console.print(Panel.fit(
        "Scan #{0} ({1}, {2}/100 {3}) vs Scan #{4} ({5}, {6}/100 {7})\nScore Delta: {8:+d}".format(
            s1["id"], s1["url"], s1["risk_score"], s1["risk_level"],
            s2["id"], s2["url"], s2["risk_score"], s2["risk_level"],
            diff["score_delta"],
        ),
        title="Scan Comparison",
        border_style="cyan",
    ))
    if diff["new_findings"]:
        console.print("[red]New Findings:[/red]")
        for item in diff["new_findings"]:
            console.print("  + {0}".format(item))
    if diff["resolved_findings"]:
        console.print("[green]Resolved Findings:[/green]")
        for item in diff["resolved_findings"]:
            console.print("  - {0}".format(item))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="urlguard",
        description="URLGuard - Multi-Layer URL Threat Analysis and Risk Assessment Tool",
    )
    parser.add_argument("-u", "--url", help="Target URL to analyse (e.g. https://example.com)")
    parser.add_argument("-l", "--list", dest="url_list", help="Path to file containing URLs (one per line)")
    parser.add_argument("--full", action="store_true", help="Run full deep scan (includes WHOIS and file analysis)")
    parser.add_argument("-o", "--output", help="Output report filename or path (saved under output/reports/ if relative)")
    parser.add_argument("--json", action="store_true", help="Also export results as JSON alongside TXT report")
    parser.add_argument(
        "--no-external-apis",
        action="store_true",
        help="Disable external Threat Intelligence APIs (VirusTotal, Google Safe Browsing, URLhaus)",
    )
    parser.add_argument("--history", action="store_true", help="Display recent scan history from SQLite")
    parser.add_argument("--show", type=int, metavar="ID", help="Display a previous scan report by ID")
    parser.add_argument(
        "--compare",
        nargs=2,
        type=int,
        metavar=("ID1", "ID2"),
        help="Compare two stored scans by their IDs",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    db = ScanDatabase()

    if args.history:
        _show_history(db)
        return 0

    if args.show is not None:
        rec = db.get_scan_by_id(args.show)
        if rec is None:
            console.print("[red]Scan ID {0} not found.[/red]".format(args.show))
            return 1
        _render_summary(rec["results"])
        return 0

    if args.compare:
        _compare_scans(db, args.compare[0], args.compare[1])
        return 0

    targets: List[str] = []
    if args.url:
        targets.append(args.url.strip())

    if args.url_list:
        if not os.path.isfile(args.url_list):
            console.print("[red]URL list file not found: {0}[/red]".format(args.url_list))
            return 1
        with open(args.url_list, "r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    targets.append(stripped)

    if not targets:
        parser.print_help()
        return 1

    for idx, target in enumerate(targets):
        out = args.output if len(targets) == 1 else None
        scan_url(
            target_url=target,
            full_scan=args.full,
            no_external_apis=args.no_external_apis,
            output_path=out,
            save_json=args.json,
            db=db,
        )
        if idx < len(targets) - 1:
            console.print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
