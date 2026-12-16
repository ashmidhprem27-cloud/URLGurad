"""
URLGuard SQLite Scan History Database.

Stores previous scan results, retrieves scan history, fetches past reports,
and compares two scan results over time.
"""

import json
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional

from config import DB_PATH


class ScanDatabase:
    """SQLite persistence layer for URLGuard scan history."""

    def __init__(self, db_path: str = DB_PATH) -> None:
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    scan_date TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    finding_count INTEGER NOT NULL,
                    report_path TEXT,
                    results_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_scan(
        self,
        url: str,
        risk_score: int,
        risk_level: str,
        finding_count: int,
        results: Dict[str, Any],
        report_path: Optional[str] = None,
    ) -> int:
        """Persist a completed scan and return its database row ID."""
        scan_date = results.get("scan_date") or datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        payload = json.dumps(results, default=str)

        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (url, scan_date, risk_score, risk_level, finding_count, report_path, results_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (url, scan_date, risk_score, risk_level, finding_count, report_path, payload),
            )
            conn.commit()
            return int(cur.lastrowid)

    def get_history(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Retrieve recent scan summaries ordered newest-first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, url, scan_date, risk_score, risk_level, finding_count, report_path
                FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_scan_by_id(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve a full scan record (including parsed JSON results) by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
        if row is None:
            return None
        record = dict(row)
        try:
            record["results"] = json.loads(record["results_json"])
        except ValueError:
            record["results"] = {}
        return record

    def compare_scans(self, scan_id_1: int, scan_id_2: int) -> Optional[Dict[str, Any]]:
        """Compare two stored scans by ID and return score and finding differences."""
        s1 = self.get_scan_by_id(scan_id_1)
        s2 = self.get_scan_by_id(scan_id_2)
        if s1 is None or s2 is None:
            return None

        f1 = {
            f.get("title", "")
            for f in (s1.get("results", {}).get("risk_assessment", {}).get("findings", []))
        }
        f2 = {
            f.get("title", "")
            for f in (s2.get("results", {}).get("risk_assessment", {}).get("findings", []))
        }

        return {
            "scan_1": {
                "id": s1["id"],
                "url": s1["url"],
                "scan_date": s1["scan_date"],
                "risk_score": s1["risk_score"],
                "risk_level": s1["risk_level"],
            },
            "scan_2": {
                "id": s2["id"],
                "url": s2["url"],
                "scan_date": s2["scan_date"],
                "risk_score": s2["risk_score"],
                "risk_level": s2["risk_level"],
            },
            "score_delta": s2["risk_score"] - s1["risk_score"],
            "new_findings": sorted(f2 - f1),
            "resolved_findings": sorted(f1 - f2),
            "unchanged_findings": sorted(f1 & f2),
        }
