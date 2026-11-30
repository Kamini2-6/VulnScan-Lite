import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv("DB_PATH", os.path.join(ROOT, "vulnscan.db"))


def _conn():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with closing(_conn()) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id         TEXT PRIMARY KEY,
                domain     TEXT NOT NULL,
                target     TEXT NOT NULL,
                score      INTEGER NOT NULL,
                grade      TEXT NOT NULL,
                result     TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_scans_domain "
                  "ON scans(domain, created_at)")
        c.commit()


def domain_of(url: str) -> str:
    if "://" not in url:
        url = "https://" + url
    host = (urlparse(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def save_scan(scan_id: str, result: dict) -> None:
    with closing(_conn()) as c:
        c.execute(
            "INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?)",
            (scan_id, domain_of(result["target"]), result["target"],
             result["score"], result["grade"], json.dumps(result),
             datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )
        c.commit()


def get_scan(scan_id: str):
    with closing(_conn()) as c:
        row = c.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    data = dict(row)
    data["result"] = json.loads(data["result"])
    return data


def history(domain: str, limit: int = 30) -> list[dict]:
    with closing(_conn()) as c:
        rows = c.execute(
            "SELECT id, score, grade, created_at FROM scans "
            "WHERE domain = ? ORDER BY created_at DESC LIMIT ?",
            (domain, limit),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]   # oldest first, for the chart