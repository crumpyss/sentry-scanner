"""SQLite storage."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .config import DATA_DIR

DB_PATH = DATA_DIR / "sentry.db"
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,            -- discovery | greenbone | nuclei | pentest | wazuh
  status TEXT NOT NULL,          -- queued | running | done | failed | blocked
  trigger TEXT NOT NULL,         -- schedule | manual
  started TEXT, finished TEXT,
  targets TEXT, excluded TEXT,
  approved_by TEXT, approval_note TEXT,
  error TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
  scan_id INTEGER, ip TEXT, hostname TEXT, mac TEXT, vendor TEXT, os TEXT,
  PRIMARY KEY (scan_id, ip)
);
CREATE TABLE IF NOT EXISTS services (
  scan_id INTEGER, ip TEXT, port INTEGER, proto TEXT, name TEXT,
  product TEXT, version TEXT, cpe TEXT, tunnel TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER, source TEXT, ip TEXT, port TEXT,
  title TEXT, severity REAL, severity_label TEXT,
  cves TEXT, kev INTEGER DEFAULT 0, fix TEXT, description TEXT, refs TEXT,
  fingerprint TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, value TEXT, fetched TEXT);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: Path | None = None) -> sqlite3.Connection:
    p = path or DB_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


_conn: sqlite3.Connection | None = None


def get() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        _conn = connect()
    return _conn


def set_connection(conn: sqlite3.Connection) -> None:
    global _conn
    _conn = conn


@contextmanager
def tx():
    with _lock:
        conn = get()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def create_scan(kind: str, trigger: str, targets: list[str], excluded: list[str],
                approved_by: str | None = None, approval_note: str | None = None,
                status: str = "running", error: str | None = None) -> int:
    with tx() as c:
        cur = c.execute(
            "INSERT INTO scans(kind,status,trigger,started,targets,excluded,approved_by,approval_note,error)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (kind, status, trigger, now(), json.dumps(targets), json.dumps(excluded),
             approved_by, approval_note, error))
        return cur.lastrowid


def finish_scan(scan_id: int, status: str = "done", error: str | None = None) -> None:
    with tx() as c:
        c.execute("UPDATE scans SET status=?, finished=?, error=? WHERE id=?",
                  (status, now(), error, scan_id))


def add_finding(scan_id: int, f: dict) -> None:
    fp = f"{f.get('ip')}|{f.get('port')}|{f.get('title')}"
    with tx() as c:
        c.execute(
            "INSERT INTO findings(scan_id,source,ip,port,title,severity,severity_label,cves,kev,fix,description,refs,fingerprint)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, f["source"], f.get("ip"), str(f.get("port") or ""), f["title"],
             float(f.get("severity") or 0), f.get("severity_label") or label(f.get("severity") or 0),
             json.dumps(f.get("cves") or []), int(bool(f.get("kev"))), f.get("fix") or "",
             f.get("description") or "", json.dumps(f.get("refs") or []), fp))


def label(score: float) -> str:
    score = float(score or 0)
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def cache_get(key: str, max_age_hours: float):
    row = get().execute("SELECT value, fetched FROM cache WHERE key=?", (key,)).fetchone()
    if not row:
        return None
    age = datetime.now(timezone.utc) - datetime.fromisoformat(row["fetched"])
    if age.total_seconds() > max_age_hours * 3600:
        return None
    return json.loads(row["value"])


def cache_put(key: str, value) -> None:
    with tx() as c:
        c.execute("INSERT OR REPLACE INTO cache(key,value,fetched) VALUES (?,?,?)",
                  (key, json.dumps(value), now()))


def setting(key: str, default=None):
    row = get().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return json.loads(row["value"]) if row else default


def set_setting(key: str, value) -> None:
    with tx() as c:
        c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES (?,?)", (key, json.dumps(value)))


def latest_scan_ids() -> dict[str, int]:
    """Latest finished scan id per kind."""
    rows = get().execute(
        "SELECT kind, MAX(id) AS id FROM scans WHERE status='done' GROUP BY kind").fetchall()
    return {r["kind"]: r["id"] for r in rows}
