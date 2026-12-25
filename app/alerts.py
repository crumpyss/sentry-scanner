"""Pushover alert for new serious findings."""
from __future__ import annotations

import logging
import os

import httpx

from . import db

log = logging.getLogger("sentry.alerts")
ORDER = ["info", "low", "medium", "high", "critical"]


def new_findings(scan_id: int, kind: str, min_label: str = "high") -> list[dict]:
    """Findings in this scan at/above min_label that the previous scan of the same kind didn't have."""
    c = db.get()
    prev = c.execute("SELECT MAX(id) AS id FROM scans WHERE kind=? AND status='done' AND id<?",
                     (kind, scan_id)).fetchone()["id"]
    old = {r["fingerprint"] for r in c.execute("SELECT fingerprint FROM findings WHERE scan_id=?", (prev or -1,))}
    floor = ORDER.index(min_label)
    rows = c.execute("SELECT * FROM findings WHERE scan_id=?", (scan_id,)).fetchall()
    return [dict(r) for r in rows if r["fingerprint"] not in old and ORDER.index(r["severity_label"]) >= floor]


def send(scan_id: int, kind: str, min_label: str = "high") -> None:
    token, user = os.environ.get("PUSHOVER_TOKEN"), os.environ.get("PUSHOVER_USER")
    if not (token and user):
        return
    items = new_findings(scan_id, kind, min_label)
    if not items:
        return
    kev = sum(1 for i in items if i["kev"])
    lines = [f"{i['severity_label'].upper()}: {i['title']} on {i['ip']}" for i in items[:8]]
    msg = f"{len(items)} new {min_label}+ findings" + (f", {kev} actively exploited" if kev else "") + "\n" + "\n".join(lines)
    try:
        httpx.post("https://api.pushover.net/1/messages.json", timeout=20, data={
            "token": token, "user": user, "title": "Sentry", "message": msg[:1000],
            "priority": 1 if kev else 0})
    except Exception as e:
        log.warning("pushover failed: %s", e)


def notify(title: str, message: str, priority: int = 0) -> bool:
    token, user = os.environ.get("PUSHOVER_TOKEN"), os.environ.get("PUSHOVER_USER")
    if not (token and user):
        return False
    try:
        httpx.post("https://api.pushover.net/1/messages.json", timeout=20, data={
            "token": token, "user": user, "title": f"Sentry: {title}", "message": message[:1000],
            "priority": priority})
        return True
    except Exception as e:
        log.warning("pushover failed: %s", e)
        return False
