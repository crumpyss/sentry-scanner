"""Builds the combined report and its PDF."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import db

TEMPLATES = Path(__file__).parent / "templates"
env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
KINDS = ("discovery", "greenbone", "nuclei", "wazuh", "pentest")


def _row(r) -> dict:
    d = dict(r)
    d["cves"] = json.loads(d.get("cves") or "[]")
    d["refs"] = json.loads(d.get("refs") or "[]")
    return d


def build(tz: str = "UTC") -> dict:
    c = db.get()
    latest = db.latest_scan_ids()
    scan_ids = [latest[k] for k in KINDS if k in latest]
    findings = []
    if scan_ids:
        q = ",".join("?" * len(scan_ids))
        findings = [_row(r) for r in c.execute(f"SELECT * FROM findings WHERE scan_id IN ({q})", scan_ids)]

    # Merge duplicates: same host + same CVE (or same title) from more than one source.
    merged: dict[tuple, dict] = {}
    for f in findings:
        key = (f["ip"], tuple(sorted(f["cves"])) or f["title"].lower())
        if key in merged:
            m = merged[key]
            m["sources"].add(f["source"])
            if f["severity"] > m["severity"]:
                m.update({k: f[k] for k in ("severity", "severity_label", "title")})
            m["kev"] = m["kev"] or f["kev"]
            if f["source"] == "greenbone" and f["fix"]:
                m["fix"] = f["fix"]  # Greenbone's solution text is usually the most specific
        else:
            merged[key] = {**f, "sources": {f["source"]}}
    items = sorted(merged.values(), key=lambda f: (not f["kev"], ORDER.get(f["severity_label"], 9), -f["severity"], f["ip"] or ""))
    for f in items:
        f["sources"] = ", ".join(sorted(f["sources"]))

    hosts, services_by_ip = [], defaultdict(list)
    if "discovery" in latest:
        hosts = [dict(r) for r in c.execute("SELECT * FROM hosts WHERE scan_id=? ORDER BY ip", (latest["discovery"],))]
        for s in c.execute("SELECT * FROM services WHERE scan_id=? ORDER BY ip, port", (latest["discovery"],)):
            services_by_ip[s["ip"]].append(dict(s))
    per_host = Counter(f["ip"] for f in items if f["severity_label"] in ("critical", "high"))
    for h in hosts:
        h["services"] = services_by_ip.get(h["ip"], [])
        h["serious"] = per_host.get(h["ip"], 0)

    scans = {}
    for k in KINDS:
        if k in latest:
            s = dict(c.execute("SELECT * FROM scans WHERE id=?", (latest[k],)).fetchone())
            for col in ("targets", "excluded"):
                s[col] = ", ".join(json.loads(s.get(col) or "[]"))
            s["finished"] = (s.get("finished") or "").replace("T", " ").split("+")[0]
            scans[k] = s
    counts = Counter(f["severity_label"] for f in items)
    return {
        "generated": datetime.now(ZoneInfo(tz)).strftime("%b %d, %Y %I:%M %p %Z"),
        "findings": items,
        "counts": {k: counts.get(k, 0) for k in ("critical", "high", "medium", "low")},
        "kev_count": sum(1 for f in items if f["kev"]),
        "hosts": hosts,
        "scans": scans,
    }


def html(data: dict) -> str:
    return env.get_template("report.html").render(**data)


def pdf(data: dict) -> bytes:
    from weasyprint import HTML
    return HTML(string=html(data), base_url=str(TEMPLATES)).write_pdf()
