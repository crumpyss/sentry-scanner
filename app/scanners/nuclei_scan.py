"""Nuclei checks. Scheduled runs are safe-only; intrusive tests need an approval."""
from __future__ import annotations

import json
import logging
import subprocess
import tempfile

from .. import cve, db
from ..config import Config, host_in_scope

log = logging.getLogger("sentry.nuclei")

SEV = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0, "unknown": 0.0}
WEB_NAMES = {"http", "https", "http-proxy", "https-alt", "http-alt", "ssl/http"}


def targets_from_services(cfg: Config, services: list[dict]) -> list[str]:
    out = set()
    for s in services:
        if not host_in_scope(cfg, s["ip"]):
            continue
        name = (s.get("name") or "").lower()
        if name in WEB_NAMES or "http" in name:
            scheme = "https" if (s.get("tunnel") == "ssl" or "https" in name or s["port"] in (443, 8443)) else "http"
            out.add(f"{scheme}://{s['ip']}:{s['port']}")
        else:
            out.add(f"{s['ip']}:{s['port']}")
    return sorted(out)


def build_command(cfg: Config, listfile: str, intrusive: bool) -> list[str]:
    opts = cfg.section("nuclei")
    exclude = list(opts.get("always_exclude_tags") or ["dos"])
    if not intrusive:
        exclude += list(opts.get("safe_exclude_tags") or [])
    cmd = ["nuclei", "-l", listfile, "-jsonl", "-silent", "-nc", "-duc",
           "-rate-limit", str(int(opts.get("rate_limit", 50))),
           "-severity", "low,medium,high,critical",
           "-etags", ",".join(sorted(set(exclude)))]
    return cmd


def parse(jsonl: str, kev: dict) -> list[dict]:
    out = []
    for line in jsonl.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = r.get("info") or {}
        cls = info.get("classification") or {}
        cves = [c.upper() for c in (cls.get("cve-id") or []) if c]
        score = cls.get("cvss-score")
        sev = float(score) if score else SEV.get((info.get("severity") or "unknown").lower(), 0.0)
        k = next((kev[c] for c in cves if c in kev), None)
        fix = info.get("remediation") or ""
        if k and k.get("action"):
            fix = f"CISA says: {k['action']}\n{fix}".strip()
        if not fix:
            fix = "Patch or reconfigure the affected service; see the references."
        out.append({
            "source": "nuclei", "ip": r.get("ip") or r.get("host"),
            "port": str(r.get("port") or ""), "title": info.get("name") or r.get("template-id"),
            "severity": sev, "cves": cves, "kev": bool(k),
            "description": (info.get("description") or "") + (f"\nMatched at: {r.get('matched-at')}" if r.get("matched-at") else ""),
            "fix": fix, "refs": list(info.get("reference") or [])[:5],
        })
    return out


def run(cfg: Config, scan_id: int, services: list[dict], intrusive: bool = False) -> dict:
    targets = targets_from_services(cfg, services)
    if not targets:
        return {"targets": 0, "findings": 0}
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
        fh.write("\n".join(targets) + "\n")
        listfile = fh.name
    cmd = build_command(cfg, listfile, intrusive)
    log.info("running %s", " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8 * 3600)
    findings = [f for f in parse(proc.stdout, cve.kev_map()) if not f["ip"] or host_in_scope(cfg, f["ip"])]
    for f in findings:
        db.add_finding(scan_id, f)
    return {"targets": len(targets), "findings": len(findings)}
