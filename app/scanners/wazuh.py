"""Optional: pull Wazuh's agent vulnerability results into the same report."""
from __future__ import annotations

import os

import httpx

from .. import db
from ..config import Config, host_in_scope

INDEX = "wazuh-states-vulnerabilities-*"


def parse(hits: list[dict]) -> list[dict]:
    out = []
    for h in hits:
        s = h.get("_source") or {}
        v, pkg, agent = s.get("vulnerability") or {}, s.get("package") or {}, s.get("agent") or {}
        score = (v.get("score") or {}).get("base") or 0
        ip = (s.get("host") or {}).get("ip") or agent.get("ip")
        if isinstance(ip, list):
            ip = ip[0] if ip else None
        out.append({
            "source": "wazuh", "ip": ip, "port": "",
            "title": f"{v.get('id')} in {pkg.get('name')} {pkg.get('version')} on {agent.get('name')}",
            "severity": float(score), "cves": [v.get("id")] if v.get("id") else [],
            "description": v.get("description") or "",
            "fix": f"Update the {pkg.get('name')} package on {agent.get('name')} (Wazuh agent found it installed).",
            "refs": [v.get("reference")] if v.get("reference") else [],
        })
    return out


def run(cfg: Config, scan_id: int) -> dict:
    opts = cfg.section("wazuh")
    r = httpx.post(f"{opts['indexer_url'].rstrip('/')}/{INDEX}/_search",
                   json={"size": 5000, "query": {"match_all": {}}},
                   auth=(opts.get("username", "admin"), os.environ.get("WAZUH_PASSWORD", "")),
                   verify=bool(opts.get("verify_tls", False)), timeout=60)
    r.raise_for_status()
    kev = {}
    findings = parse(r.json().get("hits", {}).get("hits", []))
    findings = [f for f in findings if not f["ip"] or host_in_scope(cfg, f["ip"])]
    from .. import cve
    kev = cve.kev_map()
    for f in findings:
        f["kev"] = any(c in kev for c in f["cves"])
        db.add_finding(scan_id, f)
    return {"findings": len(findings)}
