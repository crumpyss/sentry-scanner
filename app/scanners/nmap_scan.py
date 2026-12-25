"""Nmap discovery: finds hosts and services, then matches versions to CVEs."""
from __future__ import annotations

import logging
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from .. import cve, db
from ..config import Config, host_in_scope

log = logging.getLogger("sentry.nmap")


def build_command(cfg: Config, excludefile: str) -> list[str]:
    opts = cfg.section("nmap")
    cmd = ["nmap", "-sV", "--version-light", f"-T{int(opts.get('timing', 3))}",
           "--top-ports", str(int(opts.get("top_ports", 1000))),
           "--open", "-oX", "-", "--excludefile", excludefile]
    cmd += [str(a) for a in opts.get("extra_args") or []]
    cmd += cfg.target_cidrs()
    return cmd


def parse(xml_text: str) -> tuple[list[dict], list[dict]]:
    root = ET.fromstring(xml_text)
    hosts, services = [], []
    for h in root.findall("host"):
        if (h.find("status") is not None) and h.find("status").get("state") != "up":
            continue
        ip = mac = vendor = None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr"), a.get("vendor")
        hn = h.find("hostnames/hostname")
        osm = h.find("os/osmatch")
        hosts.append({"ip": ip, "mac": mac, "vendor": vendor,
                      "hostname": hn.get("name") if hn is not None else None,
                      "os": osm.get("name") if osm is not None else None})
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            s = p.find("service")
            cpes = [c.text for c in (s.findall("cpe") if s is not None else []) if c.text]
            services.append({
                "ip": ip, "port": int(p.get("portid")), "proto": p.get("protocol"),
                "name": s.get("name") if s is not None else None,
                "product": s.get("product") if s is not None else None,
                "version": s.get("version") if s is not None else None,
                "tunnel": s.get("tunnel") if s is not None else None,
                "cpe": next((c for c in cpes if c.startswith("cpe:/a")), cpes[0] if cpes else None),
            })
    return hosts, services


def cve_findings(services: list[dict], kev: dict, cache_hours: float = 24) -> list[dict]:
    findings = []
    for s in services:
        if not s.get("cpe") or not s.get("version"):
            continue
        for c in cve.lookup_cpe(s["cpe"], cache_hours):
            k = kev.get(c["id"])
            findings.append({
                "source": "nmap+nvd", "ip": s["ip"], "port": f"{s['port']}/{s['proto']}",
                "title": f"{c['id']} in {s.get('product') or s.get('name')} {s.get('version')}",
                "severity": c["score"], "cves": [c["id"]], "kev": bool(k),
                "description": c["description"] + "\n(Matched by version number; confirm before acting.)",
                "fix": cve.fix_for(s.get("product") or "", s.get("version") or "", c, k),
                "refs": [r["url"] for r in c["refs"][:5]],
            })
    return findings


def run(cfg: Config, scan_id: int) -> dict:
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as ex:
        ex.write("\n".join(cfg.excluded_ips()) + "\n")
        exfile = ex.name
    cmd = build_command(cfg, exfile)
    log.info("running %s", " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6 * 3600)
    if proc.returncode != 0:
        raise RuntimeError(f"nmap failed: {proc.stderr[-500:]}")
    hosts, services = parse(proc.stdout)
    # Belt and braces: drop anything outside scope even if nmap returned it.
    hosts = [h for h in hosts if host_in_scope(cfg, h["ip"])]
    services = [s for s in services if host_in_scope(cfg, s["ip"])]
    with db.tx() as c:
        for h in hosts:
            c.execute("INSERT OR REPLACE INTO hosts(scan_id,ip,hostname,mac,vendor,os) VALUES (?,?,?,?,?,?)",
                      (scan_id, h["ip"], h["hostname"], h["mac"], h["vendor"], h["os"]))
        for s in services:
            c.execute("INSERT INTO services(scan_id,ip,port,proto,name,product,version,cpe,tunnel)"
                      " VALUES (?,?,?,?,?,?,?,?,?)",
                      (scan_id, s["ip"], s["port"], s["proto"], s["name"], s["product"],
                       s["version"], s["cpe"], s["tunnel"]))
    kev = cve.kev_map()
    findings = cve_findings(services, kev, cfg.section("cve").get("cache_hours", 24))
    for f in findings:
        db.add_finding(scan_id, f)
    return {"hosts": len(hosts), "services": len(services), "findings": len(findings)}
