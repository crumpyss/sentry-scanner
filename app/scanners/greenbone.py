"""Greenbone (OpenVAS) full vulnerability scan through gvmd's socket.

Greenbone's "Full and fast" config keeps safe checks on, so it does not
run tests that are meant to crash services.
"""
from __future__ import annotations

import hashlib
import logging
import os
import time
import xml.etree.ElementTree as ET

from .. import cve, db
from ..config import Config, host_in_scope

log = logging.getLogger("sentry.greenbone")

PORT_LIST_NAME = "All IANA assigned TCP"
SCANNER_NAME = "OpenVAS Default"
REPORT_FILTER = "apply_overrides=0 min_qod=70 rows=-1 first=1 severity>0.0"


def _first_id(el: ET.Element, tag: str, name: str) -> str:
    for item in el.findall(tag):
        n = item.find("name")
        if n is not None and n.text == name:
            return item.get("id")
    raise RuntimeError(f"Greenbone has no {tag} named {name!r}")


def parse_report(xml_text: str | ET.Element, kev: dict) -> list[dict]:
    root = ET.fromstring(xml_text) if isinstance(xml_text, (str, bytes)) else xml_text
    out = []
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None:
            continue
        host_el = r.find("host")
        ip = (host_el.text or "").strip() if host_el is not None else ""
        sev = float((r.findtext("severity") or "0").strip() or 0)
        if sev <= 0:
            continue
        cves, urls = [], []
        for ref in nvt.findall("refs/ref"):
            if ref.get("type") == "cve":
                cves.append(ref.get("id"))
            elif ref.get("type") == "url":
                urls.append(ref.get("id"))
        solution = (nvt.findtext("solution") or "").strip()
        k = next((kev[c] for c in cves if c in kev), None)
        fix = solution or "See the references for the vendor's fix."
        if k and k.get("action"):
            fix = f"CISA says: {k['action']}\n{fix}"
        out.append({
            "source": "greenbone", "ip": ip, "port": r.findtext("port") or "",
            "title": (nvt.findtext("name") or r.findtext("name") or "Unnamed finding").strip(),
            "severity": sev, "cves": cves, "kev": bool(k),
            "description": (r.findtext("description") or nvt.findtext("summary") or "").strip()[:4000],
            "fix": fix, "refs": urls[:5],
        })
    return out


def _scope_key(hosts: list[str], excludes: list[str]) -> str:
    return hashlib.sha1(("|".join(hosts) + "#" + "|".join(sorted(excludes))).encode()).hexdigest()[:8]


def run(cfg: Config, scan_id: int, poll_seconds: int = 60, max_hours: float = 12) -> dict:
    from gvm.connections import UnixSocketConnection
    from gvm.protocols.gmp import Gmp
    from gvm.transforms import EtreeCheckCommandTransform

    opts = cfg.section("greenbone")
    hosts, excludes = cfg.target_cidrs(), cfg.excluded_ips()
    key = _scope_key(hosts, excludes)
    conn = UnixSocketConnection(path=opts.get("socket", "/run/gvmd/gvmd.sock"), timeout=300)
    with Gmp(connection=conn, transform=EtreeCheckCommandTransform()) as gmp:
        gmp.authenticate(opts.get("username", "admin"), os.environ.get("GVM_PASSWORD", ""))
        port_list = _first_id(gmp.get_port_lists(), "port_list", PORT_LIST_NAME)
        config_id = _first_id(gmp.get_scan_configs(), "config", opts.get("scan_config", "Full and fast"))
        scanner_id = _first_id(gmp.get_scanners(), "scanner", SCANNER_NAME)

        tname = f"Sentry scope {key}"
        found = gmp.get_targets(filter_string=f'name="{tname}"').findall("target")
        target_id = found[0].get("id") if found else gmp.create_target(
            name=tname, hosts=hosts, exclude_hosts=excludes, port_list_id=port_list,
            comment="Managed by Sentry").get("id")
        found = gmp.get_tasks(filter_string=f'name="{tname}"').findall("task")
        task_id = found[0].get("id") if found else gmp.create_task(
            name=tname, config_id=config_id, target_id=target_id, scanner_id=scanner_id,
            comment="Managed by Sentry").get("id")

        report_id = gmp.start_task(task_id).findtext("report_id")
        log.info("greenbone task %s started, report %s", task_id, report_id)
        deadline = time.time() + max_hours * 3600
        while True:
            status = gmp.get_task(task_id).find("task").findtext("status")
            if status in ("Done", "Stopped", "Interrupted"):
                break
            if time.time() > deadline:
                gmp.stop_task(task_id)
                raise RuntimeError("Greenbone scan ran past its time limit and was stopped.")
            time.sleep(poll_seconds)
        if status != "Done":
            raise RuntimeError(f"Greenbone scan ended with status {status}")
        report = gmp.get_report(report_id, filter_string=REPORT_FILTER, details=True, ignore_pagination=True)

    findings = [f for f in parse_report(report, cve.kev_map()) if host_in_scope(cfg, f["ip"])]
    for f in findings:
        db.add_finding(scan_id, f)
    return {"findings": len(findings), "greenbone_report": report_id}
