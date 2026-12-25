"""Runs scans one at a time, always through the scope guard."""
from __future__ import annotations

import json
import logging
import threading
import traceback

from . import alerts, config, cve, db
from .scanners import greenbone, nmap_scan, nuclei_scan, wazuh

log = logging.getLogger("sentry.runner")
_running = threading.Lock()


def _services_from_latest_discovery() -> list[dict]:
    sid = db.latest_scan_ids().get("discovery")
    if not sid:
        return []
    return [dict(r) for r in db.get().execute("SELECT * FROM services WHERE scan_id=?", (sid,))]


def _job(kind: str, trigger: str, fn, approved_by=None, note=None) -> int | None:
    cfg = config.load()
    try:
        config.ready_to_scan(cfg)
    except config.ScopeError as e:
        sid = db.create_scan(kind, trigger, cfg.target_cidrs(), cfg.excluded_ips(),
                             status="blocked", error=str(e))
        log.warning("scan blocked: %s", e)
        return sid
    if not _running.acquire(blocking=False):
        log.info("another scan is running; skipping %s", kind)
        return None
    try:
        sid = db.create_scan(kind, trigger, cfg.target_cidrs(), cfg.excluded_ips(), approved_by, note)
        try:
            result = fn(cfg, sid)
            db.set_setting(f"result:{sid}", result)
            db.finish_scan(sid, "done")
            if cfg.section("alerts").get("pushover", True):
                alerts.send(sid, kind, cfg.section("alerts").get("min_severity", "high"))
        except Exception as e:
            log.error("scan %s failed: %s", sid, traceback.format_exc())
            db.finish_scan(sid, "failed", str(e)[:2000])
        return sid
    finally:
        _running.release()


def discovery(trigger="schedule"):
    return _job("discovery", trigger, nmap_scan.run)


def full(trigger="schedule"):
    """Weekly: fresh discovery, Greenbone, safe Nuclei, optional Wazuh."""
    ids = [discovery(trigger)]
    cfg = config.load()
    if cfg.section("greenbone").get("enabled", True):
        ids.append(_job("greenbone", trigger, greenbone.run))
    if cfg.section("nuclei").get("enabled", True):
        ids.append(_job("nuclei", trigger,
                        lambda c, sid: nuclei_scan.run(c, sid, _services_from_latest_discovery(), intrusive=False)))
    if cfg.section("wazuh").get("enabled"):
        ids.append(_job("wazuh", trigger, wazuh.run))
    return ids


def pentest(approved_by: str, note: str, hosts: list[str]):
    """Intrusive Nuclei run. Only ever started by a person in the GUI, never on a schedule."""
    def fn(cfg, sid):
        services = [s for s in _services_from_latest_discovery() if s["ip"] in set(hosts)]
        bad = [h for h in hosts if not config.host_in_scope(cfg, h)]
        if bad:
            raise config.ScopeError(f"Out of scope or excluded: {', '.join(bad)}")
        return nuclei_scan.run(cfg, sid, services, intrusive=True)
    return _job("pentest", "manual", fn, approved_by, note)


def pentest_due():
    """Monthly: ask for approval of an exploit test. This never runs the test itself."""
    cfg = config.load()
    try:
        config.ready_to_scan(cfg)
    except config.ScopeError as e:
        log.warning("monthly pen test not requested: %s", e)
        return None
    hosts = sorted({s["ip"] for s in _services_from_latest_discovery() if config.host_in_scope(cfg, s["ip"])})
    req = {"created": db.now(), "hosts": hosts, "status": "waiting"}
    db.set_setting("pentest_request", req)
    alerts.notify("Monthly pen test is due",
                  f"The monthly exploit test for {len(hosts)} hosts is waiting for your OK. "
                  "Open Sentry > Pen test to approve or skip it. Nothing runs until you do.")
    return req


def feeds():
    import subprocess
    try:  # keep Nuclei's templates current
        subprocess.run(["nuclei", "-update-templates", "-silent"], capture_output=True, timeout=900)
    except Exception as e:
        log.warning("nuclei template update failed: %s", e)
    n = cve.refresh_kev()
    log.info("KEV refreshed: %s entries", n)
    return n


def is_busy() -> bool:
    return _running.locked()
