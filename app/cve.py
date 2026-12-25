"""CVE lookups: NVD (by CPE) and the CISA Known Exploited Vulnerabilities list."""
from __future__ import annotations

import logging
import os
import time

import httpx

from . import db

log = logging.getLogger("sentry.cve")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = "Sentry/1.0 (homelab vulnerability scanner)"

_last_call = 0.0


def cpe22_to_23(cpe: str) -> str | None:
    """Turn nmap's cpe:/a:vendor:product:version into a CPE 2.3 match string.
    Returns None when there is no version, since a versionless lookup is noise."""
    if not cpe:
        return None
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if not cpe.startswith("cpe:/"):
        return None
    parts = cpe[5:].split(":")
    while len(parts) < 4:
        parts.append("")
    part, vendor, product, version = parts[:4]
    if not (vendor and product and version):
        return None
    fields = [part, vendor, product, version] + ["*"] * 7
    return "cpe:2.3:" + ":".join(fields)


def _throttle() -> None:
    global _last_call
    gap = 0.7 if os.environ.get("NVD_API_KEY") else 6.5
    wait = _last_call + gap - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _last_call = time.monotonic()


def _score(metrics: dict) -> float:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            s = (m.get("cvssData") or {}).get("baseScore")
            if s is not None:
                return float(s)
    return 0.0


def parse_nvd(payload: dict) -> list[dict]:
    out = []
    for item in payload.get("vulnerabilities") or []:
        c = item.get("cve") or {}
        desc = next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        refs = [{"url": r.get("url"), "tags": r.get("tags") or []} for r in c.get("references") or []]
        out.append({
            "id": c.get("id"),
            "score": _score(c.get("metrics") or {}),
            "description": desc,
            "refs": refs,
            "published": c.get("published"),
        })
    return out


def lookup_cpe(cpe: str, cache_hours: float = 24) -> list[dict]:
    match = cpe22_to_23(cpe)
    if not match:
        return []
    key = f"nvd:{match}"
    cached = db.cache_get(key, cache_hours)
    if cached is not None:
        return cached
    headers = {"User-Agent": UA}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    _throttle()
    try:
        r = httpx.get(NVD_URL, params={"virtualMatchString": match, "resultsPerPage": 200},
                      headers=headers, timeout=60)
        r.raise_for_status()
        result = parse_nvd(r.json())
    except Exception as e:  # network trouble shouldn't kill a scan
        log.warning("NVD lookup failed for %s: %s", match, e)
        return []
    db.cache_put(key, result)
    return result


def refresh_kev() -> int:
    r = httpx.get(KEV_URL, headers={"User-Agent": UA}, timeout=60)
    r.raise_for_status()
    data = r.json()
    kev = {v["cveID"]: {
        "name": v.get("vulnerabilityName"),
        "action": v.get("requiredAction"),
        "due": v.get("dueDate"),
        "ransomware": v.get("knownRansomwareCampaignUse"),
    } for v in data.get("vulnerabilities") or []}
    db.cache_put("kev", kev)
    return len(kev)


def kev_map() -> dict:
    kev = db.cache_get("kev", 24 * 30)
    if kev is None:
        try:
            refresh_kev()
            kev = db.cache_get("kev", 24 * 30) or {}
        except Exception as e:
            log.warning("KEV refresh failed: %s", e)
            kev = {}
    return kev


def fix_for(product: str, version: str, cve: dict, kev_entry: dict | None) -> str:
    """Plain-language fix built from what NVD and CISA publish."""
    lines = []
    if kev_entry and kev_entry.get("action"):
        lines.append(f"CISA says: {kev_entry['action']}")
    what = " ".join(x for x in (product, version) if x) or "this service"
    lines.append(f"Update {what} to a release that fixes {cve['id']}, or turn the service off if you don't use it.")
    patches = [r["url"] for r in cve.get("refs") or []
               if set(r.get("tags") or []) & {"Patch", "Vendor Advisory", "Release Notes"}]
    if patches:
        lines.append("Vendor fix: " + patches[0])
    return "\n".join(lines)
