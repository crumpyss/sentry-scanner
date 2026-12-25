"""Config loading and the scope guard.

The scope guard is the safety core: Sentry only ever scans private
(RFC 1918) networks, never touches excluded hosts, and will not start any
scan while a required exclusion (like a honeypot) has no IP set.
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]

DATA_DIR = Path(os.environ.get("SENTRY_DATA", "/opt/sentry/data"))
CONFIG_PATH = Path(os.environ.get("SENTRY_CONFIG", DATA_DIR / "config.yaml"))


class ScopeError(Exception):
    """Raised when a scan would leave the allowed scope."""


@dataclass
class Exclusion:
    name: str
    ip: str | None
    required: bool = True


@dataclass
class Config:
    raw: dict
    targets: list[dict] = field(default_factory=list)
    exclusions: list[Exclusion] = field(default_factory=list)

    @property
    def timezone(self) -> str:
        return self.raw.get("timezone", "UTC")

    def section(self, name: str) -> dict:
        return self.raw.get(name) or {}

    def missing_exclusions(self) -> list[Exclusion]:
        return [e for e in self.exclusions if e.required and not e.ip]

    def excluded_ips(self) -> list[str]:
        return [e.ip for e in self.exclusions if e.ip]

    def target_cidrs(self) -> list[str]:
        return [t["cidr"] for t in self.targets]


def _is_private(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return any(net.version == p.version and net.subnet_of(p) for p in PRIVATE_NETS)


def validate(cfg: Config) -> None:
    """Raise ScopeError if the config could scan anything outside the lab."""
    if not cfg.targets:
        raise ScopeError("No targets configured.")
    for t in cfg.targets:
        try:
            net = ipaddress.ip_network(t["cidr"], strict=False)
        except (KeyError, ValueError) as e:
            raise ScopeError(f"Bad target {t!r}: {e}") from e
        if not _is_private(net):
            raise ScopeError(f"Target {t['cidr']} is not a private network; refusing.")
    for e in cfg.exclusions:
        if e.ip:
            try:
                ipaddress.ip_address(e.ip)
            except ValueError as err:
                raise ScopeError(f"Exclusion {e.name} has a bad IP {e.ip!r}") from err


def ready_to_scan(cfg: Config) -> None:
    """Raise ScopeError unless every guard passes."""
    validate(cfg)
    missing = cfg.missing_exclusions()
    if missing:
        names = ", ".join(e.name for e in missing)
        raise ScopeError(f"Scans are blocked until these exclusions have an IP: {names}")


def host_in_scope(cfg: Config, ip: str) -> bool:
    """True only if ip is inside a target and not excluded."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if ip in cfg.excluded_ips():
        return False
    return any(addr in ipaddress.ip_network(c, strict=False) for c in cfg.target_cidrs())


def load(path: Path | str | None = None) -> Config:
    p = Path(path or CONFIG_PATH)
    raw = yaml.safe_load(p.read_text()) or {}
    cfg = Config(
        raw=raw,
        targets=list(raw.get("targets") or []),
        exclusions=[Exclusion(name=e.get("name", "?"), ip=e.get("ip"), required=e.get("required", True))
                    for e in (raw.get("exclusions") or [])],
    )
    validate(cfg)
    return cfg


def save_exclusion_ip(name: str, ip: str, path: Path | str | None = None) -> None:
    """Set the IP of a named exclusion (used by the Settings page)."""
    ipaddress.ip_address(ip)  # raises on bad input
    p = Path(path or CONFIG_PATH)
    raw = yaml.safe_load(p.read_text()) or {}
    for e in raw.get("exclusions") or []:
        if e.get("name") == name:
            e["ip"] = ip
            break
    else:
        raise KeyError(name)
    backup = p.with_suffix(p.suffix + ".bak")
    backup.write_text(p.read_text())
    p.write_text(yaml.safe_dump(raw, sort_keys=False))
