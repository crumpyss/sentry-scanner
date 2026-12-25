import pytest
import yaml

from app import config


def test_example_config_is_ready(cfgfile):
    cfg = config.load(cfgfile)
    config.ready_to_scan(cfg)
    assert "192.168.1.250" in cfg.excluded_ips()
    assert "192.168.1.251" in cfg.excluded_ips()


def test_public_target_refused(cfgfile):
    raw = yaml.safe_load(cfgfile.read_text())
    raw["targets"].append({"name": "oops", "cidr": "8.8.8.0/24"})
    cfgfile.write_text(yaml.safe_dump(raw))
    with pytest.raises(config.ScopeError):
        config.load(cfgfile)


def test_missing_required_exclusion_blocks(cfgfile):
    raw = yaml.safe_load(cfgfile.read_text())
    raw["exclusions"][1]["ip"] = None
    cfgfile.write_text(yaml.safe_dump(raw))
    cfg = config.load(cfgfile)
    with pytest.raises(config.ScopeError, match="Canary device"):
        config.ready_to_scan(cfg)


def test_host_in_scope(cfgfile):
    cfg = config.load(cfgfile)
    assert config.host_in_scope(cfg, "192.168.1.50")
    assert not config.host_in_scope(cfg, "192.168.1.251")   # canary device
    assert not config.host_in_scope(cfg, "192.168.1.250")     # honeypot
    assert not config.host_in_scope(cfg, "10.1.1.1")        # not a target
    assert not config.host_in_scope(cfg, "8.8.8.8")


def test_save_exclusion_keeps_backup(cfgfile):
    config.save_exclusion_ip("Canary device", "192.168.1.252", cfgfile)
    assert config.load(cfgfile).exclusions[1].ip == "192.168.1.252"
    assert cfgfile.with_suffix(".yaml.bak").exists()
    with pytest.raises(ValueError):
        config.save_exclusion_ip("Canary device", "not-an-ip", cfgfile)
