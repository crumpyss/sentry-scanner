from pathlib import Path

from app import config, cve
from app.scanners import greenbone, nmap_scan, nuclei_scan

FX = Path(__file__).parent / "fixtures"


def test_nmap_command_has_excludes(cfgfile, tmp_path):
    cmd = nmap_scan.build_command(config.load(cfgfile), "/tmp/ex.txt")
    assert "--excludefile" in cmd and "/tmp/ex.txt" in cmd
    assert "192.168.1.0/24" in cmd
    assert not any(a in cmd for a in ("--script", "-sU"))


def test_nmap_parse():
    hosts, services = nmap_scan.parse((FX / "nmap.xml").read_text())
    assert [h["ip"] for h in hosts] == ["192.168.1.50", "192.168.1.250"]
    s = {x["port"]: x for x in services if x["ip"] == "192.168.1.50"}
    assert set(s) == {22, 443}
    assert s[22]["cpe"] == "cpe:/a:openbsd:openssh:9.2p1"
    assert s[443]["tunnel"] == "ssl"


def test_cpe_convert():
    assert cve.cpe22_to_23("cpe:/a:openbsd:openssh:9.2p1") == "cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*"
    assert cve.cpe22_to_23("cpe:/a:openbsd:openssh") is None


def test_nuclei_safe_vs_pentest(cfgfile):
    cfg = config.load(cfgfile)
    safe = nuclei_scan.build_command(cfg, "l.txt", intrusive=False)
    pen = nuclei_scan.build_command(cfg, "l.txt", intrusive=True)
    safe_tags = safe[safe.index("-etags") + 1].split(",")
    pen_tags = pen[pen.index("-etags") + 1].split(",")
    assert "intrusive" in safe_tags and "dos" in safe_tags
    assert "intrusive" not in pen_tags and "dos" in pen_tags


def test_nuclei_targets_skip_excluded(cfgfile):
    cfg = config.load(cfgfile)
    services = [{"ip": "192.168.1.50", "port": 443, "name": "http", "tunnel": "ssl"},
                {"ip": "192.168.1.251", "port": 80, "name": "http", "tunnel": None}]
    assert nuclei_scan.targets_from_services(cfg, services) == ["https://192.168.1.50:443"]


def test_nuclei_parse():
    out = nuclei_scan.parse((FX / "nuclei.jsonl").read_text(), {"CVE-2023-48795": {"action": "Patch it."}})
    assert len(out) == 2
    t = out[1]
    assert t["cves"] == ["CVE-2023-48795"] and t["kev"] and t["severity"] == 5.9
    assert t["fix"].startswith("CISA says: Patch it.")


def test_greenbone_parse():
    out = greenbone.parse_report((FX / "greenbone.xml").read_text(), {})
    titles = [f["title"] for f in out]
    assert "OpenSSH regreSSHion RCE" in titles and "OS detection" not in titles
    f = out[0]
    assert f["cves"] == ["CVE-2024-6387"] and "9.8p1" in f["fix"]
