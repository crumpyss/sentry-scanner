# Sentry

A self-hosted vulnerability scanner for homelabs and small networks, with a
web GUI. It scans your internal networks on a schedule, looks up CVEs, lists a
fix for every finding, flags anything on CISA's Known Exploited
Vulnerabilities (KEV) list, and exports one combined PDF report.

Under the hood it drives tools you probably already trust:
[Nmap](https://nmap.org) for discovery, [Greenbone Community Edition
(OpenVAS)](https://greenbone.github.io/docs/latest/) for deep checks,
[Nuclei](https://github.com/projectdiscovery/nuclei) for web checks, the
[NVD](https://nvd.nist.gov) for CVE lookups and, optionally,
[Wazuh](https://wazuh.com) vulnerability data.

> Only scan networks you own or have written permission to test.

## What runs when

Times are in the `timezone` set in `config.yaml` (UTC by default).

| Job | When | What it does |
|---|---|---|
| discovery | nightly 1 AM | Nmap host + version scan, CVE lookup in NVD by version |
| full | Sundays 2 AM | fresh discovery, Greenbone "Full and fast", safe Nuclei checks, Wazuh (if turned on) |
| feeds | daily 6 AM | refresh CISA KEV list and Nuclei templates |
| pentest_due | 1st of the month 9 AM | **asks** for approval of the exploit test (Pushover + banner). It never runs the test |

All schedules can be changed on the Settings page.

## Safety rails

- Only private (RFC 1918) networks can be targets. A public range makes the config fail to load.
- The never-scan list (`exclusions`) is passed to Nmap, Greenbone and Nuclei, and results from those hosts are dropped too. Put honeypots, fragile devices and anything you don't own here.
- If a required exclusion has no IP, every scan is blocked and the dashboard says why.
- Greenbone keeps safe checks on. Scheduled Nuclei runs skip intrusive, fuzz, brute-force, default-login, RCE and SQLi templates.
- The exploit test (Pen test page) only starts when a person ticks hosts and types "I approve this pen test". DoS templates stay off even then. Who approved it is stored with the scan and shown in the report.
- One scan at a time.

## Sign-in

Local user and password from `.env`, plus an optional "Sign in with
Authentik" button (OpenID Connect, should work with any OIDC provider)
limited to the groups in `OIDC_ALLOWED_GROUPS`. Pen test approvals record who
signed in.

## Pages

Dashboard, Findings (filter by severity, host, actively exploited), Hosts,
Pen test, Settings, PDF report (`/report.pdf`).

## Quick start

On a fresh Debian 12 VM (4 vCPU, 8 GB RAM, 60 GB disk is plenty):

```bash
git clone <this repo> sentry && cd sentry
sudo ./install.sh
```

Then open `http://<vm-ip>:8088`, sign in with the password written to `.env`,
and check Settings (target networks and never-scan list) before the first
scan. More detail, including SSO, is in [DEPLOY.md](DEPLOY.md).

## Tests

`pip install -r requirements.txt pytest && pytest -q`

## License

MIT, see [LICENSE](LICENSE).
