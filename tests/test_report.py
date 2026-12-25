import os

from fastapi.testclient import TestClient

from app import db as dbm, report


def _seed(db):
    d = db.create_scan("discovery", "manual", ["192.168.1.0/24"], ["192.168.1.250"])
    db.get().execute("INSERT INTO hosts VALUES (?,?,?,?,?,?)", (d, "192.168.1.50", "ipam.lan", None, "Dell", None))
    db.get().execute("INSERT INTO services(scan_id,ip,port,proto,name,product,version,cpe) VALUES (?,?,?,?,?,?,?,?)",
                     (d, "192.168.1.50", 22, "tcp", "ssh", "OpenSSH", "9.2p1", "cpe:/a:openbsd:openssh:9.2p1"))
    db.add_finding(d, {"source": "nmap+nvd", "ip": "192.168.1.50", "port": "22/tcp", "title": "CVE-2024-6387 in OpenSSH 9.2p1",
                       "severity": 8.1, "cves": ["CVE-2024-6387"], "fix": "Update OpenSSH.", "kev": False})
    db.finish_scan(d)
    g = db.create_scan("greenbone", "manual", ["192.168.1.0/24"], ["192.168.1.250"])
    db.add_finding(g, {"source": "greenbone", "ip": "192.168.1.50", "port": "22/tcp", "title": "OpenSSH regreSSHion RCE",
                       "severity": 8.1, "cves": ["CVE-2024-6387"], "fix": "Update to version 9.8p1 or later.", "kev": True})
    db.finish_scan(g)


def test_merge_and_pdf(mem_db, cfgfile):
    _seed(mem_db)
    data = report.build()
    assert len(data["findings"]) == 1          # same host + CVE merged
    f = data["findings"][0]
    assert f["kev"] and "greenbone" in f["sources"] and "9.8p1" in f["fix"]
    pdf = report.pdf(data)
    assert pdf[:4] == b"%PDF" and len(pdf) > 3000


def test_gui_pages(mem_db, cfgfile, monkeypatch):
    _seed(mem_db)
    monkeypatch.setenv("SENTRY_PASSWORD", "pw")
    from app.main import app
    c = TestClient(app)
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert "Sign in with Authentik" not in c.get("/login").text
    r = c.post("/login", data={"username": "admin", "password": "nope"}, follow_redirects=False)
    assert "Wrong" in __import__("urllib.parse").parse.unquote(r.headers["location"])
    c.post("/login", data={"username": "admin", "password": "pw"})
    auth = None
    for path in ("/", "/findings", "/hosts", "/settings", "/pentest", "/report"):
        r = c.get(path)
        assert r.status_code == 200, path
    assert c.get("/report.pdf").content[:4] == b"%PDF"
    # Pen test refuses without the phrase and refuses excluded hosts
    r = c.post("/pentest", data={"hosts": ["192.168.1.50"], "phrase": "yes"}, follow_redirects=False)
    assert "approval" in r.headers["location"]
    r = c.post("/pentest", data={"hosts": ["192.168.1.251"], "phrase": "I approve this pen test"}, follow_redirects=False)
    from urllib.parse import unquote
    assert "Not allowed" in unquote(r.headers["location"])
    c.get("/logout")
    assert c.get("/", follow_redirects=False).status_code == 303


def test_monthly_pentest_only_asks(mem_db, cfgfile, monkeypatch):
    _seed(mem_db)
    from app import runner
    from app.scanners import nuclei_scan
    called = []
    monkeypatch.setattr(nuclei_scan, "run", lambda *a, **k: called.append(1))
    req = runner.pentest_due()
    assert req["hosts"] == ["192.168.1.50"] and not called      # asked, did not run
    assert mem_db.setting("pentest_request")["status"] == "waiting"
    n = mem_db.get().execute("SELECT COUNT(*) FROM scans WHERE kind='pentest'").fetchone()[0]
    assert n == 0


def test_sso_login(mem_db, cfgfile, monkeypatch):
    _seed(mem_db)
    monkeypatch.setenv("OIDC_ISSUER", "https://auth.example.lan/application/o/sentry/")
    monkeypatch.setenv("OIDC_CLIENT_ID", "id")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "secret")
    monkeypatch.setenv("OIDC_ALLOWED_GROUPS", "sentry-admins")
    monkeypatch.delenv("SENTRY_PASSWORD", raising=False)
    from app import auth
    from app.main import app

    class FakeClient:
        claims = {}
        async def authorize_access_token(self, request):
            return {"userinfo": self.claims}
    fake = FakeClient()
    monkeypatch.setattr(auth, "oauth", lambda: fake)
    c = TestClient(app)
    page = c.get("/login").text
    assert "Sign in with Authentik" in page and 'name="password"' not in page
    fake.claims = {"preferred_username": "outsider", "groups": ["family"]}
    r = c.get("/auth/callback", follow_redirects=False)
    assert "group" in __import__("urllib.parse").parse.unquote(r.headers["location"])
    assert c.get("/", follow_redirects=False).status_code == 303
    fake.claims = {"preferred_username": "alice", "groups": ["sentry-admins"]}
    c.get("/auth/callback")
    r = c.get("/")
    assert r.status_code == 200 and "alice" in r.text
