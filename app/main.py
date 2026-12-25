"""Sentry web GUI."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import secrets
import threading

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pathlib import Path
from urllib.parse import quote

from . import auth as authmod
from . import config, db, report, runner, scheduler

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
HERE = Path(__file__).parent
app = FastAPI(title="Sentry")
from starlette.middleware.sessions import SessionMiddleware  # noqa: E402

_secret = os.environ.get("SESSION_SECRET")
if not _secret:
    logging.getLogger("sentry").warning("SESSION_SECRET not set; using a random one (logins reset on restart).")
    _secret = secrets.token_urlsafe(32)
app.add_middleware(SessionMiddleware, secret_key=_secret, same_site="lax",
                   https_only=os.environ.get("COOKIE_SECURE", "0") == "1", max_age=12 * 3600)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")
PENTEST_PHRASE = "I approve this pen test"


def go(path: str, msg: str = "") -> RedirectResponse:
    return RedirectResponse(f"{path}?msg={quote(msg)}" if msg else path, status_code=303)


auth = authmod.current_user


@app.on_event("startup")
def _startup() -> None:
    if os.environ.get("SENTRY_NO_SCHEDULER") != "1":
        scheduler.start()


def _ctx(request: Request, **kw) -> dict:
    cfg = config.load()
    try:
        config.ready_to_scan(cfg)
        blocked = None
    except config.ScopeError as e:
        blocked = str(e)
    return {"request": request, "cfg": cfg, "blocked": blocked, "busy": runner.is_busy(),
            "user": request.session.get("user"), **kw}


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user: str = Depends(auth)):
    data = report.build(config.load().timezone)
    recent = [dict(r) for r in db.get().execute("SELECT * FROM scans ORDER BY id DESC LIMIT 15")]
    return templates.TemplateResponse(request, "dashboard.html", _ctx(
        request, data=data, recent=recent, pending=db.setting("pentest_request"), next_runs=scheduler.next_runs() if scheduler.sched else {}))


@app.get("/findings", response_class=HTMLResponse)
def findings(request: Request, severity: str = "", host: str = "", kev: str = "", user: str = Depends(auth)):
    data = report.build(config.load().timezone)
    items = [f for f in data["findings"]
             if (not severity or f["severity_label"] == severity)
             and (not host or f["ip"] == host) and (not kev or f["kev"])]
    return templates.TemplateResponse(request, "findings.html", _ctx(
        request, items=items, severity=severity, host=host, kev=kev))


@app.get("/hosts", response_class=HTMLResponse)
def hosts(request: Request, user: str = Depends(auth)):
    data = report.build(config.load().timezone)
    return templates.TemplateResponse(request, "hosts.html", _ctx(request, hosts=data["hosts"]))


@app.get("/report.pdf")
def report_pdf(user: str = Depends(auth)):
    data = report.build(config.load().timezone)
    return Response(report.pdf(data), media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="sentry-report.pdf"'})


@app.get("/report", response_class=HTMLResponse)
def report_html(user: str = Depends(auth)):
    return report.html(report.build(config.load().timezone))


@app.post("/run/{kind}")
def run_now(kind: str, user: str = Depends(auth)):
    jobs = {"discovery": lambda: runner.discovery("manual"), "full": lambda: runner.full("manual"),
            "feeds": runner.feeds}
    if kind not in jobs:
        raise HTTPException(404)
    threading.Thread(target=jobs[kind], daemon=True).start()
    return RedirectResponse("/", status_code=303)


@app.get("/settings", response_class=HTMLResponse)
def settings(request: Request, msg: str = "", user: str = Depends(auth)):
    return templates.TemplateResponse(request, "settings.html", _ctx(
        request, schedules=scheduler.schedules(), msg=msg))


@app.post("/settings/schedule")
def set_schedule(name: str = Form(...), expr: str = Form(...), user: str = Depends(auth)):
    try:
        scheduler.update(name, expr.strip())
    except Exception as e:
        return go("/settings", f"Bad schedule: {e}")
    return go("/settings", f"Schedule saved")


@app.post("/settings/exclusion")
def set_exclusion(name: str = Form(...), ip: str = Form(...), user: str = Depends(auth)):
    try:
        config.save_exclusion_ip(name, ip.strip())
    except Exception as e:
        return go("/settings", f"Could not save: {e}")
    return go("/settings", f"Exclusion saved")


@app.get("/pentest", response_class=HTMLResponse)
def pentest_form(request: Request, msg: str = "", user: str = Depends(auth)):
    data = report.build(config.load().timezone)
    pending = db.setting("pentest_request")
    preselect = set((pending or {}).get("hosts") or [])
    return templates.TemplateResponse(request, "pentest.html", _ctx(
        request, hosts=data["hosts"], phrase=PENTEST_PHRASE, msg=msg, pending=pending, preselect=preselect))


@app.post("/pentest")
def pentest_run(request: Request, hosts: list[str] = Form(default=[]), phrase: str = Form(""),
                note: str = Form(""), user: str = Depends(auth)):
    cfg = config.load()
    if phrase.strip() != PENTEST_PHRASE:
        return go("/pentest", f"Type the approval phrase exactly to start a pen test.")
    if not hosts:
        return go("/pentest", f"Pick at least one host.")
    bad = [h for h in hosts if not config.host_in_scope(cfg, h)]
    if bad:
        return go("/pentest", f"Not allowed (outside scope or excluded): {', '.join(bad)}")
    threading.Thread(target=runner.pentest, args=(user, note[:500], hosts), daemon=True).start()
    db.set_setting("pentest_request", None)  # the monthly request, if any, is answered
    return RedirectResponse("/", status_code=303)


@app.post("/pentest/skip")
def pentest_skip(user: str = Depends(auth)):
    db.set_setting("pentest_request", None)
    return go("/pentest", "This month's pen test was skipped.")


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, msg: str = ""):
    return templates.TemplateResponse(request, "login.html", {
        "request": request, "msg": msg, "sso": authmod.sso_enabled(), "local": authmod.local_enabled()})


@app.post("/login")
def login_local(request: Request, username: str = Form(""), password: str = Form("")):
    if not authmod.check_local(username, password):
        return go("/login", "Wrong user name or password.")
    request.session.clear()
    request.session["user"] = username
    request.session["via"] = "local"
    return RedirectResponse("/", status_code=303)


@app.get("/login/sso")
async def login_sso(request: Request):
    if not authmod.sso_enabled():
        return go("/login", "SSO isn't set up.")
    redirect_uri = os.environ.get("OIDC_REDIRECT_URI") or str(request.url_for("sso_callback"))
    return await authmod.oauth().authorize_redirect(request, redirect_uri)


@app.get("/auth/callback", name="sso_callback")
async def sso_callback(request: Request):
    try:
        token = await authmod.oauth().authorize_access_token(request)
    except Exception as e:
        return go("/login", f"SSO sign-in failed: {e.__class__.__name__}")
    claims = token.get("userinfo") or {}
    user = authmod.user_from_claims(claims)
    if not user:
        return go("/login", "Your account isn't in a group that may use Sentry.")
    request.session.clear()
    request.session["user"] = user
    request.session["via"] = "sso"
    return RedirectResponse("/", status_code=303)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return go("/login", "Signed out.")


@app.get("/healthz")
def healthz():
    return {"ok": True, "busy": runner.is_busy()}
