"""Cron schedules, editable from the GUI."""
from __future__ import annotations

import threading

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from . import config, db, runner

JOBS = {"discovery": runner.discovery, "full": runner.full, "feeds": runner.feeds,
        "pentest_due": runner.pentest_due}  # pentest_due only asks for approval
sched: BackgroundScheduler | None = None


def schedules() -> dict[str, str]:
    cfg = config.load()
    base = dict(cfg.section("schedules"))
    base.update(db.setting("schedules", {}) or {})
    return base


def start() -> BackgroundScheduler:
    global sched
    tz = config.load().timezone
    sched = BackgroundScheduler(timezone=tz)
    apply(schedules())
    sched.start()
    return sched


def apply(crons: dict[str, str]) -> None:
    tz = config.load().timezone
    for name, fn in JOBS.items():
        expr = crons.get(name)
        if sched.get_job(name):
            sched.remove_job(name)
        if expr:
            sched.add_job(lambda f=fn: threading.Thread(target=f, daemon=True).start(),
                          CronTrigger.from_crontab(expr, timezone=tz), id=name, name=name,
                          max_instances=1, coalesce=True, misfire_grace_time=3600)


def update(name: str, expr: str) -> None:
    CronTrigger.from_crontab(expr)  # validate
    cur = db.setting("schedules", {}) or {}
    cur[name] = expr
    db.set_setting("schedules", cur)
    apply(schedules())


def next_runs() -> dict[str, str]:
    out = {}
    for j in sched.get_jobs() if sched else []:
        out[j.id] = j.next_run_time.strftime("%a %b %d, %I:%M %p") if j.next_run_time else "paused"
    return out
