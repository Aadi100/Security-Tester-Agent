"""Scheduled rescans: run saved scans on a timetable, compare each run with the previous one, alert on new issues.

Each run goes through exactly the same scope and authorization gates as a scan started by hand: if a host was
removed from scope, or its entry expired, the scheduled run is refused and (if asked) you get an alert saying so.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import threading
import traceback

from .. import diffing, notify
from .store import Store, now

FREQS = ("hours", "daily", "weekly")
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
UTC = dt.timezone.utc


def zone(name: str | None):
    if not name or name == "UTC":
        return UTC
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001  (unknown name, or no tz database on this machine)
        return None


def next_run(s: dict, after: dt.datetime) -> dt.datetime:
    """The first run time strictly after `after` (UTC in, UTC out)."""
    after = after.astimezone(UTC).replace(second=0, microsecond=0)
    if s["freq"] == "hours":
        n = max(1, min(int(s.get("every_hours") or 24), 24 * 7))
        return after + dt.timedelta(hours=n)
    tz = zone(s.get("tz")) or UTC
    hh, mm = (int(x) for x in (s.get("at_time") or "02:00").split(":"))
    local = after.astimezone(tz)
    day = local.date()
    for i in range(0, 9):
        d = day + dt.timedelta(days=i)
        if s["freq"] == "weekly" and d.weekday() != int(s.get("weekday") or 0):
            continue
        cand = dt.datetime(d.year, d.month, d.day, hh, mm, tzinfo=tz).astimezone(UTC)
        if cand > after:
            return cand
    raise ValueError("could not work out the next run")


def describe(s: dict) -> str:
    if s["freq"] == "hours":
        n = int(s.get("every_hours") or 24)
        return "every hour" if n == 1 else f"every {n} hours"
    when = f"at {s.get('at_time')} ({s.get('tz') or 'UTC'})"
    if s["freq"] == "daily":
        return f"daily {when}"
    return f"every {WEEKDAYS[int(s.get('weekday') or 0)]} {when}"


def iso(t: dt.datetime) -> str:
    return t.astimezone(UTC).isoformat(timespec="seconds")


def public_link(scan_id: str) -> str | None:
    base = os.environ.get("SECAGENT_WEB_PUBLIC_URL", "").rstrip("/")
    return f"{base}/#/scan/{scan_id}" if base.startswith(("https://", "http://")) else None


class Scheduler:
    def __init__(self, store: Store, runner, tick_seconds: int = 30):
        self.store, self.runner = store, runner
        self.tick_seconds = tick_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        runner.after_scan = self.after_scan

    # ------------------------------------------------------------ timing loop
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="secagent-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001  (a bad schedule must never stop the others)
                traceback.print_exc()
            self._stop.wait(self.tick_seconds)

    def tick(self, at: dt.datetime | None = None) -> list[str]:
        """Start every enabled schedule that is due. Missed runs (server was off) run once, not once per missed slot."""
        at = at or dt.datetime.now(UTC)
        started = []
        with self._lock:
            for s in self.store.list_schedules():
                if not s["enabled"] or not s["next_run"] or dt.datetime.fromisoformat(s["next_run"]) > at:
                    continue
                nxt = iso(next_run(s, at))
                if self.store.has_active_scan(s["id"]):
                    self.store.update_schedule(s["id"], next_run=nxt, last_note="skipped one run: the previous one was still going")
                    continue
                started.append(self._launch(s))
                self.store.update_schedule(s["id"], next_run=nxt)
        return started

    def run_now(self, schedule_id: int) -> str:
        s = self.store.get_schedule(schedule_id)
        if not s:
            raise KeyError(schedule_id)
        if self.store.has_active_scan(s["id"]):
            raise RuntimeError("a run of this schedule is already going")
        return self._launch(s)

    def _launch(self, s: dict) -> str:
        opts = dict(s["options"])
        opts["schedule_id"] = s["id"]
        sid = self.store.create_scan(s["target"], s["target_type"], s["level"], opts, schedule_id=s["id"])
        self.store.update_schedule(s["id"], last_run=now(), last_scan_id=sid)
        self.runner.submit(sid)
        return sid

    # ------------------------------------------------------------ after each scheduled run
    def after_scan(self, scan_id: str) -> None:
        st = self.store
        scan = st.get_scan(scan_id)
        if not scan or not scan.get("schedule_id"):
            return
        s = st.get_schedule(scan["schedule_id"])
        if not s:
            return
        alert = s["alert"] or {}
        subject_target = s["name"] or scan["target"]
        try:
            if scan["status"] != "done":
                if alert.get("on_failure", True):
                    why = (scan.get("error") or scan["status"])[:300]
                    subj, body = notify.compose(f"secagent: scheduled scan of {subject_target} did not run ({scan['status']})",
                                                None, public_link(scan_id), extra=why)
                    self._send(s, subj, body, {"scan_id": scan_id, "status": scan["status"]})
                return
            cur = diffing.load_report(st.scan_dir(scan_id) / "report.json")
            prev = st.previous_done_scan(s["id"], scan_id, scan["created"])
            old = []
            if prev and (st.dir / "scans" / prev["id"] / "report.json").exists():
                old = diffing.load_report(st.dir / "scans" / prev["id"] / "report.json")["findings"]
            d = diffing.diff_findings(old, cur["findings"])
            d["baseline"] = prev is None
            d["previous_scan"] = prev["id"] if prev else None
            st.update_scan(scan_id, diff=d)
            st.update_schedule(s["id"], last_new=len(d["new"]), last_fixed=len(d["fixed"]))
            # the first run of a watch only lists what exists today, so changes count from the second run on
            worth = diffing.worth_alert(d["new"], alert.get("min_severity", "high"), alert.get("changes", True) and not d["baseline"])
            if worth:
                n = len(worth)
                sev = alert.get("min_severity", "high")
                changes = [x for x in worth if x.get("rule_id") in diffing.CHANGE_RULES]
                kinds = {x["severity"] for x in worth}
                what = f"{next(iter(kinds))} " if len(kinds) == 1 else (f"{sev}-or-worse " if sev != "info" else "")
                noun = "issue" if n == 1 else "issues"
                if changes and len(changes) == n and not d["baseline"]:
                    subs = sum(1 for x in changes if x["rule_id"] == "surface.subdomain")
                    parts = ([f"{subs} new subdomain" + ("s" if subs != 1 else "")] if subs else []) + \
                            ([f"{n - subs} newly open port" + ("s" if n - subs != 1 else "")] if n - subs else [])
                    subj = f"secagent: {' and '.join(parts)} on {subject_target}"
                elif d["baseline"]:
                    subj = f"secagent: first scan of {subject_target} found {n} {what}{noun}"
                else:
                    subj = f"secagent: {n} new {what}{noun} on {subject_target}"
                _, body = notify.compose(subj, d, public_link(scan_id), show=worth,
                                         min_severity=None if changes else alert.get("min_severity", "high"),
                                         extra=f"Score {cur.get('score', '?')}/100 (grade {cur.get('grade', '?')}).")
                self._send(s, subj, body, {"scan_id": scan_id, "new": worth, "fixed": len(d["fixed"])})
        finally:
            self._prune(s)

    def _send(self, s: dict, subject: str, body: str, data: dict) -> None:
        alert = s["alert"] or {}
        if not (alert.get("webhook_env") or alert.get("email_to")):
            return
        results = notify.deliver(alert, subject, body, {"schedule": s["name"], **data})
        self.store.update_schedule(s["id"], last_alert=f"{now()} · " + "; ".join(results))

    def test_alert(self, schedule_id: int) -> list[str]:
        s = self.store.get_schedule(schedule_id)
        alert = (s or {}).get("alert") or {}
        if not (alert.get("webhook_env") or alert.get("email_to")):
            raise ValueError("this schedule has no webhook or email set")
        subj, body = notify.compose(f"secagent: test alert for {s['name']}", None, None,
                                    extra="If you can read this, alerts for this schedule work.")
        res = notify.deliver(alert, subj, body, {"schedule": s["name"], "test": True})
        self.store.update_schedule(schedule_id, last_alert=f"{now()} · test · " + "; ".join(res))
        return res

    def _prune(self, s: dict) -> None:
        keep = max(2, int(s.get("keep_runs") or 30))
        rows = self.store.finished_scans_of(s["id"])
        for r in rows[keep:]:
            self.store.delete_scan(r["id"])


def validate(b: dict) -> dict:
    """Check and normalise a schedule's timing fields from the API. Raises ValueError with a plain message."""
    freq = b.get("freq")
    if freq not in FREQS:
        raise ValueError("choose how often: every N hours, daily or weekly")
    out = {"freq": freq, "tz": str(b.get("tz") or "UTC")[:64]}
    if zone(out["tz"]) is None:
        raise ValueError(f"unknown time zone {out['tz']!r}; use a name like Asia/Karachi or UTC")
    if freq == "hours":
        n = int(b.get("every_hours") or 0)
        if not 1 <= n <= 168:
            raise ValueError("every N hours: N must be 1 to 168")
        out["every_hours"] = n
    else:
        t = str(b.get("at_time") or "")
        try:
            hh, mm = (int(x) for x in t.split(":"))
            assert 0 <= hh < 24 and 0 <= mm < 60
        except Exception:  # noqa: BLE001
            raise ValueError("time must look like 02:30") from None
        out["at_time"] = f"{hh:02d}:{mm:02d}"
        if freq == "weekly":
            wd = int(b.get("weekday", -1))
            if not 0 <= wd <= 6:
                raise ValueError("pick a weekday")
            out["weekday"] = wd
    return out


def validate_alert(b: dict) -> dict:
    a = {"min_severity": b.get("min_severity") or "high", "on_failure": bool(b.get("on_failure", True))}
    a["changes"] = bool(b.get("changes", True))
    if a["min_severity"] not in diffing.SEV_ORDER:
        raise ValueError("alert level must be critical, high, medium, low or info")
    env = str(b.get("webhook_env") or "").strip()
    if env:
        if not notify.ENV_NAME_RE.match(env):
            raise ValueError("webhook: enter the name of an environment variable on the server, like SECAGENT_WEBHOOK_URL")
        a["webhook_env"] = env
    to = str(b.get("email_to") or "").strip()
    if to:
        rc = [x.strip() for x in to.replace(";", ",").split(",") if x.strip()]
        if len(rc) > 10 or not all(notify.EMAIL_RE.match(x) for x in rc):
            raise ValueError("email: up to 10 addresses separated by commas")
        a["email_to"] = ", ".join(rc)
    if any(k in b for k in ("webhook_url", "url")):
        raise ValueError("webhook URLs are secrets: put the URL in an environment variable on the server and enter its name")
    return a

