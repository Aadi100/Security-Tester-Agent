"""Round 3: scheduled rescans, run-to-run comparison and alerts."""
from __future__ import annotations

import datetime as dt
import http.server
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from secagent import diffing, notify
from secagent.cli import main as cli_main
from secagent.web import scheduler as sch
from secagent.web.store import Store

UTC = dt.timezone.utc
F = lambda fp, sev="high", title=None: {"fingerprint": fp, "severity": sev, "title": title or fp, "location": f"/{fp}",
                                        "rule_id": fp, "evidence": "SECRET-EVIDENCE"}


class TimingTest(unittest.TestCase):
    def test_daily_in_local_time(self):
        s = {"freq": "daily", "at_time": "02:30", "tz": "Asia/Karachi"}
        # 20:00 UTC on Dec 20 is 01:00 on Dec 21 in Karachi, so the next 02:30 Karachi is 21:30 UTC the same day
        self.assertEqual(sch.next_run(s, dt.datetime(2026, 12, 20, 20, 0, tzinfo=UTC)), dt.datetime(2026, 12, 20, 21, 30, tzinfo=UTC))
        self.assertEqual(sch.next_run(s, dt.datetime(2026, 12, 20, 21, 30, tzinfo=UTC)), dt.datetime(2026, 12, 21, 21, 30, tzinfo=UTC))

    def test_weekly_and_hours(self):
        s = {"freq": "weekly", "at_time": "09:00", "tz": "UTC", "weekday": 0}   # Mondays
        self.assertEqual(sch.next_run(s, dt.datetime(2026, 12, 20, 12, 0, tzinfo=UTC)), dt.datetime(2026, 12, 21, 9, 0, tzinfo=UTC))
        h = {"freq": "hours", "every_hours": 6}
        self.assertEqual(sch.next_run(h, dt.datetime(2026, 12, 20, 12, 0, 41, tzinfo=UTC)), dt.datetime(2026, 12, 20, 18, 0, tzinfo=UTC))

    def test_daylight_saving_keeps_local_time(self):
        if sch.zone("America/New_York") is None:
            self.skipTest("no time zone database")
        s = {"freq": "daily", "at_time": "03:00", "tz": "America/New_York"}
        before = sch.next_run(s, dt.datetime(2027, 3, 12, 12, 0, tzinfo=UTC))   # Mar 13, EST: 08:00 UTC
        after = sch.next_run(s, dt.datetime(2027, 3, 13, 12, 0, tzinfo=UTC))    # Mar 14 (clocks moved), EDT: 07:00 UTC
        self.assertEqual((before.hour, after.hour), (8, 7))

    def test_validation(self):
        with self.assertRaises(ValueError):
            sch.validate({"freq": "minutely"})
        with self.assertRaises(ValueError):
            sch.validate({"freq": "daily", "at_time": "25:00", "tz": "UTC"})
        with self.assertRaises(ValueError):
            sch.validate({"freq": "daily", "at_time": "02:00", "tz": "Nowhere/Land"})
        with self.assertRaises(ValueError):
            sch.validate_alert({"webhook_url": "https://hooks.slack.com/services/x"})
        with self.assertRaises(ValueError):
            sch.validate_alert({"webhook_env": "https://hooks.slack.com/x"})
        with self.assertRaises(ValueError):
            sch.validate_alert({"email_to": "not an address"})
        self.assertEqual(sch.validate({"freq": "weekly", "at_time": "7:5", "tz": "UTC", "weekday": 4})["at_time"], "07:05")


class DiffTest(unittest.TestCase):
    def test_new_fixed_still_open(self):
        d = diffing.diff_findings([F("a"), F("b", "low")], [F("a"), F("c", "critical"), F("d", "medium")])
        self.assertEqual([x["fingerprint"] for x in d["new"]], ["c", "d"])          # most severe first
        self.assertEqual([x["fingerprint"] for x in d["fixed"]], ["b"])
        self.assertEqual(d["still_open"], 1)
        self.assertNotIn("evidence", d["new"][0])                                    # alerts never carry evidence
        self.assertEqual([x["fingerprint"] for x in diffing.at_least(d["new"], "high")], ["c"])

    def test_cli_diff_exit_codes(self):
        with tempfile.TemporaryDirectory() as t:
            old, new = Path(t, "old.json"), Path(t, "new.json")
            old.write_text(json.dumps({"findings": [F("a")]}))
            new.write_text(json.dumps({"findings": [F("a"), F("b", "medium")]}))
            with mock.patch("builtins.print"):
                self.assertEqual(cli_main(["diff", str(old), str(new)]), 0)
                self.assertEqual(cli_main(["diff", str(old), str(new), "--fail-on-new", "high"]), 0)
                self.assertEqual(cli_main(["diff", str(old), str(new), "--fail-on-new", "medium"]), 1)
                self.assertEqual(cli_main(["diff", str(old), str(t)]), 2)
                self.assertEqual(cli_main(["diff", str(Path(t, "missing.json")), str(new)]), 0)   # first night of a cron job


class NotifyTest(unittest.TestCase):
    def test_payload_shapes(self):
        p = notify._payload
        self.assertEqual(set(p("https://hooks.slack.com/services/a", "S", "B", {})), {"text"})
        self.assertIn("content", p("https://discord.com/api/webhooks/1/x", "S", "B", {}))
        self.assertEqual(p("https://x.webhook.office.com/a", "S", "B", {})["type"], "message")
        self.assertEqual(p("https://example.test/hook", "S", "B", {"new": []})["subject"], "S")

    def test_webhook_rules(self):
        with mock.patch.dict(os.environ, {"SA_HOOK": "http://example.test/hook"}):
            with self.assertRaises(notify.NotifyError):
                notify.send_webhook("SA_HOOK", "s", "b")                     # plain http only for localhost
        with self.assertRaises(notify.NotifyError):
            notify.send_webhook("SA_NOT_SET_ANYWHERE", "s", "b")
        sent = []

        class R:
            status = 204
            def __enter__(self): return self
            def __exit__(self, *a): return False
        with mock.patch.dict(os.environ, {"SA_HOOK": "https://hooks.slack.com/services/T/B/X"}):
            out = notify.send_webhook("SA_HOOK", "subj", "body", opener=lambda req, timeout: sent.append(req) or R())
        self.assertIn("204", out)
        self.assertEqual(json.loads(sent[0].data)["text"], "*subj*\nbody")

    def test_email(self):
        msgs = []

        class FakeSMTP:
            def __init__(self, host, port): self.host = host
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def login(self, u, p): self.user = u
            def send_message(self, m): msgs.append(m)
        env = {"SECAGENT_SMTP_HOST": "smtp.example.test", "SECAGENT_SMTP_FROM": "scanner@example.test"}
        with mock.patch.dict(os.environ, env):
            notify.send_email("a@example.test, b@example.test", "subj", "body", smtp_factory=FakeSMTP)
            with self.assertRaises(notify.NotifyError):
                notify.send_email("a@example.test\nBcc: evil@example.test", "s", "b", smtp_factory=FakeSMTP)
        self.assertEqual(msgs[0]["To"], "a@example.test, b@example.test")


class StoreTest(unittest.TestCase):
    def test_old_database_is_upgraded_and_stuck_scans_closed(self):
        with tempfile.TemporaryDirectory() as d:
            db = sqlite3.connect(Path(d, "secagent.db"))
            db.execute("CREATE TABLE scans (id TEXT PRIMARY KEY, created TEXT, started TEXT, finished TEXT, status TEXT, target TEXT, "
                       "target_type TEXT, kind TEXT, level TEXT, options TEXT, log TEXT DEFAULT '', score INTEGER, grade TEXT, "
                       "counts TEXT, summary TEXT, error TEXT)")
            db.execute("INSERT INTO scans (id, status, created) VALUES ('abc123abc123', 'running', '2026-01-01')")
            db.commit()
            db.close()
            st = Store(d)
            self.assertEqual(st.mark_interrupted(), 1)
            s = st.get_scan("abc123abc123")
            self.assertEqual(s["status"], "failed")
            self.assertIn("schedule_id", s)


class FakeRunner:
    """Finishes each scan at once with a report made from `next_findings`."""
    def __init__(self, store):
        self.store, self.after_scan, self.next_findings, self.hold = store, None, [], False

    def submit(self, scan_id):
        if self.hold:
            return
        d = self.store.scan_dir(scan_id)
        (d / "report.json").write_text(json.dumps({"findings": self.next_findings, "score": 50, "grade": "D"}))
        self.store.update_scan(scan_id, status="done", finished=sch.now())
        self.after_scan(scan_id)


class SchedulerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(self.tmp.name)
        self.runner = FakeRunner(self.store)
        self.s = sch.Scheduler(self.store, self.runner)
        self.sent = []
        self.patch = mock.patch.object(notify, "deliver", lambda ch, subj, body, data=None: self.sent.append((subj, body, data)) or ["ok"])
        self.patch.start()
        self.sid = self.store.create_schedule(name="shop", target_type="url", target="https://shop.example.test/", level="passive",
                                              options={}, freq="hours", every_hours=6, tz="UTC", enabled=1, keep_runs=3,
                                              alert={"min_severity": "high", "webhook_env": "SA_HOOK", "on_failure": True},
                                              next_run="2026-12-20T00:00:00+00:00")

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def tick(self, hour):
        return self.s.tick(dt.datetime(2026, 12, 20, hour, 0, tzinfo=UTC))

    def test_runs_compares_alerts_and_prunes(self):
        self.runner.next_findings = [F("a"), F("b", "low")]
        self.assertEqual(len(self.tick(1)), 1)                 # missed 00:00 slot runs once
        self.assertEqual(self.tick(2), [])                     # next slot is 07:00
        self.assertIn("first scan", self.sent[-1][0])
        self.runner.next_findings = [F("a"), F("c", "critical")]
        self.tick(7)
        subj, body, data = self.sent[-1]
        self.assertIn("1 new critical issue", subj)
        self.assertIn("1 new, 1 fixed, 1 still open", body)
        self.assertNotIn("SECRET-EVIDENCE", body + json.dumps(data))
        n = len(self.sent)
        self.runner.next_findings = [F("a"), F("c", "critical"), F("z", "low")]
        self.tick(13)
        self.assertEqual(len(self.sent), n)                    # only a new low: below the alert level, no message
        self.tick(19)
        runs = self.store.q("SELECT id FROM scans WHERE schedule_id=?", (self.sid,))
        self.assertEqual(len(runs), 3)                         # keep_runs=3

    def test_skips_while_previous_run_is_going_and_alerts_on_failure(self):
        self.runner.hold = True
        self.assertEqual(len(self.tick(1)), 1)
        self.assertEqual(self.tick(8), [])
        self.assertIn("still going", self.store.get_schedule(self.sid)["last_note"])
        scan = self.store.q("SELECT id FROM scans WHERE schedule_id=?", (self.sid,), one=True)["id"]
        self.store.update_scan(scan, status="unauthorized", error="shop.example.test is not in your scope")
        self.s.after_scan(scan)
        self.assertIn("did not run", self.sent[-1][0])

    def test_paused_schedule_does_not_run(self):
        self.store.update_schedule(self.sid, enabled=0)
        self.assertEqual(self.tick(23), [])


try:
    from fastapi.testclient import TestClient
except Exception:
    TestClient = None


@unittest.skipIf(TestClient is None, "web and dev extras not installed")
class ScheduleApiTest(unittest.TestCase):
    H = {"X-Requested-With": "secagent"}

    @classmethod
    def setUpClass(cls):
        from secagent.fixtures import VulnerableApp
        from secagent.web.app import create_app
        cls.shop = VulnerableApp()
        cls.hits = []
        test = cls

        class Hook(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                test.hits.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass
        cls.hook = http.server.HTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=cls.hook.serve_forever, daemon=True).start()
        env = {"SECAGENT_WEB_PASSWORD": "correct horse battery", "SECAGENT_NO_DOCKER": "1",
               "SA_TEST_HOOK": f"http://127.0.0.1:{cls.hook.server_address[1]}/"}
        cls.env = mock.patch.dict(os.environ, env)
        cls.env.start()
        cls.app = create_app(tempfile.mkdtemp(), 1, run_scheduler=False)
        cls.c = TestClient(cls.app)
        cls.c.post("/api/login", json={"password": "correct horse battery"}, headers=cls.H)

    @classmethod
    def tearDownClass(cls):
        cls.env.stop()
        cls.shop.stop()
        cls.hook.shutdown()

    def body(self, **kw):
        b = {"name": "shop", "target_type": "url", "target": self.shop.url + "/", "level": "safe", "confirmed": True,
             "profile": "quick", "freq": "daily", "at_time": "02:30", "tz": "Asia/Karachi",
             "alert": {"min_severity": "critical", "webhook_env": "SA_TEST_HOOK"}}
        b.update(kw)
        return b

    def wait(self, i):
        for _ in range(120):
            s = self.c.get(f"/api/scans/{i}").json()
            if s["status"] not in ("queued", "running"):
                time.sleep(0.5)
                return self.c.get(f"/api/scans/{i}").json()
            time.sleep(1)
        self.fail("scan did not finish")

    def test_gates_and_full_cycle(self):
        r = self.c.post("/api/schedules", json=self.body(), headers=self.H).json()
        self.assertIn("Scope & ownership", r["error"])           # internal address and not in scope
        self.assertIn("error", self.c.post("/api/schedules", json=self.body(target_type="upload"), headers=self.H).json())
        self.assertEqual(self.c.post("/api/schedules", json=self.body()).status_code, 403)        # no CSRF header
        self.c.post("/api/scope", json={"host": "127.0.0.1", "max_level": "safe", "confirmed": True}, headers=self.H)
        self.assertIn("confirm", self.c.post("/api/schedules", json=self.body(confirmed=False), headers=self.H).json()["error"])
        self.assertIn("at most", self.c.post("/api/schedules", json=self.body(level="active"), headers=self.H).json()["error"])
        r = self.c.post("/api/schedules", json=self.body(run_now=True), headers=self.H).json()
        sid, first = r["id"], r["first_scan"]
        self.assertTrue(self.wait(first)["diff"]["baseline"])
        self.shop.state["fixed"].add("/.env")
        self.shop.state["added"].add("/actuator/env")
        second = self.wait(self.c.post(f"/api/schedules/{sid}/run", headers=self.H).json()["id"])
        self.assertEqual([x["title"] for x in second["diff"]["new"]], ["Spring Boot actuator /env is public"])
        self.assertEqual([x["title"] for x in second["diff"]["fixed"]], [".env file with configuration is public"])
        self.assertEqual(len(self.hits), 1)          # first run had a critical (.env); second run's new one is only high
        self.assertNotIn("hunter2", json.dumps(self.hits))
        d = self.c.get(f"/api/schedules/{sid}").json()
        self.assertEqual(d["describe"], "daily at 02:30 (Asia/Karachi)")
        self.assertEqual([(x["new"], x["fixed"]) for x in d["runs"]], [(1, 1), (None, None)])
        self.assertIn("results", self.c.post(f"/api/schedules/{sid}/test-alert", headers=self.H).json())
        self.c.post(f"/api/schedules/{sid}/enabled", json={"enabled": False}, headers=self.H)
        self.assertEqual(self.app.state.scheduler.tick(dt.datetime.now(UTC) + dt.timedelta(days=5)), [])
        self.c.delete(f"/api/schedules/{sid}", headers=self.H)
        self.assertEqual(self.c.get("/api/schedules").json(), [])
        self.assertEqual(self.c.get(f"/api/scans/{first}").json()["status"], "done")   # past runs are kept


if __name__ == "__main__":
    unittest.main()
