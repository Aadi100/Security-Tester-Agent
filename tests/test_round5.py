"""Round 5: logged-in ZAP active (attack) scans and Android dynamic testing on an emulator."""
from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from secagent import fixtures
from secagent.engines import ScanContext, by_name
from secagent.engines.android_dynamic import AndroidDynamic, MobsfDynamic, app_info, parse_mobsf_dynamic, parse_net
from secagent.engines.base import EngineSkipped, docker_available
from secagent.engines.external import ZAP_EXCLUDE, Zap, undocker, zap_command, zap_plan
from secagent.models import Finding, Level, Severity
from secagent.target import detect

ROOT = Path(__file__).resolve().parent.parent
FAKE_ADB = Path(__file__).resolve().parent / "fake_adb.py"


def web_ctx(url="http://127.0.0.1:8080/account", headers=None, **opts):
    o = {"auth_headers": headers if headers is not None else {"Cookie": "sid=TOPSECRET123"}, "zap_minutes": 1,
         "zap_active_minutes": 7, "auth_exclude": ["/statement"], **opts}
    return ScanContext(target=detect(url), level=Level.ACTIVE, workdir=tempfile.mkdtemp(), allowed_hosts={"127.0.0.1"},
                       rate=4, log=lambda m: None, options=o)


class ZapPlanTest(unittest.TestCase):
    def test_plan_keeps_the_session_out_of_the_file(self):
        ctx = web_ctx()
        plan, env, config = zap_plan(ctx, "http://host.docker.internal:8080/account", "standard", 1, 4)
        text = json.dumps(plan)
        self.assertNotIn("TOPSECRET123", text)
        self.assertNotIn("TOPSECRET123", " ".join(config))
        self.assertEqual(env, {"SECAGENT_ZAP_AUTH": "sid=TOPSECRET123"})
        self.assertIn("replacer.full_list(0).matchstr=Cookie", config)
        cmd = zap_command("zap.sh", "/zap/wrk/plan.yaml", config)
        self.assertIn('"replacer.full_list(0).replacement=$SECAGENT_ZAP_AUTH"', cmd)
        self.assertNotIn("TOPSECRET123", cmd)

    def test_plan_is_careful(self):
        plan, _, _ = zap_plan(web_ctx(), "http://h:1/account", "standard", 1, 4)
        ctx_ = plan["env"]["contexts"][0]
        self.assertIn(ZAP_EXCLUDE, ctx_["excludePaths"])
        self.assertTrue(any("statement" in x for x in ctx_["excludePaths"]))
        active = next(j for j in plan["jobs"] if j["type"] == "activeScan")
        self.assertEqual(active["parameters"]["maxScanDurationInMins"], 7)
        self.assertEqual(active["parameters"]["threadPerHost"], 2)
        self.assertGreaterEqual(active["parameters"]["delayInMs"], 150)          # ~4 requests a second
        off = {r["id"] for r in active["policyDefinition"]["rules"] if r["strength"] == "off"}
        self.assertEqual(off, {30001, 30002})                                     # crash-style rules off
        self.assertNotIn("spiderAjax", [j["type"] for j in plan["jobs"]])
        deep, _, _ = zap_plan(web_ctx(), "http://h:1/", "deep", 1, 4)
        self.assertIn("spiderAjax", [j["type"] for j in deep["jobs"]])
        import re
        for risky in ("/logout", "/account/delete", "/checkout", "/settings/reset-password", "/Sign-Out"):
            self.assertTrue(re.match(ZAP_EXCLUDE, "http://h:1" + risky), risky)
        self.assertFalse(re.match(ZAP_EXCLUDE, "http://h:1/search?q=x"))

    def test_no_login_means_no_replacer(self):
        _, env, config = zap_plan(web_ctx(headers={}), "http://h:1/", "standard", 1, 4)
        self.assertEqual((env, config), ({}, []))
        self.assertNotIn("replacement", zap_command("zap.sh", "/p", config))

    def test_active_branch_with_fake_zap(self):
        report = {"site": [{"@name": "http://host.docker.internal:8080", "alerts": [
            {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89",
             "desc": "<p>SQLi</p>", "solution": "<p>params</p>",
             "instances": [{"uri": "http://host.docker.internal:8080/products?sort=%27", "param": "sort"}]}]}]}
        seen = {}

        def fake_exec(self, ctx, args, *, mounts=None, env=None, **kw):
            seen.update(args=args, env=env)
            out = next(iter(mounts))
            seen["plan"] = Path(out, "plan.yaml").read_text()
            Path(out, "zap.json").write_text(json.dumps(report))
            return SimpleNamespace(stdout="", returncode=0)

        sess = SimpleNamespace(http=object())
        ctx = web_ctx(auth_ext_session=sess, auth_ext_profile=object())
        with mock.patch.object(Zap, "exec", fake_exec), mock.patch.object(Zap, "using_docker", lambda self: True), \
                mock.patch("secagent.auth.logged_in", return_value=False):
            found = Zap().run(ctx)
        self.assertEqual(found[0].title, "SQL Injection")
        self.assertEqual(found[0].location, "http://127.0.0.1:8080/products?sort=%27")      # real host put back
        self.assertEqual(seen["args"][:2], ["sh", "-c"])
        self.assertNotIn("TOPSECRET123", " ".join(seen["args"]) + seen["plan"])
        self.assertEqual(seen["env"], {"SECAGENT_ZAP_AUTH": "sid=TOPSECRET123"})
        self.assertTrue(any("session ended" in n for n in ctx.options["engine_notes"]))

    def test_safe_level_still_uses_baseline(self):
        ctx = web_ctx()
        ctx.level = Level.SAFE
        calls = []
        with mock.patch.object(Zap, "exec", lambda self, c, args, **kw: calls.append(args) or SimpleNamespace(returncode=0)), \
                mock.patch.object(Zap, "using_docker", lambda self: True):
            Zap().run(ctx)
        self.assertEqual(calls[0][0], "zap-baseline.py")

    def test_undocker(self):
        f = [Finding("r", "t", Severity.LOW, "e", "http://host.docker.internal:9/x", evidence="host.docker.internal:9")]
        undocker(f, "http://127.0.0.1:9/", "http://host.docker.internal:9/")
        self.assertEqual((f[0].location, f[0].evidence), ("http://127.0.0.1:9/x", "127.0.0.1:9"))


@unittest.skipUnless(docker_available() and os.environ.get("SECAGENT_LIVE_ZAP"), "set SECAGENT_LIVE_ZAP=1 with Docker for the real ZAP run")
class ZapLiveTest(unittest.TestCase):
    """The real thing: ZAP attacks the demo shop while logged in (about 1-2 minutes)."""

    def test_finds_bugs_behind_login_and_skips_risky_links(self):
        from secagent.auth import load_profiles, login
        app = fixtures.VulnerableApp(host="0.0.0.0")
        fixtures.VulnerableApp.set_password_env()
        seen = set()
        app.srv.RequestHandlerClass.log_message = lambda h, *a: seen.add(h.path.split("?")[0])
        try:
            work = tempfile.mkdtemp()
            Path(work, "auth.toml").write_text(app.auth_toml(both=False))
            prof = load_profiles(str(Path(work, "auth.toml")))[0]
            ext = login(prof, {"127.0.0.1"})
            ctx = ScanContext(target=detect(app.url + "/account"), level=Level.ACTIVE, workdir=work, allowed_hosts={"127.0.0.1"},
                              rate=20, log=lambda m: None, timeout=1800,
                              options={"auth_headers": ext.auth_headers(), "auth_ext_session": ext, "auth_ext_profile": prof,
                                       "auth_exclude": ["/statement"], "zap_minutes": 1, "zap_active_minutes": 6})
            titles = {f.title for f in Zap().run(ctx)}
        finally:
            app.stop()
        self.assertIn("SQL Injection", titles)
        self.assertTrue(any("Cross Site Scripting" in t for t in titles))
        self.assertFalse({"/logout", "/statement"} & seen)


# ---------------------------------------------------------------- Android

class AndroidBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.adb = os.path.join(self.tmp, "adb")
        shutil.copy(FAKE_ADB, self.adb)                 # project folders may not keep the executable bit
        os.chmod(self.adb, 0o755)
        self.state = os.path.join(self.tmp, "state.json")
        self.env = mock.patch.dict(os.environ, {"ADB": self.adb, "FAKE_ADB_STATE": self.state})
        self.env.start()
        self.apk = fixtures.build_apk(os.path.join(self.tmp, "demo.apk"))

    def tearDown(self):
        self.env.stop()

    def st(self):
        return json.load(open(self.state))

    def ctx(self, **o):
        return ScanContext(target=detect(self.apk), level=Level.PASSIVE, workdir=self.tmp, log=lambda m: None,
                           options={"android_device": "auto", "android_wait": 1, **o})


class AndroidDynamicTest(AndroidBase):
    def test_manifest_reading(self):
        info = app_info(self.apk)
        self.assertEqual(info["package"], "com.example.shop")
        self.assertEqual(info["launcher"], "com.example.shop.Main")
        self.assertEqual(info["activities"], ["com.example.shop.Profile", "com.example.shop.DeleteAccount"])
        self.assertEqual(info["providers"], [{"name": "com.example.shop.DataProvider", "authority": "com.example.shop.data"}])

    def test_full_run_on_emulator(self):
        ctx = self.ctx()
        found = {f.rule_id: f for f in AndroidDynamic().run(ctx)}
        self.assertEqual(set(found), {
            "android-dyn.exported-activity-opens", "android-dyn.provider-readable", "android-dyn.secret-in-log",
            "android-dyn.cleartext-connection", "android-dyn.world-readable-file", "android-dyn.plaintext-credential",
            "android-dyn.secret-in-storage"})
        self.assertEqual(found["android-dyn.cleartext-connection"].location, "93.184.216.34:80")   # port 443 not flagged
        for f in found.values():
            self.assertNotIn("Hunter2Secret!", f.evidence)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLQ", f.evidence)
            self.assertNotIn("tok_9f8e7d6c5b4a", f.evidence)
        st = self.st()
        self.assertEqual(st["opened"], ["com.example.shop/com.example.shop.Profile"])     # DeleteAccount never opened
        self.assertFalse(st["installed"])                                                  # cleaned up
        self.assertTrue(any("DeleteAccount" in n for n in ctx.options["engine_notes"]))

    def test_keep_app(self):
        AndroidDynamic().run(self.ctx(android_keep_app=True))
        self.assertTrue(self.st()["installed"])

    def test_real_phone_refused(self):
        with mock.patch.dict(os.environ, {"FAKE_ADB_REAL": "1"}):
            with self.assertRaises(EngineSkipped) as e:
                AndroidDynamic().run(self.ctx(android_device="R58M123ABC"))
            self.assertIn("real phone", str(e.exception))
            self.assertFalse(os.path.exists(self.state) and self.st()["installed"])
            AndroidDynamic().run(self.ctx(android_device="R58M123ABC", android_allow_device=True))

    def test_no_root_says_so(self):
        with mock.patch.dict(os.environ, {"FAKE_ADB_NOROOT": "1"}):
            ctx = self.ctx()
            found = {f.rule_id for f in AndroidDynamic().run(ctx)}
        self.assertNotIn("android-dyn.plaintext-credential", found)
        self.assertIn("android-dyn.secret-in-storage", found)          # shared storage needs no root
        self.assertTrue(any("private storage" in n for n in ctx.options["engine_notes"]))

    def test_not_requested_is_silent(self):
        e = AndroidDynamic()
        ctx = self.ctx(android_device=None)
        self.assertFalse(e.requested(ctx))
        self.assertFalse(e.available(ctx)[0])
        from secagent.agent import ScanOptions, run_scan
        res = run_scan(self.apk, ScanOptions(only={"builtin-mobile", "android-dynamic"}), log=lambda m: None)
        self.assertFalse(any("android-dynamic" in n for n in res.notes))
        self.assertFalse(any(r.engine == "android-dynamic" for r in res.runs))

    def test_cli(self):
        out = os.path.join(self.tmp, "rep")
        r = subprocess.run([sys.executable, "-m", "secagent", "scan", self.apk, "--android-device", "auto", "--android-wait", "1",
                            "--only", "android-dynamic", "--out", out, "--format", "json", "--fail-on", "never"],
                           capture_output=True, text=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.load(open(os.path.join(out, "report.json")))
        self.assertGreaterEqual(len([f for f in data["findings"] if f["engine"] == "android-dynamic"]), 6)
        self.assertTrue(any("Ran com.example.shop on emulator-5554" in n for n in data["notes"]))

    def test_parse_net(self):
        text = ("sl local rem st\n"
                " 0: 0100007F:1F90 22D8B85D:0050 01 0:0 0:0 0 10123 0 1\n"
                " 1: 0100007F:1F91 0000000000000000FFFF000022D8B85D:0050 01 0:0 0:0 0 10123 0 1\n"
                " 2: 0100007F:1F92 22D8B85D:0050 0A 0:0 0:0 0 10123 0 1\n"
                " 3: 0100007F:1F93 22D8B85D:0050 01 0:0 0:0 0 10999 0 1\n")
        self.assertEqual(parse_net(text, "10123"), [("93.184.216.34", 80), ("93.184.216.34", 80)])


class MobsfDynamicTest(unittest.TestCase):
    """A pretend MobSF server that answers the same REST calls the real one does."""

    def setUp(self):
        self.calls = []
        test = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                test.calls.append((self.path, self.headers.get("Authorization")))
                if self.headers.get("Authorization") != "k3y":
                    return self.reply(401, {"error": "You are unauthorized to make this request."})
                if self.path == "/api/v1/dynamic/start_analysis" and getattr(test, "no_device", False):
                    return self.reply(500, {"error": "MobSF cannot find an authorized Android runtime or device."})
                answers = {
                    "/api/v1/upload": {"hash": "abc", "status": "success"},
                    "/api/v1/android/tls_tests": {"status": "ok", "tls_tests": {"tls_misconfigured": True, "has_cleartext": True,
                                                                                 "no_tls_pin_or_transparency": True}},
                    "/api/v1/dynamic/report_json": {"package": "com.example.shop", "urls": ["http://api.example.test/a", "https://ok"],
                                                    "domains": {"evil.example": {"bad": "yes"}, "ok.example": {"bad": "no"}},
                                                    "exported_activity_tester": [{"name": "com.example.shop.Profile"}]},
                }
                self.reply(200, answers.get(self.path, {"status": "ok"}))

            def reply(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.apk = fixtures.build_apk(tempfile.mktemp(suffix=".apk"))

    def tearDown(self):
        self.srv.shutdown()

    def ctx(self):
        return ScanContext(target=detect(self.apk), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                           options={"android_mobsf": True, "android_wait": 0})

    def test_run(self):
        with mock.patch.dict(os.environ, {"MOBSF_URL": self.url, "MOBSF_API_KEY": "k3y", "NO_PROXY": "*"}):
            found = {f.rule_id for f in AndroidDynamic().run(self.ctx())}
        self.assertEqual(found, {"android-dyn.tls-misconfigured", "android-dyn.cleartext-connection", "android-dyn.no-pinning",
                                 "android-dyn.cleartext-url", "android-dyn.exported-activity-opens", "android-dyn.bad-domain"})
        paths = [p for p, _ in self.calls]
        self.assertEqual(paths[:3], ["/api/v1/upload", "/api/v1/scan", "/api/v1/dynamic/start_analysis"])
        self.assertIn("/api/v1/dynamic/stop_analysis", paths)

    def test_no_emulator_is_explained(self):
        self.no_device = True
        with mock.patch.dict(os.environ, {"MOBSF_URL": self.url, "MOBSF_API_KEY": "k3y", "NO_PROXY": "*"}):
            with self.assertRaises(EngineSkipped) as e:
                AndroidDynamic().run(self.ctx())
        self.assertIn("no Android emulator attached", str(e.exception))

    def test_needs_settings(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MOBSF_URL", None)
            ok, why = AndroidDynamic().available(self.ctx())
        self.assertFalse(ok)
        self.assertIn("MOBSF_URL", why)

    def test_parse_handles_empty(self):
        self.assertEqual(parse_mobsf_dynamic({}), [])


try:
    from fastapi.testclient import TestClient
except Exception:  # noqa: BLE001
    TestClient = None


@unittest.skipIf(TestClient is None, "web and dev extras not installed")
class WebRound5Test(AndroidBase):
    H = {"X-Requested-With": "secagent"}

    def setUp(self):
        super().setUp()
        from secagent.web.app import create_app
        self.env2 = mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": "correct horse battery", "SECAGENT_NO_DOCKER": "1"})
        self.env2.start()
        self.app = create_app(tempfile.mkdtemp(), 1, run_scheduler=False)
        self.c = TestClient(self.app)
        self.c.post("/api/login", json={"password": "correct horse battery"}, headers=self.H)

    def tearDown(self):
        self.env2.stop()
        super().tearDown()

    def post(self, **form):
        files = {"file": (form.pop("filename", "demo.apk"), open(self.apk, "rb"), "application/octet-stream")}
        return self.c.post("/api/scans", data={"target_type": "upload", "profile": "quick", **form}, files=files, headers=self.H)

    def test_android_info(self):
        r = self.c.get("/api/android", headers=self.H).json()
        self.assertEqual((r["adb"], r["emulators"]), (True, ["emulator-5554"]))

    def test_validation(self):
        self.assertIn("confirm", self.post(android="adb").json()["error"])
        self.assertIn(".apk", self.post(android="adb", confirmed="true", filename="demo.zip").json()["error"])
        self.assertIn("emulator-5554", self.post(android="adb", confirmed="true", android_device="x; rm").json()["error"])
        self.assertEqual(self.post(android="nope", confirmed="true").status_code, 400)
        self.assertEqual(self.post(android="adb", confirmed="true", android_wait="5").status_code, 400)
        r = self.c.post("/api/scans", data={"target_type": "url", "target": "http://127.0.0.1:9/", "level": "active",
                                            "confirmed": "true", "zap_active_minutes": "999"}, headers=self.H)
        self.assertIn("240", r.json()["error"])

    def test_scan_runs_the_app(self):
        r = self.post(android="adb", confirmed="true", android_wait="10")
        self.assertEqual(r.status_code, 200, r.text)
        sid = r.json()["id"]
        import time
        for _ in range(300):
            s = self.c.get(f"/api/scans/{sid}", headers=self.H).json()
            if s["status"] not in ("queued", "running"):
                break
            time.sleep(0.2)
        self.assertEqual(s["status"], "done", s.get("error"))
        self.assertEqual(s["options"]["android_device"], "auto")
        f = self.c.get(f"/api/scans/{sid}/findings", headers=self.H).json()
        self.assertTrue(any(x["engine"] == "android-dynamic" for x in f["findings"]))


class RegistryTest(unittest.TestCase):
    def test_registered(self):
        self.assertIn("android-dynamic", by_name())


if __name__ == "__main__":
    unittest.main()
