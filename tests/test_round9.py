"""Round 9: iOS dynamic testing in the iOS Simulator (with pretend Xcode tools; a real run needs a Mac)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from secagent import fixtures
from secagent.engines import ScanContext, by_name
from secagent.engines.base import EngineSkipped
from secagent.engines.ios_dynamic import IosDynamic, find_app
from secagent.models import Level
from secagent.target import detect

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        for t in ("xcrun", "pgrep", "lsof"):
            shutil.copy(HERE / "fake_xcrun.py", os.path.join(self.bin, t))
            os.chmod(os.path.join(self.bin, t), 0o755)
        self.state = os.path.join(self.tmp, "sim")
        os.makedirs(self.state)
        self.env = mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_SIM_STATE": self.state,
                                                "SECAGENT_SIM_ROOT": os.path.join(self.state, "devices")})
        self.env.start()
        self.app = fixtures.build_sim_app(os.path.join(self.tmp, "build"))

    def tearDown(self):
        self.env.stop()

    def st(self):
        return json.loads(Path(self.state, "state.json").read_text())

    def ctx(self, path=None, **o):
        return ScanContext(target=detect(path or self.app), level=Level.PASSIVE, workdir=self.tmp, log=lambda m: None,
                           options={"ios_simulator": "auto", "ios_wait": 3, **o})


class TargetTest(Base):
    def test_detect_and_unpack(self):
        t = detect(self.app)
        self.assertEqual((t.kind, t.platform), ("mobile", "ios"))
        z = os.path.join(self.tmp, "Shop.zip")
        with zipfile.ZipFile(z, "w") as zf:
            for f in Path(self.app).rglob("*"):
                zf.write(f, f"Shop.app/{f.relative_to(self.app)}")
        self.assertEqual(detect(z, "mobile").platform, "ios")
        self.assertTrue(find_app(z, self.tmp).endswith("Shop.app"))
        dev = fixtures.build_sim_app(os.path.join(self.tmp, "dev"), device_build=True)
        with self.assertRaises(EngineSkipped) as e:
            find_app(dev, self.tmp)
        self.assertIn("device build", str(e.exception))
        self.assertIn("ios-dynamic", by_name())

    def test_mac_desktop_app_still_desktop(self):
        mac = Path(self.tmp, "Mac.app/Contents")
        mac.mkdir(parents=True)
        (mac / "Info.plist").write_bytes(b"x")
        self.assertEqual(detect(str(mac.parent)).kind, "desktop")


class SimulatorRun(Base):
    def test_full_run(self):
        ctx = self.ctx()
        found = {f.rule_id: f for f in IosDynamic().run(ctx)}
        self.assertEqual(set(found), {"ios-dyn.cleartext-connection", "ios-dyn.http-cache-sensitive", "ios-dyn.keychain-always",
                                      "ios-dyn.plaintext-credential", "ios-dyn.secret-in-log", "ios-dyn.secret-in-storage"})
        self.assertEqual(found["ios-dyn.cleartext-connection"].location, "93.184.216.34:80")
        self.assertIn("1 keychain item", found["ios-dyn.keychain-always"].title)            # the other app's item isn't counted
        for f in found.values():
            for secret in ("Hunter2Secret!", "AKIAIOSFODNN7EXAMPLQ", "eyJhbGciOiJIUzI1NiJ9.abcdef"):
                self.assertNotIn(secret, f.evidence)
        st = self.st()
        self.assertFalse(st["installed"])                                                  # uninstalled afterwards
        self.assertTrue(st["urls"][0].startswith("shopapp://"))
        self.assertTrue(any("iOS Simulator" in n for n in ctx.options["engine_notes"]))
        verbs = {c[2] for c in st["calls"] if c[0] == "xcrun" and len(c) > 2}
        self.assertLessEqual(verbs, {"list", "listapps", "install", "uninstall", "launch", "terminate", "openurl", "get_app_container", "spawn"})

    def test_crash_on_link(self):
        with mock.patch.dict(os.environ, {"FAKE_SIM_CRASH": "1"}):
            rules = {f.rule_id for f in IosDynamic().run(self.ctx())}
        self.assertIn("ios-dyn.url-scheme-crash", rules)

    def test_keep_app_and_bad_udid(self):
        IosDynamic().run(self.ctx(ios_keep_app=True))
        self.assertTrue(self.st()["installed"])
        with self.assertRaises(EngineSkipped):
            IosDynamic().run(self.ctx(ios_simulator="not-a-udid"))

    def test_not_requested_is_silent(self):
        e = IosDynamic()
        self.assertFalse(e.available(self.ctx(ios_simulator=None))[0])
        from secagent.agent import ScanOptions, run_scan
        res = run_scan(self.app, ScanOptions(only={"builtin-mobile", "ios-dynamic"}), log=lambda m: None)
        self.assertFalse(any("ios-dynamic" in n for n in res.notes))
        self.assertTrue(any(f.engine == "builtin-mobile" for f in res.findings))         # the .app folder is scanned statically

    def test_cli(self):
        out = os.path.join(self.tmp, "rep")
        r = subprocess.run([sys.executable, "-m", "secagent", "scan", self.app, "--ios-simulator", "auto", "--ios-wait", "3",
                            "--only", "ios-dynamic", "--out", out, "--format", "json", "--fail-on", "never"],
                           capture_output=True, text=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(Path(out, "report.json").read_text())
        self.assertEqual(len([f for f in data["findings"] if f["engine"] == "ios-dynamic"]), 6)


try:
    from fastapi.testclient import TestClient
except Exception:  # noqa: BLE001
    TestClient = None


@unittest.skipIf(TestClient is None, "web and dev extras not installed")
class WebIosTest(Base):
    H = {"X-Requested-With": "secagent"}

    def test_upload_and_run(self):
        from secagent.web.app import create_app
        z = os.path.join(self.tmp, "Shop.zip")
        with zipfile.ZipFile(z, "w") as zf:
            for f in Path(self.app).rglob("*"):
                zf.write(f, f"Shop.app/{f.relative_to(self.app)}")
        with mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": "correct horse battery", "SECAGENT_NO_DOCKER": "1"}):
            c = TestClient(create_app(tempfile.mkdtemp(), 1, run_scheduler=False))
            c.post("/api/login", json={"password": "correct horse battery"}, headers=self.H)
            info = c.get("/api/ios", headers=self.H).json()
            self.assertEqual((info["xcrun"], info["booted"][0]["name"]), (True, "iPhone 16"))
            post = lambda **d: c.post("/api/scans", data={"target_type": "upload", "profile": "quick", **d},
                                      files={"file": ("Shop.zip", open(z, "rb"))}, headers=self.H)
            self.assertIn("confirm", post(ios="sim").json()["error"])
            self.assertEqual(post(ios="sim", confirmed="true", ios_device="nope").status_code, 400)
            r = post(ios="sim", confirmed="true", android_wait="10")
            self.assertEqual(r.status_code, 200, r.text)
            sid = r.json()["id"]
            for _ in range(300):
                s = c.get(f"/api/scans/{sid}", headers=self.H).json()
                if s["status"] not in ("queued", "running"):
                    break
                time.sleep(0.2)
            self.assertEqual(s["status"], "done", s.get("error"))
            self.assertEqual(s["kind"], "mobile")
            f = c.get(f"/api/scans/{sid}/findings", headers=self.H).json()
            engines = {x["engine"] for x in f["findings"]}
            self.assertIn("ios-dynamic", engines)
            self.assertIn("builtin-mobile", engines)


if __name__ == "__main__":
    unittest.main()
