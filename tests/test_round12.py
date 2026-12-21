"""Round 12: Windows apps while they run (Windows Sandbox or this PC), with a pretend sandbox and collector."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from secagent import fixtures
from secagent.engines import EngineSkipped, ScanContext, by_name
from secagent.engines.windows_dynamic import (COLLECTOR, WindowsDynamic, findings_from, safe_name, sandbox_config,
                                              unquoted_service_path)
from secagent.models import Level
from secagent.target import detect

HERE = Path(__file__).resolve().parent
SAMPLE = HERE / "fixtures" / "windows-run-sample.json"


def exe(name="DemoApp.exe"):
    p = Path(tempfile.mkdtemp()) / name
    p.write_bytes(fixtures.pe_bytes(0))
    return str(p)


def ctx_for(path, **o):
    return ScanContext(target=detect(path), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None, options=o)


def wrapper(script: Path) -> str:
    d = Path(tempfile.mkdtemp())
    w = d / "runner"
    w.write_text(f"#!/bin/sh\nexec {sys.executable} {script} \"$@\"\n")
    w.chmod(0o755)
    return str(w)


class UnitTest(unittest.TestCase):
    def test_registered_and_opt_in(self):
        e = by_name()["windows-dynamic"]
        self.assertTrue(e.opt_in)
        self.assertFalse(e.requested(ctx_for(exe())))
        ok, why = e.available(ctx_for(exe(), windows_run="sandbox"))
        self.assertFalse(ok)
        self.assertIn("Windows Sandbox", why)

    def test_only_windows_targets(self):
        apk = os.path.join(tempfile.mkdtemp(), "a.apk")
        fixtures.build_apk(apk)
        self.assertFalse(WindowsDynamic().available(ctx_for(apk, windows_run="sandbox"))[0])

    def test_sandbox_config(self):
        xml = sandbox_config("/tmp/in", "/tmp/out", "Demo.exe", 45, network=False, install=True)
        self.assertIn("<Networking>Disable</Networking>", xml)
        self.assertIn("<ReadOnly>true</ReadOnly>", xml)
        self.assertIn("-Wait 45 -Install", xml)
        self.assertIn("<ClipboardRedirection>Disable</ClipboardRedirection>", xml)
        self.assertEqual(xml.count("<MappedFolder>"), 2)

    def test_safe_name(self):
        self.assertEqual(safe_name("/x/My App (1).exe"), "My_App__1_.exe")
        self.assertEqual(safe_name('/x/a" -Out C:\\evil.exe'), "a__-Out_C__evil.exe")

    def test_unquoted_service_path(self):
        self.assertTrue(unquoted_service_path(r"C:\Program Files\Demo App\svc.exe -k run"))
        self.assertFalse(unquoted_service_path(r'"C:\Program Files\Demo App\svc.exe" -k run'))
        self.assertFalse(unquoted_service_path(r"C:\Tools\svc.exe"))

    def test_collector_is_shipped(self):
        text = COLLECTOR.read_text()
        self.assertIn("Get-NetTCPConnection", text)
        self.assertNotIn("Invoke-WebRequest", text)          # the collector itself never downloads anything
        self.assertNotIn("Set-ItemProperty", text)           # ...or changes settings


class FindingsTest(unittest.TestCase):
    def test_sample_run(self):
        out = tempfile.mkdtemp()
        os.makedirs(os.path.join(out, "files"))
        Path(out, "files", "001.ini").write_text("password=Hunter2Secret!\n")
        found = findings_from(json.loads(SAMPLE.read_text()), out, "DemoApp.exe")
        rules = {f.rule_id.split(".")[-1] for f in found}
        self.assertEqual(rules, {"cleartext-connection", "listens-on-network", "local-port", "secret-in-command-line", "starts-shell",
                                 "dll-from-writable-folder", "writable-by-users", "unquoted-service-path", "starts-with-windows",
                                 "secret-in-file"})
        text = json.dumps([f.to_dict() for f in found])
        self.assertNotIn("Hunter2Secret", text)              # secrets never copied into the report
        svc = next(f for f in found if f.rule_id.endswith("unquoted-service-path"))
        self.assertIn("SYSTEM", svc.description)

    def test_quiet_app(self):
        res = {"connections": ["140.82.112.3:443"], "listening": [], "modules": [r"C:\Windows\System32\KERNEL32.DLL"],
               "children": [], "seconds": 30, "exit_code": None}
        self.assertEqual(findings_from(res, tempfile.mkdtemp(), "Good.exe"), [])


class SandboxRunTest(unittest.TestCase):
    def setUp(self):
        self.log = os.path.join(tempfile.mkdtemp(), "wsb.json")
        self.env = mock.patch.dict(os.environ, {"SECAGENT_WINDOWS_SANDBOX": wrapper(HERE / "fake_wsb.py"), "FAKE_WSB_LOG": self.log,
                                                "FAKE_WSB_RESULTS": str(SAMPLE)})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_full_run(self):
        ctx = ctx_for(exe("Demo App.exe"), windows_run="sandbox", windows_wait=20, windows_no_network=True)
        found = WindowsDynamic().run(ctx)
        self.assertIn("win-dyn.secret-in-file", {f.rule_id for f in found})
        cfg = json.load(open(self.log))
        self.assertEqual(cfg["networking"], "Disable")
        self.assertEqual(sorted(cfg["in_files"]), ["Demo_App.exe", "collect.ps1"])
        self.assertEqual([ro for _, _, ro in cfg["folders"]], ["true", "false"])
        self.assertIn("-Wait 20", cfg["command"])
        self.assertTrue(any("Windows Sandbox" in n and "networking off" in n for n in ctx.options["engine_notes"]))

    def test_sandbox_that_never_finishes(self):
        os.environ["FAKE_WSB_HANG"] = "1"
        try:
            with self.assertRaises(RuntimeError):
                WindowsDynamic().run(ctx_for(exe(), windows_run="sandbox", windows_wait=10, windows_boot_timeout=3))
        finally:
            del os.environ["FAKE_WSB_HANG"]

    def test_through_the_agent(self):
        from secagent.agent import ScanOptions, run_scan
        res = run_scan(exe(), ScanOptions(only={"windows-dynamic", "builtin-binary"}, engine_options={"windows_run": "sandbox", "windows_wait": 10}),
                       log=lambda m: None)
        rules = {f.rule_id for f in res.findings}
        self.assertIn("win-dyn.unquoted-service-path", rules)
        self.assertIn("bin.no-aslr", rules)
        self.assertEqual({r.engine: r.status for r in res.runs}["windows-dynamic"], "ok")


class HostRunTest(unittest.TestCase):
    def test_needs_explicit_permission(self):
        with mock.patch.dict(os.environ, {"SECAGENT_POWERSHELL": "/bin/true"}):
            with self.assertRaises(EngineSkipped):
                WindowsDynamic().run(ctx_for(exe(), windows_run="host"))
            msi = Path(tempfile.mkdtemp()) / "setup.msi"
            msi.write_bytes(b"\xd0\xcf\x11\xe0" + b"\0" * 100)
            with self.assertRaises(EngineSkipped):
                WindowsDynamic().run(ctx_for(str(msi), windows_run="host", windows_allow_host=True))

    def test_host_run_with_fake_powershell(self):
        fake = Path(tempfile.mkdtemp()) / "ps.py"
        fake.write_text("import json,os,sys\na=sys.argv[1:]\nout=a[a.index('-Out')+1]\nos.makedirs(out,exist_ok=True)\n"
                        f"open(os.path.join(out,'results.json'),'w').write(json.dumps({{'connections':['10.0.0.5:21'],'seconds':12}}))\n"
                        "open(os.path.join(out,'args.txt'),'w').write(json.dumps(a))\n")
        with mock.patch.dict(os.environ, {"SECAGENT_POWERSHELL": wrapper(fake)}):
            ctx = ctx_for(exe(), windows_run="host", windows_allow_host=True, windows_wait=12)
            found = WindowsDynamic().run(ctx)
        self.assertEqual([f.rule_id for f in found], ["win-dyn.cleartext-connection"])
        self.assertIn("FTP", found[0].title)
        self.assertTrue(any("stay unless you uninstall" in n for n in ctx.options["engine_notes"]))


class WebTest(unittest.TestCase):
    H = {"X-Requested-With": "secagent"}

    def client(self, **env):
        from fastapi.testclient import TestClient
        from secagent.web.app import create_app
        self.env = mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": "correct horse battery", **env})
        self.env.start()
        self.addCleanup(self.env.stop)
        c = TestClient(create_app(tempfile.mkdtemp(), 1, run_scheduler=False))
        c.post("/api/login", json={"password": "correct horse battery"}, headers=self.H)
        return c

    def test_info_and_validation(self):
        c = self.client(SECAGENT_WINDOWS_SANDBOX=wrapper(HERE / "fake_wsb.py"))
        info = c.get("/api/windows", headers=self.H).json()
        self.assertTrue(info["sandbox"])
        self.assertFalse(info["host_allowed"])
        f = {"file": ("demo.exe", fixtures.pe_bytes(0))}
        r = c.post("/api/scans", data={"target_type": "upload", "windows": "host", "confirmed": "true"}, files=f, headers=self.H)
        self.assertEqual(r.status_code, 403)
        r = c.post("/api/scans", data={"target_type": "upload", "windows": "sandbox"}, files=f, headers=self.H)
        self.assertEqual(r.status_code, 400)                       # not confirmed
        r = c.post("/api/scans", data={"target_type": "upload", "windows": "sandbox", "confirmed": "true"},
                   files={"file": ("notes.zip", b"PK")}, headers=self.H)
        self.assertEqual(r.status_code, 400)                       # not an .exe/.msi
        r = c.post("/api/scans", data={"target_type": "upload", "windows": "sandbox", "confirmed": "true", "android_wait": "20"},
                   files=f, headers=self.H)
        self.assertEqual(r.status_code, 200, r.text)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.environ.get("SECAGENT_LIVE_PWSH") and shutil.which("docker"), "set SECAGENT_LIVE_PWSH=1 (uses Docker's PowerShell image)")
class RealCollectorTest(unittest.TestCase):
    """Runs the real collect.ps1 under PowerShell 7 on Linux (Windows-only parts return nothing there) with a small
    app that writes a settings file, then checks the results the way the engine does."""

    def test_collector_runs(self):
        import subprocess
        w = Path(tempfile.mkdtemp())
        (w / "in").mkdir()
        (w / "out").mkdir()
        shutil.copy(COLLECTOR, w / "in" / "collect.ps1")
        app = w / "in" / "app.sh"
        app.write_text('#!/bin/sh\nmkdir -p "$APPDATA/Demo"\necho "password=Hunter2Secret!" > "$APPDATA/Demo/settings.ini"\nsleep 2\n')
        app.chmod(0o755)
        os.chmod(w / "out", 0o777)
        subprocess.run(["docker", "run", "--rm", "-e", "APPDATA=/data/a", "-e", "LOCALAPPDATA=/data/l", "-e", "TEMP=/data/t",
                        "-e", "ProgramData=/data/p", "-e", "USERPROFILE=/data/h", "-v", f"{w}:/w", "mcr.microsoft.com/powershell:lts-ubuntu-22.04",
                        "sh", "-c", "mkdir -p /data/a /data/l /data/t /data/p /data/h && pwsh -NoProfile -File /w/in/collect.ps1 "
                                    "-App /w/in/app.sh -Out /w/out -Wait 8"], check=True, timeout=300)
        res = json.loads((w / "out" / "results.json").read_text(encoding="utf-8-sig"))
        self.assertTrue((w / "out" / "done.txt").exists())
        found = findings_from(res, str(w / "out"), "app.sh")
        self.assertEqual([f.rule_id for f in found], ["win-dyn.secret-in-file"])
