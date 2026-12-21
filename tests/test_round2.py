"""Round 2: logged-in scans, API specs, engine installer, TruffleHog parser and the web app."""
from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from secagent import auth, installer
from secagent.agent import ScanOptions, run_scan
from secagent.engines.external import parse_trufflehog
from secagent.fixtures import USERS, VulnerableApp
from secagent.models import Level


def quiet(*_):
    pass


SCOPE = '''[[target]]
host = "127.0.0.1"
max_level = "safe"
note = "local demo shop used by the tests"
'''


class AuthProfileTest(unittest.TestCase):
    def test_secrets_in_file_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "auth.toml")
            p.write_text('[[auth]]\nname="a"\nhost="x.test"\ntype="form"\npassword="hunter2"\n')
            with self.assertRaises(auth.AuthError):
                auth.load_profiles(str(p))

    def test_missing_env_var_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "auth.toml")
            p.write_text('[[auth]]\nname="a"\nhost="x.test"\ntype="bearer"\ntoken_env="SECAGENT_TEST_NOPE"\n')
            prof = auth.load_profiles(str(p))[0]
            os.environ.pop("SECAGENT_TEST_NOPE", None)
            with self.assertRaises(auth.AuthError):
                prof.secret(prof.token_env, "token")

    def test_parse_forms_and_jwt(self):
        forms = auth.parse_forms('<form action="/login" method="post"><input name="email"><input type="hidden" name="csrf" value="t"></form>')
        self.assertEqual(forms[0]["action"], "/login")
        self.assertIn("csrf", [i["name"] for i in forms[0]["inputs"]])
        import base64
        enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
        hdr, body = auth.decode_jwt(f"{enc({'alg': 'none'})}.{enc({'sub': '1'})}.")
        self.assertEqual(hdr["alg"], "none")
        self.assertEqual(body["sub"], "1")


class LoggedInScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = VulnerableApp()
        cls.app.set_password_env()
        cls.dir = tempfile.mkdtemp()
        Path(cls.dir, "scope.toml").write_text(SCOPE)
        Path(cls.dir, "auth.toml").write_text(cls.app.auth_toml())
        opts = ScanOptions(level=Level.SAFE, confirmed=True, scope_file=str(Path(cls.dir, "scope.toml")),
                           auth_file=str(Path(cls.dir, "auth.toml")), api_spec=cls.app.url + "/openapi.json",
                           use_docker=False, offline=True, only={"builtin-web", "builtin-auth", "builtin-api"})
        cls.result = run_scan(cls.app.url + "/", opts, log=quiet)

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()

    def rules(self):
        return {f.rule_id for f in self.result.findings}

    def test_finds_logged_in_bugs(self):
        for rule in ("auth.idor", "auth.session-fixation", "auth.no-login-required", "auth.logout-not-invalidated",
                     "auth.csrf-missing", "api.auth-not-enforced", "api.unauthenticated-writes"):
            self.assertIn(rule, self.rules())

    def test_no_secret_reaches_the_report(self):
        blob = json.dumps([f.__dict__ for f in self.result.findings], default=str)
        for pw in USERS.values():
            self.assertNotIn(pw, blob)
        for sid in self.app.state["sessions"]:
            self.assertNotIn(sid, blob)

    def test_logged_in_scan_needs_safe_level(self):
        opts = ScanOptions(level=Level.PASSIVE, auth_file=str(Path(self.dir, "auth.toml")), use_docker=False, offline=True,
                           only={"builtin-web"})
        with self.assertRaises(Exception):
            run_scan(self.app.url + "/", opts, log=quiet)

    def test_wrong_password_fails_login(self):
        os.environ["SECAGENT_FIXTURE_PW_ALICE"] = "wrong"
        try:
            prof = auth.load_profiles(str(Path(self.dir, "auth.toml")))[0]
            with self.assertRaises(auth.AuthError):
                auth.login(prof, {"127.0.0.1"})
        finally:
            self.app.set_password_env()


class InstallerTest(unittest.TestCase):
    def _archive(self, name, payload):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            info = tarfile.TarInfo(f"pkg/{name}")
            info.size = len(payload)
            t.addfile(info, io.BytesIO(payload))
            evil = tarfile.TarInfo("../../evil.sh")
            evil.size = 3
            t.addfile(evil, io.BytesIO(b"bad"))
        return buf.getvalue()

    def test_checksum_is_enforced_and_only_the_binary_is_written(self):
        data = self._archive("gitleaks", b"#!/bin/sh\necho ok\n")
        pins = {"gitleaks": {"version": "1", "url": "https://example.test/{a}",
                             "platforms": {installer.platform_key(): {"asset": "g.tar.gz", "sha256": hashlib.sha256(data).hexdigest()}}}}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(installer, "PINS", pins), \
                mock.patch.object(installer, "TOOLS_DIR", Path(d, "bin")):
            dest = installer.install_release("gitleaks", log=quiet, fetch=lambda url: data)
            self.assertEqual(Path(dest).read_bytes(), b"#!/bin/sh\necho ok\n")
            self.assertEqual(sorted(os.listdir(Path(d, "bin"))), ["gitleaks"])
            self.assertFalse(Path(d, "evil.sh").exists())
            with self.assertRaises(installer.InstallError):
                installer.install_release("gitleaks", log=quiet, fetch=lambda url: data + b"tampered")

    def test_real_pins_are_well_formed(self):
        for name, pin in installer.PINS.items():
            self.assertIn("{a}", pin["url"])
            for plat in pin["platforms"].values():
                self.assertRegex(plat["sha256"], r"^[0-9a-f]{64}$", name)

    def test_dry_run_installs_nothing(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(installer, "TOOLS_DIR", Path(d, "bin")):
            installer.run_setup(mode="native", only={"gitleaks"}, dry_run=True, log=quiet)
            self.assertFalse(Path(d, "bin").exists())


class TruffleHogParserTest(unittest.TestCase):
    def test_parse(self):
        line = json.dumps({"DetectorName": "AWS", "Verified": False, "Redacted": "AKIA…",
                           "SourceMetadata": {"Data": {"Git": {"file": "/r/app.py", "line": 3, "commit": "abcdef1234567"}}}})
        f = parse_trufflehog(line + "\nnot json\n", "/r")[0]
        self.assertEqual(f.rule_id, "secret.trufflehog.aws")
        self.assertEqual(f.location, "app.py:3")
        self.assertIn("abcdef1234", f.description)


try:
    from fastapi.testclient import TestClient
except Exception:  # web extra not installed
    TestClient = None


@unittest.skipIf(TestClient is None, "web extra not installed")
class WebAppTest(unittest.TestCase):
    PW = "correct horse battery"
    H = {"X-Requested-With": "secagent"}

    @classmethod
    def setUpClass(cls):
        from secagent.web.app import create_app
        cls.dir = tempfile.mkdtemp()
        cls.shop = VulnerableApp()
        cls.shop.set_password_env()
        with mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": cls.PW, "SECAGENT_NO_DOCKER": "1"}):
            cls.client = TestClient(create_app(cls.dir, 1))
        r = cls.client.post("/api/login", json={"password": cls.PW}, headers=cls.H)
        assert r.status_code == 200, r.text

    @classmethod
    def tearDownClass(cls):
        cls.shop.stop()

    def test_login_required_and_csrf_header(self):
        from fastapi.testclient import TestClient as TC
        anon = TC(self.client.app)
        self.assertEqual(anon.get("/api/scans").status_code, 401)
        self.assertEqual(anon.post("/api/login", json={"password": "nope"}, headers=self.H).status_code, 401)
        self.assertEqual(self.client.post("/api/scope", json={"host": "a.test"}).status_code, 403)

    def test_scope_needs_confirmation_and_profiles_refuse_secrets(self):
        r = self.client.post("/api/scope", json={"host": "a.test", "max_level": "safe"}, headers=self.H)
        self.assertIn("error", r.json())
        r = self.client.post("/api/auth-profiles", json={"name": "x", "host": "a.test", "password": "p"}, headers=self.H)
        self.assertIn("never stored", r.json()["error"])

    def test_upload_and_path_rules(self):
        r = self.client.post("/api/scans", data={"target_type": "upload"}, files={"file": ("x.sh", b"echo")}, headers=self.H)
        self.assertIn("unsupported", r.json()["error"])
        r = self.client.post("/api/scans", data={"target_type": "path", "target": "/etc"}, headers=self.H)
        self.assertIn("SECAGENT_WEB_ALLOW_PATHS", r.json()["error"])

    def wait(self, scan_id):
        for _ in range(150):
            s = self.client.get(f"/api/scans/{scan_id}").json()
            if s["status"] not in ("queued", "running"):
                return s
            time.sleep(1)
        self.fail("scan did not finish")

    def test_unscoped_active_scan_is_refused(self):
        r = self.client.post("/api/scans", data={"target_type": "url", "target": "https://example.org/", "level": "active",
                                                 "confirmed": "true"}, headers=self.H)
        self.assertEqual(self.wait(r.json()["id"])["status"], "unauthorized")

    def test_logged_in_scan_through_the_web_app(self):
        self.client.post("/api/scope", json={"host": "127.0.0.1", "max_level": "safe", "confirmed": True}, headers=self.H)
        ids = []
        for name, email in (("alice", "alice@example.com"), ("bob", "bob@example.com")):
            r = self.client.post("/api/auth-profiles", headers=self.H, json={
                "name": name, "host": "127.0.0.1", "type": "form", "login_url": self.shop.url + "/login", "username": email,
                "username_field": "email", "password_env": f"SECAGENT_FIXTURE_PW_{name.upper()}",
                "check_url": self.shop.url + "/account", "success_text": "Sign out", "logout_url": self.shop.url + "/logout"})
            self.assertTrue(r.json().get("ok"), r.text)
        ids = [str(p["id"]) for p in self.client.get("/api/auth-profiles").json() if p["name"] in ("alice", "bob")]
        r = self.client.post("/api/scans", headers=self.H, data={
            "target_type": "url", "target": self.shop.url + "/", "level": "safe", "confirmed": "true",
            "auth_profiles": ",".join(ids), "profile": "quick"})
        s = self.wait(r.json()["id"])
        self.assertEqual(s["status"], "done", s.get("error"))
        rules = {f["rule_id"] for f in self.client.get(f"/api/scans/{s['id']}/findings").json()["findings"]}
        self.assertIn("auth.idor", rules)
        self.assertEqual(self.client.get(f"/api/scans/{s['id']}/report.html").status_code, 200)
        self.assertEqual(self.client.get(f"/api/scans/{s['id']}/..%2Fsecagent.db").status_code, 404)


if __name__ == "__main__":
    unittest.main()
