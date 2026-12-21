"""Round 11: OWASP Top 10 (web 2025, API 2023, mobile 2024): categories, coverage and the new gap checks."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from secagent import fixtures, owasp
from secagent.agent import ScanOptions, run_scan
from secagent.engines.builtin_owasp import error_kind, serialized_kind, with_param
from secagent.models import EngineRun, Finding, Level, ScanResult, Severity
from secagent.report.writers import to_html, to_json, to_markdown
from secagent.target import detect


def F(rule, cwe=(), owasp_=(), cve=None):
    return Finding(rule_id=rule, title=rule, severity=Severity.MEDIUM, engine="x", location="l", cwe=list(cwe), owasp=list(owasp_), cve=cve)


def result(raw, findings, runs, level=Level.SAFE, kind=None):
    t = detect(raw, kind) if kind else detect(raw)
    owasp.normalize(findings, t.kind)
    return ScanResult(target=t, level=level, findings=findings, runs=[EngineRun(engine=e, status="ok") for e in runs], plan=[],
                      started="", finished="")


class ClassifyTest(unittest.TestCase):
    def test_cwe_and_old_labels(self):
        f = F("web.x", cwe=["CWE-79"], owasp_=["A05:2025 - Injection"])
        owasp.normalize([f], "url")
        self.assertEqual(f.owasp, ["A05:2025 Injection"])
        g = F("code.x", cwe=["CWE-502"])
        owasp.normalize([g], "codebase")
        self.assertEqual(g.owasp, ["A08:2025 Software or Data Integrity Failures"])
        v = F("dep.x", cve="CVE-2020-1")
        owasp.normalize([v], "codebase")
        self.assertIn("A03:2025 Software Supply Chain Failures", v.owasp)

    def test_api_labels(self):
        f = F("api.bola", cwe=["CWE-639"])
        owasp.normalize([f], "url")
        self.assertIn("API1:2023 Broken Object Level Authorization", f.owasp)
        self.assertIn("A01:2025 Broken Access Control", f.owasp)

    def test_mobile_labels(self):
        rows = {"mobile.cleartext": "M5", "mobile.debuggable": "M7", "mobile.allow-backup": "M8", "android-dyn.secret-in-storage": "M9",
                "ios-dyn.url-scheme-crash": "M4", "secret.aws": "M1"}
        for rule, cid in rows.items():
            f = F(rule)
            owasp.normalize([f], "mobile")
            self.assertTrue(any(o.startswith(f"{cid}:2024 ") for o in f.owasp), (rule, f.owasp))
        weak = F("mobile.crypto", cwe=["CWE-327"])
        owasp.normalize([weak], "mobile")
        self.assertEqual(weak.owasp, ["M10:2024 Insufficient Cryptography"])

    def test_cloud_findings_untouched(self):
        f = F("cloud.k8s.privileged", owasp_=["A02:2025 Security Misconfiguration"])
        owasp.normalize([f], "cloud")
        self.assertEqual(f.owasp, ["A02:2025 Security Misconfiguration"])


class CoverageTest(unittest.TestCase):
    def test_statuses(self):
        r = result("https://shop.example", [F("web.xss", cwe=["CWE-79"])], ["builtin-web", "builtin-auth"])
        (web,) = owasp.coverage(r)
        st = {c["id"]: c["status"] for c in web["categories"]}
        self.assertEqual(st["A05"], "issues")
        self.assertEqual(st["A04"], "checked")
        self.assertEqual(st["A06"], "manual")
        self.assertEqual(st["A09"], "manual")
        self.assertEqual(st["A10"], "not-checked")
        a10 = next(c for c in web["categories"] if c["id"] == "A10")
        self.assertTrue(a10["advice"])

    def test_level_matters(self):
        safe = result("https://shop.example", [], ["zap"], Level.SAFE)
        active = result("https://shop.example", [], ["zap"], Level.ACTIVE)
        get = lambda r: {c["id"]: c["status"] for c in owasp.coverage(r)[0]["categories"]}["A05"]
        self.assertEqual(get(safe), "not-checked")
        self.assertEqual(get(active), "checked")

    def test_which_lists(self):
        self.assertEqual([l["key"] for l in owasp.coverage(result("https://a.example", [], ["builtin-apitest"]))], ["web", "api"])
        self.assertEqual([l["key"] for l in owasp.coverage(result("https://a.example", [], ["builtin-web"]))], ["web"])
        apk = os.path.join(tempfile.mkdtemp(), "a.apk")
        fixtures.build_apk(apk)
        self.assertEqual([l["key"] for l in owasp.coverage(result(apk, [], ["builtin-mobile"]))], ["mobile"])
        self.assertEqual(owasp.coverage(result("k8s://", [], ["builtin-cloud"])), [])

    def test_reports(self):
        r = result("https://shop.example", [F("web.xss", cwe=["CWE-79"])], ["builtin-web"])
        self.assertEqual(to_json(r)["owasp"][0]["title"], "OWASP Top 10:2025")
        self.assertIn("OWASP Top 10:2025", to_markdown(r))
        self.assertIn("A05:2025", to_html(r))


class HelpersTest(unittest.TestCase):
    def test_error_kind(self):
        self.assertEqual(error_kind("Traceback (most recent call last):\n  File")[0], "trace")
        self.assertEqual(error_kind("<h1>Werkzeug Debugger</h1>")[0], "debug")
        self.assertEqual(error_kind("ORA-00933: SQL command not properly ended")[0], "db")
        self.assertIsNone(error_kind("<p>Something went wrong, please try again.</p>"))

    def test_serialized(self):
        self.assertEqual(serialized_kind("rO0ABXNyABFqYXZh"), "a Java serialized object")
        self.assertEqual(serialized_kind('O:4:"User":1:{s:4:"name";}'), "a PHP serialized object")
        self.assertEqual(serialized_kind("gASVCgAAAAAAAACMBnBpY2tsZZQu"), "a Python pickle")
        self.assertIsNone(serialized_kind("eyJhbGciOiJIUzI1NiJ9"))
        self.assertIsNone(serialized_kind("3f9a1c0e7b2d4a6f"))

    def test_with_param(self):
        self.assertEqual(with_param("https://a.example/go?next=/x&y=1", "next", "https://b.invalid/"),
                         "https://a.example/go?next=https%3A%2F%2Fb.invalid%2F&y=1")


class ShopTest(unittest.TestCase):
    """The demo shop has one planted bug for each new check."""

    @classmethod
    def setUpClass(cls):
        app = fixtures.VulnerableApp()
        fixtures.VulnerableApp.set_password_env()
        os.environ["SECAGENT_FIXTURE_PW_BOB"] = fixtures.USERS["bob@example.com"]
        cls.seen = []
        app.srv.RequestHandlerClass.log_message = lambda h, *a: cls.seen.append((h.command, h.path))
        w = tempfile.mkdtemp()
        with open(f"{w}/auth.toml", "w") as fh:
            fh.write(app.auth_toml())
        with open(f"{w}/scope.toml", "w") as fh:
            fh.write('[[target]]\nhost = "127.0.0.1"\nmax_level = "active"\n')
        try:
            cls.res = run_scan(app.url + "/", ScanOptions(level=Level.SAFE, confirmed=True, scope_file=f"{w}/scope.toml",
                                                         auth_file=f"{w}/auth.toml", api_spec=app.url + "/openapi.json",
                                                         only={"builtin-owasp", "builtin-apitest", "builtin-web"}), log=lambda m: None)
        finally:
            app.stop()
        cls.rules = {f.rule_id for f in cls.res.findings}

    def test_every_planted_bug(self):
        for r in ("web.open-redirect", "web.error-details", "web.db-error", "web.serialized-cookie", "api.user-enumeration",
                  "api.old-version", "api.bfla"):
            self.assertIn(r, self.rules)

    def test_owasp_labels_and_coverage(self):
        bfla = next(f for f in self.res.findings if f.rule_id == "api.bfla")
        self.assertIn("API5:2023 Broken Function Level Authorization", bfla.owasp)
        cov = {l["key"]: {c["id"]: c["status"] for c in l["categories"]} for l in owasp.coverage(self.res)}
        for cid in ("A01", "A05", "A07", "A08", "A10"):
            self.assertEqual(cov["web"][cid], "issues", cid)
        for cid in ("API1", "API5", "API9"):
            self.assertEqual(cov["api"][cid], "issues", cid)
        self.assertEqual(cov["web"]["A09"], "manual")

    def test_reads_only(self):
        posts = [p for m, p in self.seen if m == "POST"]
        self.assertTrue(set(p.split("?")[0] for p in posts) <= {"/login", "/graphql", "/api/token"}, posts)
        self.assertFalse([p for m, p in self.seen if "logout" in p])
        # the open-redirect probe is never followed off-site (the test server would have logged nothing for it anyway)
        self.assertTrue(any("secagent-redirect-check.invalid" in p for _, p in self.seen))

    def test_wrong_logins_are_few(self):
        wrong = [p for m, p in self.seen if m == "POST" and p.startswith("/login")]
        self.assertLessEqual(len(wrong), 6)          # 2 real logins + 3 comparison attempts (+ crawl re-login margin)


class WebTest(unittest.TestCase):
    def test_findings_endpoint_returns_owasp(self):
        from unittest import mock
        from fastapi.testclient import TestClient
        from secagent.web.app import create_app
        H = {"X-Requested-With": "secagent"}
        d = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": "correct horse battery"}):
            app = create_app(d, 1, run_scheduler=False)
            c = TestClient(app)
            c.post("/api/login", json={"password": "correct horse battery"}, headers=H)
            sid = "abcdef123456"
            sd = app.state.store.dir / "scans" / sid
            sd.mkdir(parents=True)
            r = result("https://shop.example", [F("web.xss", cwe=["CWE-79"])], ["builtin-web"])
            (sd / "report.json").write_text(json.dumps(to_json(r), default=str))
            j = c.get(f"/api/scans/{sid}/findings", headers=H).json()
        self.assertEqual(j["owasp"][0]["key"], "web")


if __name__ == "__main__":
    unittest.main()
