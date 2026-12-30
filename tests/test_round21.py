"""Round 21: web-testing tools (wafw00f, Nikto, Wapiti) wired into website scans."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from secagent.engines import ScanContext, by_name
from secagent.engines import recon
from secagent.engines.webtools import Nikto, Wafw00f, Wapiti, parse_nikto, parse_wapiti
from secagent.models import Level
from secagent.target import detect

T = "http://shop.test"


class ParseTest(unittest.TestCase):
    def test_nikto(self):
        data = [{"host": "shop.test", "banner": "nginx", "vulnerabilities": [
            {"id": "1", "method": "GET", "url": "/.env", "msg": ".env file found. May contain credentials."},
            {"id": "2", "method": "GET", "url": "/", "msg": "The X-Content-Type-Options header is not set."},
            {"id": "3", "method": "GET", "url": "/", "msg": "Server may be outdated (Apache 2.2 is old)."}]}]
        got = {f.rule_id: f for f in parse_nikto(data, T)}
        self.assertEqual(got["nikto.1"].severity.label, "high")        # .env = high
        self.assertEqual(got["nikto.1"].location, "http://shop.test/.env")
        self.assertEqual(got["nikto.2"].severity.label, "info")        # a header = info
        self.assertEqual(got["nikto.3"].severity.label, "medium")      # outdated = medium

    def test_wapiti(self):
        rep = {"classifications": {"SQL Injection": {"sol": "Use parameterized queries.", "wstg": ["89"]}},
               "vulnerabilities": {
                   "SQL Injection": [{"path": "/item", "parameter": "id", "level": 4, "info": "SQLi in id", "http_request": "GET /item?id=1'"}],
                   "Cross Site Scripting": [{"path": "/q", "parameter": "s", "info": "XSS in s"}],
                   "HttpOnly Flag cookie": [{"path": "/", "info": "cookie without HttpOnly"}]}}
        got = {f.rule_id: f for f in parse_wapiti(rep, T)}
        sqli = got["wapiti.sql-injection"]
        self.assertEqual(sqli.severity.label, "critical")
        self.assertIn("parameter id", sqli.title)
        self.assertEqual(sqli.cwe, ["CWE-89"])
        self.assertIn("parameterized", sqli.fix)
        self.assertEqual(got["wapiti.cross-site-scripting"].severity.label, "high")
        self.assertEqual(got["wapiti.httponly-flag-cookie"].severity.label, "low")

    def test_registered_and_safe_level(self):
        for n in ("wafw00f", "nikto", "wapiti"):
            self.assertIn(n, by_name())
            self.assertEqual(by_name()[n].min_level, Level.SAFE)       # never at passive level

    def test_skip_when_missing(self):
        ctx = ScanContext(target=detect(T), level=Level.SAFE, workdir=tempfile.mkdtemp(), log=lambda m: None, options={}, use_docker=False)
        with unittest.mock.patch.object(recon, "available", lambda *a, **k: None):
            for E in (Wafw00f, Nikto, Wapiti):
                from secagent.engines.base import EngineSkipped
                with self.assertRaises(EngineSkipped):
                    E().run(ctx)


import unittest.mock  # noqa: E402


def _has_live():
    if os.environ.get("SECAGENT_NO_DOCKER"):
        return False
    try:
        from secagent.fixtures import VulnerableApp  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


@unittest.skipUnless(_has_live(), "needs the test server")
class LiveWebToolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from secagent.fixtures import VulnerableApp
        cls.app = VulnerableApp()

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()

    def ctx(self):
        return ScanContext(target=detect(self.app.url), level=Level.SAFE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                           options={"nikto_seconds": 40, "wapiti_seconds": 40}, use_docker=True, offline=False)

    def test_wafw00f(self):
        if recon.available("wafw00f", "wafw00f", False) is None:
            self.skipTest("wafw00f not installed")
        out = Wafw00f().run(self.ctx())
        self.assertTrue(any(f.rule_id in ("web.no-waf", "web.waf-present") for f in out))

    def test_nikto(self):
        import subprocess
        if subprocess.run(["docker", "image", "inspect", recon._docker_ref("nikto")], capture_output=True).returncode and not shutil.which("nikto"):
            self.skipTest("nikto not installed")
        out = Nikto().run(self.ctx())
        self.assertTrue(out, "Nikto should report at least the server banner / missing headers")
        self.assertTrue(all(f.engine == "nikto" for f in out))

    def test_wapiti(self):
        if recon.available("wapiti", "wapiti", False) is None:
            self.skipTest("wapiti not installed")
        out = Wapiti().run(self.ctx())
        self.assertTrue(all(f.engine == "wapiti" for f in out))


if __name__ == "__main__":
    unittest.main()
