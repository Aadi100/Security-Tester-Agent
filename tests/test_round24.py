"""Round 24: binary hardening (checksec), YARA rules, and APK static analysis (APKLeaks)."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from secagent.engines import ScanContext, by_name
from secagent.engines.base import EngineSkipped
from secagent.engines.bintools import ApkLeaks, CheckSec, YaraScan, parse_apkleaks, parse_checksec
from secagent.models import Level
from secagent.target import detect


class ParseTest(unittest.TestCase):
    def test_checksec_flags_missing(self):
        data = {"/app/bin": {"relro": "No", "canary": False, "nx": False, "pie": "No"}}
        f = parse_checksec(data)[0]
        self.assertEqual(f.severity.label, "medium")      # NX/canary missing
        self.assertEqual(f.location, "/app/bin")
        for want in ("RELRO", "stack canary", "NX", "PIE"):
            self.assertIn(want, f.title)

    def test_checksec_ignores_hardened(self):
        data = {"/app/safe": {"relro": "Full", "canary": True, "nx": True, "pie": "PIE"}}
        self.assertEqual(parse_checksec(data), [])

    def test_checksec_partial_low(self):
        data = {"/app/x": {"relro": "Partial", "canary": True, "nx": True, "pie": "PIE"}}
        f = parse_checksec(data)[0]
        self.assertEqual(f.severity.label, "low")         # only RELRO/PIE class -> low

    def test_apkleaks(self):
        data = {"package": "com.x.app", "results": [
            {"name": "AWS_API_Key", "matches": ["AKIA...."]},
            {"name": "LinkFinder", "matches": ["https://api.x.com/v1", "https://x.com"]},
            {"name": "Empty", "matches": []}]}
        got = {f.rule_id: f for f in parse_apkleaks(data)}
        self.assertEqual(got["apkleaks.AWS_API_Key"].severity.label, "high")
        self.assertEqual(got["apkleaks.AWS_API_Key"].cwe, ["CWE-798"])
        self.assertEqual(got["apkleaks.LinkFinder"].severity.label, "low")
        self.assertNotIn("apkleaks.Empty", got)

    def test_registration(self):
        self.assertEqual(by_name()["checksec"].min_level, Level.PASSIVE)
        self.assertIn("codebase", by_name()["checksec"].kinds)
        self.assertEqual(by_name()["yara"].min_level, Level.PASSIVE)
        self.assertEqual(by_name()["apkleaks"].kinds, ("mobile",))

    def test_default_yara_rules_ship(self):
        import secagent
        p = os.path.join(os.path.dirname(secagent.__file__), "data", "yara", "secagent-default.yar")
        self.assertTrue(os.path.exists(p), "default YARA ruleset must ship in the package")


class LiveYaraTest(unittest.TestCase):
    def setUp(self):
        try:
            import yara  # noqa: F401
        except Exception:  # noqa: BLE001
            self.skipTest("yara-python not installed")
        self.d = tempfile.mkdtemp()
        open(os.path.join(self.d, "shell.php"), "w").write("<?php eval($_POST['c']); ?>")
        open(os.path.join(self.d, "id_rsa"), "w").write("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")
        open(os.path.join(self.d, "ok.txt"), "w").write("nothing to see here")

    def test_matches_webshell_and_key(self):
        ctx = ScanContext(target=detect(self.d, "codebase"), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                          options={}, use_docker=False)
        ids = {f.rule_id for f in YaraScan().run(ctx)}
        self.assertIn("yara.php_webshell_eval", ids)
        self.assertIn("yara.hardcoded_private_key", ids)

    def test_custom_rules_option(self):
        rp = os.path.join(self.d, "my.yar")
        open(rp, "w").write('rule findme { strings: $a = "TOPSECRET" condition: $a }')
        open(os.path.join(self.d, "doc.txt"), "w").write("this has TOPSECRET in it")
        ctx = ScanContext(target=detect(self.d, "codebase"), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                          options={"yara_rules": rp}, use_docker=False)
        self.assertIn("yara.findme", {f.rule_id for f in YaraScan().run(ctx)})


class LiveCheckSecTest(unittest.TestCase):
    def setUp(self):
        try:
            import checksec  # noqa: F401
        except Exception:  # noqa: BLE001
            self.skipTest("checksec.py not installed")

    def test_hardened_system_binary(self):
        d = tempfile.mkdtemp()
        src = shutil.which("ls") or "/bin/ls"
        if not os.path.exists(src):
            self.skipTest("no system binary to test")
        shutil.copy(src, os.path.join(d, "ls"))
        ctx = ScanContext(target=detect(d, "codebase"), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                          options={}, use_docker=False)
        out = CheckSec().run(ctx)   # should not crash; /bin/ls is usually fully hardened => 0 findings
        self.assertTrue(all(f.engine == "checksec" for f in out))

    def test_skip_when_no_binaries(self):
        d = tempfile.mkdtemp()
        open(os.path.join(d, "a.txt"), "w").write("text")
        ctx = ScanContext(target=detect(d, "codebase"), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                          options={}, use_docker=False)
        with self.assertRaises(EngineSkipped):
            CheckSec().run(ctx)


if __name__ == "__main__":
    unittest.main()
