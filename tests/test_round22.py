"""Round 22: code & dependency scanners (Bandit, detect-secrets, pip-audit, gosec)."""
from __future__ import annotations

import os
import tempfile
import unittest

from secagent.engines import ScanContext, by_name, recon
from secagent.engines.base import EngineSkipped
from secagent.engines.codetools import (Bandit, DetectSecrets, Gosec, PipAudit, parse_bandit, parse_detect_secrets,
                                        parse_gosec, parse_pip_audit)
from secagent.models import Level
from secagent.target import detect


class ParseTest(unittest.TestCase):
    def test_bandit(self):
        data = {"results": [
            {"test_id": "B602", "issue_severity": "HIGH", "issue_confidence": "HIGH", "issue_text": "subprocess with shell=True",
             "filename": "a.py", "line_number": 3, "issue_cwe": {"id": 78}, "code": "run(x)", "more_info": "http://x"},
            {"test_id": "B105", "issue_severity": "LOW", "issue_confidence": "MEDIUM", "issue_text": "hardcoded password",
             "filename": "a.py", "line_number": 2, "issue_cwe": {"id": 259}}]}
        got = {f.rule_id: f for f in parse_bandit(data, ".")}
        self.assertEqual(got["bandit.B602"].severity.label, "high")
        self.assertEqual(got["bandit.B602"].cwe, ["CWE-78"])
        self.assertEqual(got["bandit.B602"].location, "a.py:3")
        self.assertEqual(got["bandit.B105"].severity.label, "low")

    def test_detect_secrets(self):
        data = {"results": {"cfg.py": [{"type": "AWS Access Key", "line_number": 7}], "b.py": [{"type": "Secret Keyword", "line_number": 1}]}}
        got = parse_detect_secrets(data)
        self.assertEqual(len(got), 2)
        self.assertTrue(all(f.severity.label == "high" and f.cwe == ["CWE-798"] for f in got))
        self.assertIn("AWS Access Key", got[0].title)

    def test_pip_audit(self):
        data = {"dependencies": [
            {"name": "jinja2", "version": "2.10", "vulns": [{"id": "PYSEC-2021-66", "fix_versions": ["2.11.3"],
                                                            "description": "ReDoS", "aliases": ["CVE-2021-28091"]}]},
            {"name": "safe", "version": "1.0", "vulns": []}]}
        got = parse_pip_audit(data, ".")
        self.assertEqual(len(got), 1)
        self.assertIn("jinja2", got[0].title)
        self.assertIn("2.11.3", got[0].fix)
        self.assertEqual(got[0].references, ["CVE-2021-28091"])

    def test_gosec(self):
        data = {"Issues": [{"rule_id": "G204", "severity": "MEDIUM", "confidence": "HIGH", "cwe": {"id": "78"},
                            "details": "Subprocess with tainted input", "file": "main.go", "line": "9", "code": "exec.Command"}]}
        got = parse_gosec(data, ".")
        self.assertEqual(got[0].severity.label, "medium")
        self.assertEqual(got[0].cwe, ["CWE-78"])
        self.assertEqual(got[0].location, "main.go:9")

    def test_registered_passive_codebase(self):
        for n in ("bandit", "detect-secrets", "pip-audit", "gosec"):
            e = by_name()[n]
            self.assertEqual(e.min_level, Level.PASSIVE)
            self.assertEqual(e.kinds, ("codebase",))

    def test_skip_no_matching_files(self):
        d = tempfile.mkdtemp()
        open(os.path.join(d, "readme.txt"), "w").write("hello")
        ctx = ScanContext(target=detect(d, "codebase"), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                          options={}, use_docker=False)
        with self.assertRaises(EngineSkipped):
            Bandit().run(ctx)          # no .py
        with self.assertRaises(EngineSkipped):
            Gosec().run(ctx)           # no .go
        with self.assertRaises(EngineSkipped):
            PipAudit().run(ctx)        # no requirements/pyproject


def _tools_present(*names):
    return all(recon.available(n, n, False) for n in names)


@unittest.skipUnless(_tools_present("bandit", "detect-secrets"), "needs bandit + detect-secrets installed")
class LiveCodeTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        open(os.path.join(self.d, "app.py"), "w").write(
            "import subprocess, hashlib\nPASSWORD = 'hunter2'\n"
            "def run(c): subprocess.call(c, shell=True)\n"
            "def digest(x): return hashlib.md5(x).hexdigest()\n")
        open(os.path.join(self.d, "requirements.txt"), "w").write("jinja2==2.10\n")
        self.ctx = ScanContext(target=detect(self.d, "codebase"), level=Level.PASSIVE, workdir=tempfile.mkdtemp(),
                               log=lambda m: None, options={}, use_docker=False, offline=False)

    def test_bandit_finds_shell_and_md5(self):
        ids = {f.rule_id for f in Bandit().run(self.ctx)}
        self.assertIn("bandit.B602", ids)   # shell=True
        self.assertIn("bandit.B324", ids)   # md5

    def test_detect_secrets_finds_password(self):
        out = DetectSecrets().run(self.ctx)
        self.assertTrue(out, "detect-secrets should flag the hardcoded PASSWORD")
        self.assertTrue(all(f.cwe == ["CWE-798"] for f in out))


if __name__ == "__main__":
    unittest.main()
