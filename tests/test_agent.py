import datetime as dt
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

TMP_HOME = tempfile.mkdtemp(prefix="sa-home-")
os.environ["SECAGENT_HOME"] = TMP_HOME
os.environ["SECAGENT_NO_DOCKER"] = "1"

from secagent import scope as S  # noqa: E402
from secagent.agent import ScanOptions, run_scan  # noqa: E402
from secagent.brain import Brain  # noqa: E402
from secagent.cli import main  # noqa: E402
from secagent.engines import external as X  # noqa: E402
from secagent.models import Level, Severity  # noqa: E402
from secagent.report.writers import to_sarif  # noqa: E402
from secagent.triage import apply_ignores, clamp_ai_severity, compare_baseline, merge  # noqa: E402
from secagent.versions import check_known_bad  # noqa: E402

from tests.helpers import F, FakeClient, FakeEngine, fake_response, make_codebase, start_server  # noqa: E402


def quiet(*_):
    pass


class ScopeTest(unittest.TestCase):
    def write_scope(self, body):
        p = os.path.join(tempfile.mkdtemp(), "scope.toml")
        Path(p).write_text(body)
        return S.load_scope(Path(p))

    def test_passive_needs_nothing(self):
        self.assertEqual(S.authorize("example.com", Level.PASSIVE, [], False).level, Level.PASSIVE)

    def test_not_in_scope(self):
        with self.assertRaisesRegex(S.AuthorizationError, "not in your scope"):
            S.authorize("example.com", Level.SAFE, [], True)

    def test_needs_confirmation(self):
        sc = self.write_scope('[[target]]\nhost = "*.example.com"\nmax_level = "safe"\n')
        with self.assertRaisesRegex(S.AuthorizationError, "--i-own-this"):
            S.authorize("app.example.com", Level.SAFE, sc, False)
        self.assertEqual(S.authorize("app.example.com", Level.SAFE, sc, True).level, Level.SAFE)
        self.assertEqual(S.authorize("example.com", Level.SAFE, sc, True).level, Level.SAFE)
        with self.assertRaises(S.AuthorizationError):
            S.authorize("notexample.com", Level.SAFE, sc, True)

    def test_level_cap_and_expiry(self):
        sc = self.write_scope('[[target]]\nhost = "a.example.com"\nmax_level = "safe"\n'
                              '[[target]]\nhost = "old.example.com"\nmax_level = "active"\nexpires = "2020-01-01"\n')
        with self.assertRaisesRegex(S.AuthorizationError, "at most 'safe'"):
            S.authorize("a.example.com", Level.ACTIVE, sc, True)
        with self.assertRaisesRegex(S.AuthorizationError, "expired"):
            S.authorize("old.example.com", Level.SAFE, sc, True)

    def test_too_broad(self):
        for host in ("*", "*.com"):
            with self.assertRaisesRegex(S.AuthorizationError, "too broad"):
                self.write_scope(f'[[target]]\nhost = "{host}"\n')

    def test_active_needs_ownership_proof(self):
        sc = self.write_scope('[[target]]\nhost = "shop.example.com"\nmax_level = "active"\n[[target]]\nhost = "localhost"\nmax_level = "active"\n')
        with self.assertRaisesRegex(S.AuthorizationError, "secagent-verify="):
            S.authorize("shop.example.com", Level.ACTIVE, sc, True)
        self.assertEqual(S.authorize("localhost", Level.ACTIVE, sc, True).level, Level.ACTIVE)
        tok = S.token_for("shop.example.com")
        ok, how = S.check_ownership("shop.example.com", http_get=lambda u: (200, f"secagent-verify={tok}"))
        self.assertTrue(ok)
        S.record_verified("shop.example.com", how)
        self.assertEqual(S.authorize("shop.example.com", Level.ACTIVE, sc, True).level, Level.ACTIVE)
        ok, _ = S.check_ownership("other.example.com", http_get=lambda u: (200, "secagent-verify=wrong"))
        self.assertFalse(ok)


class ParserTest(unittest.TestCase):
    def test_semgrep(self):
        data = {"results": [{"check_id": "python.lang.security.audit.subprocess-shell-true", "path": "/src/app.py", "start": {"line": 4},
                             "extra": {"message": "shell=True is dangerous", "severity": "ERROR", "lines": "subprocess.run(x, shell=True)",
                                       "metadata": {"cwe": ["CWE-78: OS Command Injection"], "owasp": ["A03:2021 - Injection"], "confidence": "HIGH"}}}]}
        f = X.parse_semgrep(data, "/src")[0]
        self.assertEqual((f.location, f.severity, f.cwe, f.confidence), ("app.py:4", Severity.HIGH, ["CWE-78"], "high"))

    def test_gitleaks(self):
        f = X.parse_gitleaks([{"RuleID": "aws-access-token", "Description": "AWS", "File": "/src/a.py", "StartLine": 3,
                               "Match": "AKIAREDACTED", "Commit": "abcdef1234567"}], "/src")[0]
        self.assertEqual(f.location, "a.py:3")
        self.assertIn("git history", f.description)
        self.assertIn("secret", f.tags)

    def test_trivy(self):
        data = {"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{"VulnerabilityID": "CVE-2023-32681", "PkgName": "requests",
                 "InstalledVersion": "2.19.0", "FixedVersion": "2.31.0", "Severity": "MEDIUM", "Title": "leak"}],
                 "Misconfigurations": [{"ID": "DS002", "Title": "root user", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 1}}],
                 "Secrets": [{"RuleID": "aws", "Title": "AWS", "Severity": "CRITICAL", "StartLine": 2, "Match": "AKIA****"}]}]}
        fs = X.parse_trivy(data, None)
        self.assertEqual([f.rule_id for f in fs], ["dep.CVE-2023-32681", "iac.trivy.DS002", "secret.trivy.aws"])
        self.assertEqual(fs[0].fixed_version, "2.31.0")

    def test_grype_and_merge_with_trivy(self):
        g = X.parse_grype({"matches": [{"vulnerability": {"id": "GHSA-j8r2-6x86-q33q", "severity": "Medium", "fix": {"versions": ["2.31.0"]}},
                                        "relatedVulnerabilities": [{"id": "CVE-2023-32681"}],
                                        "artifact": {"name": "requests", "version": "2.19.0", "type": "python", "locations": [{"path": "/requirements.txt"}]}}]}, None)
        t = X.parse_trivy({"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{"VulnerabilityID": "CVE-2023-32681", "PkgName": "requests",
                           "InstalledVersion": "2.19.0", "FixedVersion": "2.31.0", "Severity": "HIGH"}]}]}, None)
        m = merge(g + t)
        self.assertEqual(len(m), 1)
        self.assertEqual(sorted(m[0].engines), ["grype", "trivy"])
        self.assertEqual((m[0].severity, m[0].confidence), (Severity.HIGH, "high"))

    def test_osv_checkov_nuclei_zap_testssl_nmap_mobsf(self):
        osv = X.parse_osv_scanner({"results": [{"source": {"path": "/r/package-lock.json"}, "packages": [{"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                                   "vulnerabilities": [{"id": "GHSA-1", "aliases": ["CVE-2021-23337"], "database_specific": {"severity": "HIGH"}}]}]}]}, "/r")
        self.assertEqual((osv[0].cve, osv[0].location), ("CVE-2021-23337", "package-lock.json"))
        ck = X.parse_checkov([{"results": {"failed_checks": [{"check_id": "CKV_AWS_20", "check_name": "S3 public", "file_path": "/main.tf",
                                                              "file_line_range": [3, 9], "guideline": "https://docs/x"}]}}], None)
        self.assertEqual(ck[0].location, "main.tf:3")
        nu = X.parse_nuclei('{"template-id":"git-config","info":{"name":"Git Config Exposure","severity":"medium","classification":{"cwe-id":["cwe-200"]}},'
                            '"matched-at":"https://x/.git/config"}\nnot json\n')
        self.assertEqual((len(nu), nu[0].cwe, nu[0].severity), (1, ["CWE-200"], Severity.MEDIUM))
        zp = X.parse_zap({"site": [{"@name": "https://x", "alerts": [{"pluginid": "10038", "alert": "CSP Header Not Set", "riskcode": "2",
                          "confidence": "3", "desc": "<p>no csp</p>", "solution": "<p>add</p>", "cweid": "693", "instances": [{"uri": "https://x/"}]}]}]})
        self.assertEqual((zp[0].severity, zp[0].cwe, zp[0].description), (Severity.MEDIUM, ["CWE-693"], "no csp"))
        ts = X.parse_testssl([{"id": "TLS1", "severity": "LOW", "finding": "offered"}, {"id": "cert", "severity": "OK"}], "x")
        self.assertEqual(len(ts), 1)
        nm = X.parse_nmap('<nmaprun><host><address addr="1.2.3.4"/><ports><port portid="6379"><state state="open"/><service name="redis"/></port>'
                          '<port portid="443"><state state="open"/></port></ports></host></nmaprun>')
        self.assertEqual((len(nm), nm[0].severity), (1, Severity.HIGH))
        mb = X.parse_mobsf({"manifest_analysis": {"manifest_findings": [{"rule": "debuggable", "title": "Debug on", "severity": "high"}]},
                            "code_analysis": {"findings": {"android_logging": {"metadata": {"description": "logs", "severity": "info", "cwe": "CWE-532"},
                                                                                "files": {"a/B.java": "10,20"}}}},
                            "network_security": {"network_findings": [{"scope": ["*"], "severity": "secure", "description": "ok"}]}})
        self.assertEqual([f.severity for f in mb], [Severity.HIGH, Severity.INFO])
        self.assertEqual(mb[1].location, "a/B.java:10")


class TriageTest(unittest.TestCase):
    def test_clamp(self):
        self.assertEqual(clamp_ai_severity(Severity.CRITICAL, Severity.INFO), Severity.HIGH)
        self.assertEqual(clamp_ai_severity(Severity.LOW, Severity.CRITICAL), Severity.CRITICAL)

    def test_ignores_and_inline(self):
        root = make_codebase()
        fs = [F(rule_id="code.py-eval", location="app.py:10"), F(rule_id="code.py-pickle", location="app.py:6"),
              F(rule_id="iac.docker-root", location="Dockerfile")]
        Path(root, ".secagentignore").write_text("iac.docker-*\n")
        kept, n = apply_ignores(fs, root, None)
        self.assertEqual([f.rule_id for f in kept], ["code.py-pickle"])
        self.assertEqual(n, 2)
        shutil.rmtree(root)

    def test_baseline(self):
        old = [F(rule_id="a", location="x.py:1")]
        p = os.path.join(tempfile.mkdtemp(), "old.json")
        Path(p).write_text(json.dumps({"findings": [f.to_dict() for f in old]}))
        new, fixed = compare_baseline([F(rule_id="b", location="y.py:2")], p)
        self.assertEqual((len(new), fixed), (1, 1))

    def test_known_bad_trivy(self):
        self.assertTrue(check_known_bad("trivy", "Version: 0.69.4"))
        self.assertIsNone(check_known_bad("trivy", "Version: 0.77.0"))


class BrainTest(unittest.TestCase):
    def test_ai_plan_is_constrained(self):
        from secagent.brain import eligible
        from secagent.engines.base import ScanContext
        from secagent.target import detect
        root = make_codebase()
        t = detect(root)
        engines = [FakeEngine("builtin-code"), FakeEngine("semgrep", weight=3), FakeEngine("trivy", weight=3)]
        engines[1].builtin = engines[2].builtin = False
        engines[1].available = engines[2].available = lambda ctx=None: (True, "local")
        ctx = ScanContext(t, Level.PASSIVE, tempfile.mkdtemp(), log=quiet)
        client = FakeClient([fake_response({"engines": [{"name": "semgrep", "reason": "code"}, {"name": "not-allowed", "reason": "x"}], "focus": ["auth"]})])
        plan = Brain(use_ai=True, client=client, log=quiet).plan(t, Level.PASSIVE, eligible(engines, t, Level.PASSIVE, ctx), "standard")
        self.assertEqual(plan.engines, ["builtin-code", "semgrep"], "built-in engine is always kept")
        self.assertEqual(plan.focus, ["auth"])
        call = client.calls[0]
        self.assertIn('"enum": ["builtin-code", "semgrep", "trivy"]', call["messages"][1]["content"], "schema lists only allowed engines")
        self.assertNotIn("not-allowed", plan.engines, "an engine outside the allow-list is dropped")
        shutil.rmtree(root)

    def test_triage_updates_and_resists_injection(self):
        fs = [F(rule_id="secret.aws", title="AWS key", severity=Severity.CRITICAL, location="a.py:1", evidence="AKIAIOSFODNN7EXAMPLQ"),
              F(rule_id="code.x", title="x", severity=Severity.LOW, location="b.py:2")]
        reply = {"items": [{"id": 0, "verdict": "likely_false_positive", "severity": "info", "explanation": "e", "fix": "f", "patch": ""},
                           {"id": 1, "verdict": "true_positive", "severity": "high", "explanation": "bad", "fix": "do x",
                            "patch": "--- a/b.py\n+++ b/b.py\n@@ -2 +2 @@\n-x\n+y\n"},
                           {"id": 99, "verdict": "true_positive", "severity": "high", "explanation": "", "fix": "", "patch": ""}]}
        client = FakeClient([fake_response(reply)])
        Brain(use_ai=True, client=client, log=quiet).triage(fs, None, [])
        self.assertEqual(fs[0].severity, Severity.HIGH, "AI can lower by one level at most")
        self.assertEqual((fs[1].severity, fs[1].fix, fs[1].verdict), (Severity.HIGH, "do x", "true_positive"))
        self.assertTrue(fs[1].patch.startswith("---"))
        sent = client.calls[0]["messages"][1]["content"]
        self.assertNotIn("AKIAIOSFODNN7EXAMPLQ", sent, "secrets are redacted before leaving the machine")

    def test_declined_batch_is_reported_not_used(self):
        fs = [F(rule_id="code.x", title="x", severity=Severity.HIGH, location="b.py:2", description="orig")]
        b = Brain(use_ai=True, client=FakeClient([fake_response({}, "content_filter")]), log=quiet)
        b.triage(fs, None, [])
        self.assertEqual(fs[0].description, "orig")
        self.assertIn("declined", b.ai_error)

    def test_no_ai_without_key(self):
        b = Brain(use_ai=False)
        self.assertFalse(b.ai)
        with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": ""}):
            b = Brain(use_ai=True)
        self.assertFalse(b.ai)
        self.assertIn("DEEPSEEK_API_KEY", b.ai_error)

    def test_bad_replies_and_errors_say_why(self):
        from secagent.brain import AIError
        schema = {"required": ["items"]}
        for reply, want in [(fake_response("not json"), "format"), (fake_response({"other": 1}), "format"),
                            (fake_response({"items": []}, "length"), "cut off"), (AIError("rate", "DeepSeek rate limit reached"), "rate limit")]:
            b = Brain(use_ai=True, client=FakeClient([reply]), log=quiet)
            self.assertIsNone(b._ask("p", schema))
            self.assertIn(want, b.ai_error)
        b = Brain(use_ai=True, client=FakeClient([AIError("auth", "bad key")]), log=quiet)
        b._ask("p", schema)
        self.assertFalse(b.ai, "a bad key switches AI off for the rest of the scan")


class AgentTest(unittest.TestCase):
    def test_end_to_end_codebase_with_failures_and_followup(self):
        root = make_codebase()
        os.makedirs(os.path.join(root, ".git"))
        from secagent.engines.builtin_code import BuiltinCode
        broken = FakeEngine("trivy", error=RuntimeError("boom"))
        gitleaks = FakeEngine("gitleaks", findings=[dict(rule_id="secret.gitleaks.aws", title="old key", severity=Severity.HIGH, engine="gitleaks",
                                                         location="old.py:1", tags=["secret"])])
        engines = [BuiltinCode(), broken, gitleaks]
        res = run_scan(root, ScanOptions(skip={"gitleaks"} - {"gitleaks"}, only=set()), log=quiet, engines=engines,
                       brain=Brain(use_ai=False))
        statuses = {r.engine: r.status for r in res.runs}
        self.assertEqual(statuses["trivy"], "error")
        self.assertEqual(statuses["builtin-code"], "ok")
        self.assertTrue(any(f.rule_id == "code.py-pickle" for f in res.findings))
        self.assertFalse(any(f.location == "app.py:10" for f in res.findings), "inline secagent:ignore honoured")
        self.assertLess(res.score(), 50)
        self.assertTrue(res.summary)
        sarif = to_sarif(res)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(all("partialFingerprints" in r for r in sarif["runs"][0]["results"]))
        shutil.rmtree(root, ignore_errors=True)

    def test_selected_engine_that_fails_gives_error_and_no_grade(self):
        root = make_codebase()
        from secagent.engines.builtin_code import BuiltinCode
        for picked in (FakeEngine("trivy", error=RuntimeError("boom")), FakeEngine("trivy")):
            engines = [BuiltinCode(), picked]
            if picked._err is None:
                picked.available = lambda ctx=None: (False, "not installed; run secagent setup")
            res = run_scan(root, ScanOptions(only={"builtin-code", "trivy"}), log=quiet, engines=engines, brain=Brain(use_ai=False))
            self.assertEqual(res.grade(), "?", "no grade when a selected engine failed")
            self.assertIn("trivy", res.incomplete)
            self.assertTrue(res.summary.startswith("Could not scan"))
        ok = run_scan(root, ScanOptions(only={"builtin-code"}), log=quiet, engines=[BuiltinCode()], brain=Brain(use_ai=False))
        self.assertNotEqual(ok.grade(), "?")
        notpicked = run_scan(root, ScanOptions(), log=quiet, engines=[BuiltinCode(), FakeEngine("trivy", error=RuntimeError("boom"))],
                             brain=Brain(use_ai=False))
        self.assertNotEqual(notpicked.grade(), "?", "an engine nobody selected can still fail without blocking the scan")
        shutil.rmtree(root, ignore_errors=True)

    def test_followup_runs_gitleaks_when_secrets_found(self):
        root = make_codebase()
        os.makedirs(os.path.join(root, ".git"))
        from secagent.engines.builtin_code import BuiltinCode
        gl = FakeEngine("gitleaks")
        res = run_scan(root, ScanOptions(profile="quick"), log=quiet, engines=[BuiltinCode(), gl], brain=Brain())
        self.assertEqual(gl.calls, 1)
        shutil.rmtree(root, ignore_errors=True)

    def test_web_scan_requires_scope_above_passive(self):
        srv, url = start_server()
        try:
            with self.assertRaises(S.AuthorizationError):
                run_scan(url, ScanOptions(level=Level.SAFE, confirmed=True, scope_file=None), log=quiet)
            res = run_scan(url, ScanOptions(level=Level.PASSIVE), log=quiet)
            self.assertEqual(res.level, Level.PASSIVE)
            self.assertTrue(any(f.rule_id == "web.no-https" for f in res.findings))
        finally:
            srv.shutdown()


class CliTest(unittest.TestCase):
    def setUp(self):
        # run from a clean scratch folder so no stray secagent-scope.toml is picked up
        self._old = os.getcwd() if os.path.exists(".") else "/"
        os.chdir(tempfile.mkdtemp(prefix="sa-cwd-"))

    def tearDown(self):
        os.chdir(self._old if os.path.isdir(self._old) else tempfile.gettempdir())

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_scan_codebase_exit_codes_and_reports(self):
        root = make_codebase()
        out = tempfile.mkdtemp()
        code, stdout, _ = self.run_cli("scan", root, "--out", out, "--offline", "--quiet", "--only", "builtin-code,builtin-deps")
        self.assertEqual(code, 1)
        for f in ("report.json", "report.sarif", "report.html", "report.md"):
            self.assertTrue(os.path.exists(os.path.join(out, f)))
        data = json.load(open(os.path.join(out, "report.json")))
        self.assertGreater(data["counts"]["high"], 0)
        html = open(os.path.join(out, "report.html")).read()
        self.assertNotIn("AKIAIOSFODNN7EXAMPLQ", html)
        code, _, _ = self.run_cli("scan", root, "--out", out, "--offline", "--quiet", "--fail-on", "never", "--only", "builtin-code")
        self.assertEqual(code, 0)
        base = os.path.join(out, "report.json")
        code, _, _ = self.run_cli("scan", root, "--out", tempfile.mkdtemp(), "--offline", "--quiet", "--only", "builtin-code",
                                  "--baseline", base)
        self.assertEqual(code, 0, "unchanged code against its own baseline must not fail the build")
        with open(os.path.join(root, "new.py"), "w") as fh:
            fh.write("import os\nos.system(cmd)\npickle.loads(x)\n")
        code, _, _ = self.run_cli("scan", root, "--out", tempfile.mkdtemp(), "--offline", "--quiet", "--only", "builtin-code",
                                  "--baseline", base)
        self.assertEqual(code, 1, "a new high finding fails the build")
        shutil.rmtree(root, ignore_errors=True)

    def test_unauthorized_exit_code(self):
        code, _, err = self.run_cli("scan", "https://example.com", "--level", "active", "--i-own-this", "--quiet")
        self.assertEqual(code, 3, err)

    def test_plan_and_engines(self):
        code, out, _ = self.run_cli("plan", "https://example.com", "--level", "safe")
        self.assertEqual(code, 0)
        self.assertIn("passive plan", out)
        self.assertIn("builtin-web", out)
        code, out, _ = self.run_cli("engines")
        self.assertIn("builtin-mobile", out)

    def test_scope_and_verify(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.toml")
        self.assertEqual(self.run_cli("scope", "init", "--path", p)[0], 0)
        self.assertTrue(S.load_scope(Path(p)))
        code, out, _ = self.run_cli("verify", "init", "https://my.example.com/path")
        self.assertIn("my.example.com", out)
        self.assertIn("secagent-verify=", out)

    def test_module_entrypoint(self):
        r = subprocess.run([sys.executable, "-m", "secagent", "--version"], capture_output=True, text=True,
                           cwd=os.path.dirname(os.path.dirname(__file__)))
        self.assertIn("secagent", r.stdout)


if __name__ == "__main__":
    unittest.main()


class FingerprintTest(unittest.TestCase):
    def test_distinct_checks_on_same_url_stay_separate(self):
        a = F(rule_id="web.csp-missing", location="https://x/", cwe=["CWE-1021"])
        b = F(rule_id="web.clickjacking", location="https://x/", cwe=["CWE-1021"])
        self.assertEqual(len(merge([a, b])), 2)

    def test_same_line_same_cwe_merges_across_engines(self):
        a = F(rule_id="code.py-sql-format", location="app.py:8", cwe=["CWE-89"], engine="builtin-code")
        b = F(rule_id="sast.secagent.python.request-to-sql", location="app.py:8", cwe=["CWE-89"], engine="semgrep")
        self.assertEqual(len(merge([a, b])), 1)
