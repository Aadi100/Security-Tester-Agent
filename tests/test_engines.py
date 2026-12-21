import json
import os
import shutil
import tempfile
import unittest
import zipfile

from secagent.engines.base import ScanContext, docker_argv
from secagent.engines.builtin_binary import BuiltinBinary, analyze, analyze_elf, analyze_pe, read_asar
from secagent.engines.builtin_code import BuiltinCode, entropy
from secagent.engines.builtin_deps import BuiltinDeps, find_packages
from secagent.engines.builtin_mobile import BuiltinMobile
from secagent.engines.builtin_web import BuiltinWeb
from secagent.engines import axml
from secagent.models import Level, Severity, Target
from secagent.target import detect, prepare, safe_extract

from tests.helpers import build_apk, build_asar, build_ipa, make_codebase, pe_bytes, start_server, macho_bytes


def ctx_for(target, level=Level.PASSIVE, **kw):
    return ScanContext(target=target, level=level, workdir=tempfile.mkdtemp(), log=lambda *_: None, **kw)


def rules(findings):
    return {f.rule_id for f in findings}


class CodeEngineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = make_codebase()
        cls.findings = BuiltinCode().run(ctx_for(detect(cls.root)))
        cls.ids = rules(cls.findings)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_python_rules(self):
        for r in ("code.py-shell-true", "code.py-sql-format", "code.py-pickle", "code.py-yaml-load", "code.py-verify-false"):
            self.assertIn(r, self.ids)

    def test_safe_yaml_not_flagged(self):
        yaml_lines = [f.line for f in self.findings if f.rule_id == "code.py-yaml-load"]
        self.assertEqual(yaml_lines, [7])

    def test_js_rules(self):
        for r in ("code.js-innerhtml", "code.js-child-exec", "code.js-sql-template", "code.js-tls-off", "code.js-jwt-none"):
            self.assertIn(r, self.ids)

    def test_secrets_and_redaction(self):
        aws = [f for f in self.findings if f.rule_id == "secret.aws-access-key"]
        self.assertEqual(len(aws), 1, "node_modules must be skipped")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLQ", aws[0].evidence)
        self.assertEqual(aws[0].location, "app.py:2")

    def test_placeholder_not_secret_but_real_one_is(self):
        generic = [f for f in self.findings if f.rule_id == "secret.generic" and f.file == "config.py"]
        self.assertEqual([f.line for f in generic], [2])

    def test_test_folder_secrets_downgraded(self):
        t = [f for f in self.findings if f.file == "tests/fixture.py"]
        self.assertTrue(t and all(f.severity <= Severity.LOW for f in t))

    def test_iac_and_ci(self):
        for r in ("iac.docker-root", "iac.docker-unpinned", "iac.docker-curl-sh", "iac.docker-env-secret", "iac.gha-script-injection",
                  "iac.gha-unpinned-action", "iac.gha-prt-checkout", "iac.gha-write-all", "iac.tf-admin-port-open", "iac.tf-s3-public"):
            self.assertIn(r, self.ids)
        pinned = [f for f in self.findings if f.rule_id == "iac.gha-unpinned-action"]
        self.assertEqual(len(pinned), 1, "SHA-pinned and actions/* must not be flagged")

    def test_entropy(self):
        self.assertLess(entropy("aaaaaaaa"), 1)
        self.assertGreater(entropy("Zq8vX2mL9pR4tY7uW1"), 3.5)


class DepsTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        w = lambda p, c: open(os.path.join(self.d, p), "w").write(c)
        w("requirements.txt", "Django==2.2.0\nrequests>=2\n")
        w("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"},
              "node_modules/lodash": {"version": "4.17.15"}, "node_modules/@babel/core": {"version": "7.1.0"}}}))
        w("go.mod", "module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n)\n")
        w("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (5.2.0)\n      actionpack (= 5.2.0)\n\nPLATFORMS\n")
        w("Cargo.lock", '[[package]]\nname = "hyper"\nversion = "0.14.1"\n')
        w("yarn.lock", '"@scope/pkg@^1.0.0":\n  version "1.2.3"\n\nminimist@^1.2.0:\n  version "1.2.5"\n')

    def test_parsers(self):
        got = {(p.ecosystem, p.name, p.version) for p in find_packages(self.d)}
        for want in [("PyPI", "Django", "2.2.0"), ("npm", "lodash", "4.17.15"), ("npm", "@babel/core", "7.1.0"),
                     ("Go", "github.com/gin-gonic/gin", "v1.6.0"), ("RubyGems", "rails", "5.2.0"), ("crates.io", "hyper", "0.14.1"),
                     ("npm", "@scope/pkg", "1.2.3"), ("npm", "minimist", "1.2.5")]:
            self.assertIn(want, got)
        self.assertFalse(any(p.name == "requests" for p in find_packages(self.d)), "unpinned ranges are skipped")

    def test_osv_lookup_mocked(self):
        def query(payload):
            return {"results": [{"vulns": [{"id": "GHSA-xxxx"}]} if q["package"]["name"] == "lodash" else {} for q in payload["queries"]]}
        vuln = {"id": "GHSA-xxxx", "aliases": ["CVE-2021-23337"], "summary": "Command injection in lodash",
                "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-77"]},
                "affected": [{"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}
        res = BuiltinDeps().run(ctx_for(detect(self.d)), query=query, fetch=lambda vid: vuln)
        self.assertEqual(len(res), 1)
        f = res[0]
        self.assertEqual((f.cve, f.severity, f.fixed_version, f.package), ("CVE-2021-23337", Severity.HIGH, "4.17.21", "lodash"))

    def test_offline_skips(self):
        self.assertEqual(BuiltinDeps().run(ctx_for(detect(self.d), offline=True)), [])


class WebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.url = start_server()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def scan(self, level):
        t = detect(self.url + "/")
        return BuiltinWeb().run(ctx_for(t, level, allowed_hosts={"127.0.0.1"}, rate=50))

    def test_passive(self):
        ids = rules(self.scan(Level.PASSIVE))
        for r in ("web.no-https", "web.csp-missing", "web.clickjacking", "web.nosniff-missing", "web.banner-server",
                  "web.banner-x-powered-by", "web.cookie-flags", "web.vuln-lib-jquery", "web.sri-missing", "web.password-over-http"):
            self.assertIn(r, ids)
        self.assertFalse(any(r.startswith("web.exposed") for r in ids), "passive must not probe for files")
        self.assertNotIn("web.cors-reflect", ids)

    def test_safe_probes_and_soft404(self):
        fs = self.scan(Level.SAFE)
        ids = rules(fs)
        self.assertIn("web.exposed-git-head", ids)
        self.assertIn("web.exposed-env", ids)
        self.assertIn("web.cors-reflect", ids)
        self.assertNotIn("web.exposed-actuator-env", ids, "soft-404 pages must not count as exposures")
        env = next(f for f in fs if f.rule_id == "web.exposed-env")
        self.assertEqual(env.severity, Severity.CRITICAL)

    def test_redirect_out_of_scope_not_followed(self):
        from secagent.net import SafeHttp
        r = SafeHttp({"127.0.0.1"}, rate=50).get(self.url + "/redirect")
        self.assertEqual(r.status, 302)
        self.assertTrue(r.redirect_chain[-1].startswith("https://evil.example.org"))

    def test_request_budget(self):
        from secagent.net import SafeHttp
        h = SafeHttp({"127.0.0.1"}, rate=50, max_requests=2)
        h.get(self.url + "/"); h.get(self.url + "/")
        with self.assertRaises(RuntimeError):
            h.get(self.url + "/")

    def test_host_not_allowed(self):
        from secagent.net import HostNotAllowed, SafeHttp
        with self.assertRaises(HostNotAllowed):
            SafeHttp({"example.com"}).get(self.url)


class MobileTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_axml_roundtrip(self):
        import xml.etree.ElementTree as ET
        root = ET.Element("manifest")
        ET.SubElement(root, "application", {"debuggable": "true", "name": "X", "minSdkVersion": "23"})
        dec = axml.decode(axml.encode(root))
        app = dec.find("application")
        self.assertEqual((app.get("debuggable"), app.get("name"), app.get("minSdkVersion")), ("true", "X", "23"))

    def test_apk(self):
        apk = build_apk(os.path.join(self.d, "shop.apk"))
        t = detect(apk)
        self.assertEqual((t.kind, t.platform), ("mobile", "android"))
        fs = BuiltinMobile().run(ctx_for(t))
        ids = rules(fs)
        for r in ("mobile.debuggable", "mobile.allow-backup", "mobile.cleartext", "mobile.exported-provider", "mobile.exported-receiver",
                  "mobile.dangerous-permissions", "mobile.old-min-sdk", "mobile.old-target-sdk", "mobile.nsc-cleartext",
                  "mobile.nsc-user-ca", "mobile.debug-signed", "mobile.webview-js-bridge", "mobile.firebase-db",
                  "secret.aws-access-key", "secret.stripe-live"):
            self.assertIn(r, ids)
        self.assertNotIn("mobile.exported-activity", ids, "the launcher activity is meant to be exported")
        self.assertNotIn("mobile.exported-service", ids, "permission-protected service is fine")

    def test_ipa(self):
        ipa = build_ipa(os.path.join(self.d, "shop.ipa"))
        t = detect(ipa)
        self.assertEqual(t.platform, "ios")
        ids = rules(BuiltinMobile().run(ctx_for(t)))
        for r in ("mobile.ats-arbitrary-loads", "mobile.ats-exception-http", "mobile.url-schemes", "mobile.get-task-allow",
                  "bin.no-aslr", "bin.unsigned", "secret.github-token", "secret.google-api-key"):
            self.assertIn(r, ids)


class BinaryTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_pe_flags(self):
        bad = analyze_pe(pe_bytes(0))
        self.assertEqual((bad.pie, bad.nx, bad.cfg, bad.signed), (False, False, False, False))
        good = analyze_pe(pe_bytes(0x40 | 0x20 | 0x100 | 0x4000, signed=True))
        self.assertEqual((good.pie, good.nx, good.cfg, good.signed, good.high_entropy_aslr), (True, True, True, True, True))

    def test_real_elf(self):
        ls = shutil.which("ls")
        h = analyze_elf(open(os.path.realpath(ls), "rb").read())
        self.assertEqual(h.fmt, "ELF")
        self.assertIsNotNone(h.pie)

    def test_desktop_engine_on_folder(self):
        app = os.path.join(self.d, "MyApp")
        os.makedirs(os.path.join(app, "resources"))
        open(os.path.join(app, "MyApp.exe"), "wb").write(pe_bytes(0))
        open(os.path.join(app, "helper"), "wb").write(macho_bytes(signed=True, pie=True))
        build_asar(os.path.join(app, "resources", "app.asar"),
                   {"main.js": "new BrowserWindow({webPreferences:{nodeIntegration: true, contextIsolation: false}})\n"
                               "shell.openExternal(url)\nconst t = 'ghp_" + "b" * 36 + "'"})
        t = detect(app)
        self.assertEqual(t.platform, "electron")
        t.kind = "desktop"
        fs = BuiltinBinary().run(ctx_for(t))
        ids = rules(fs)
        for r in ("bin.no-aslr", "bin.no-nx", "bin.unsigned", "desktop.electron-node-integration",
                  "desktop.electron-no-context-isolation", "desktop.electron-open-external", "secret.github-token"):
            self.assertIn(r, ids)
        mach = [f for f in fs if f.location == "helper"]
        self.assertEqual(mach, [], "signed PIE Mach-O has nothing to report")

    def test_asar_reader(self):
        p = build_asar(os.path.join(self.d, "a.asar"), {"a.js": "x", "b.json": "{}"})
        self.assertEqual(read_asar(__import__("pathlib").Path(p)), {"a.js": "x", "b.json": "{}"})

    def test_non_binary(self):
        p = os.path.join(self.d, "x.txt")
        open(p, "w").write("hello")
        self.assertIsNone(analyze(__import__("pathlib").Path(p)))


class TargetTest(unittest.TestCase):
    def test_detection(self):
        self.assertEqual(detect("https://example.com/app").kind, "url")
        self.assertEqual(detect("example.com").kind, "url")
        self.assertEqual(detect("https://github.com/org/repo").kind, "codebase")
        self.assertEqual(detect("git@github.com:org/repo.git").kind, "codebase")
        self.assertEqual(detect("docker://nginx:1.27").kind, "container")
        with self.assertRaises(FileNotFoundError):
            detect("missing.apk")

    def test_zip_slip_blocked(self):
        d = tempfile.mkdtemp()
        z = os.path.join(d, "evil.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("../../escape.txt", "x")
        with self.assertRaises(ValueError):
            safe_extract(z, os.path.join(d, "out"))

    def test_zip_codebase(self):
        d = tempfile.mkdtemp()
        z = os.path.join(d, "src.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("app/main.py", "import os\nos.system(x)\n")
        t = prepare(detect(z))
        self.assertTrue(os.path.exists(os.path.join(t.path, "app", "main.py")))

    def test_docker_argv_is_locked_down(self):
        argv = docker_argv("trivy", ["fs", "/src"], {"/tmp": "/src"})
        self.assertIn("--network", argv)
        self.assertIn("none", argv)
        self.assertIn("no-new-privileges", argv)
        self.assertTrue(any("@sha256:" in a for a in argv), "images are pinned by digest")


if __name__ == "__main__":
    unittest.main()
