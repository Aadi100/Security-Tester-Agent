"""Round 17: risk ranking (CISA KEV, EPSS, exposure, test paths) and attack paths."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock

from secagent import risk
from secagent.models import Finding, Severity
from secagent.report.writers import to_html, to_json, to_markdown


def F(rule_id, sev="high", loc="this server: x", **kw) -> Finding:
    return Finding(rule_id=rule_id, title=kw.pop("title", rule_id), severity=Severity.parse(sev), engine="t", location=loc, **kw)


KEV = {"vulnerabilities": [{"cveID": "CVE-2021-44228", "vulnerabilityName": "Log4Shell", "dateAdded": "2021-12-10",
                            "knownRansomwareCampaignUse": "Known"}]}
EPSS = {"data": [{"cve": "CVE-2021-44228", "epss": "0.97"}, {"cve": "CVE-2023-0001", "epss": "0.0004"}]}


class Lists:
    def __enter__(self):
        d = tempfile.mkdtemp()
        json.dump(KEV, open(os.path.join(d, "kev.json"), "w"))
        json.dump(EPSS, open(os.path.join(d, "epss.json"), "w"))
        self.p = mock.patch.dict(os.environ, {"SECAGENT_KEV_FILE": os.path.join(d, "kev.json"),
                                              "SECAGENT_EPSS_FILE": os.path.join(d, "epss.json"), "SECAGENT_HOME": d})
        self.p.start()

    def __exit__(self, *a):
        self.p.stop()


class RankTest(unittest.TestCase):
    def test_kev_and_epss(self):
        log4j = F("dep.CVE-2021-44228", "critical", "pom.xml", cve="CVE-2021-44228", package="log4j-core")
        rare = F("dep.CVE-2023-0001", "high", "package-lock.json", cve="CVE-2023-0001", package="x")
        other = F("dep.CVE-2024-9999", "critical", "go.sum", cve="CVE-2024-9999", package="y")
        with Lists():
            chains, notes = risk.rank([log4j, rare, other], "codebase")
        self.assertEqual(notes, [])
        self.assertEqual(log4j.risk, 100)
        self.assertTrue(any("known exploited" in w and "ransomware" in w for w in log4j.risk_why))
        self.assertTrue(any("97%" in w for w in log4j.risk_why))
        self.assertLess(rare.risk, 65)                                   # high, but almost never exploited
        self.assertEqual(other.risk, 80)                                  # medium confidence by default
        self.assertEqual([f.rule_id for f in risk.fix_first([rare, other, log4j])], ["dep.CVE-2021-44228", "dep.CVE-2024-9999",
                                                                                     "dep.CVE-2023-0001"])
        self.assertEqual(chains, [])                                     # code on disk: not an internet-facing path

    def test_kev_on_a_site_is_a_path(self):
        f = F("nuclei.CVE-2021-44228", "critical", "https://shop.test/", cve="CVE-2021-44228")
        with Lists():
            chains, _ = risk.rank([f], "url")
        self.assertEqual([c["id"] for c in chains], ["known-exploited"])

    def test_context(self):
        test_file = F("code.py-yaml-load", "high", "tests/test_x.py")
        app_file = F("code.py-yaml-load", "high", "app/load.py")
        unsure = F("code.py-debug", "high", "app/settings.py", confidence="low")
        fp = F("code.py-debug", "high", "app/x.py", verdict="likely_false_positive")
        risk.rank([test_file, app_file, unsure, fp], "codebase", offline=True)
        self.assertLess(test_file.risk, app_file.risk)
        self.assertIn("in tests, examples or docs", test_file.risk_why)
        self.assertLess(unsure.risk, app_file.risk)
        self.assertLessEqual(fp.risk, 5)

    def test_offline_without_lists(self):
        with mock.patch.dict(os.environ, {"SECAGENT_HOME": tempfile.mkdtemp()}):
            _, notes = risk.rank([F("dep.CVE-2021-44228", cve="CVE-2021-44228")], "codebase", offline=True)
        self.assertTrue(any("CISA" in n for n in notes))


class ChainTest(unittest.TestCase):
    def ids(self, findings, kind="host"):
        chains, _ = risk.rank(findings, kind, offline=True)
        return {c["id"] for c in chains}, chains

    def test_server_paths(self):
        found = [F("host.open-service", "high", title="Redis listens on all addresses (port 6379)"),
                 F("host.no-firewall", "medium"), F("host.ssh-passwords", "medium"), F("host.no-brute-force-protection", "medium"),
                 F("logs.ssh-brute-force", "medium"), F("logs.ssh-breakin", "critical"), F("malware.miner-running", "critical", tags=["malware"])]
        ids, chains = self.ids(found)
        self.assertEqual(ids, {"server-compromised", "open-database", "ssh-guessing"})
        ssh = next(c for c in chains if c["id"] == "ssh-guessing")
        self.assertEqual(ssh["severity"], "critical")                 # guessing is already happening
        self.assertEqual(ssh["steps"][-1]["label"], "Already happening")
        self.assertEqual(chains[0]["severity"], "critical")
        redis = found[0]
        self.assertTrue(any(w.startswith("part of an attack path") for w in redis.risk_why))

    def test_one_sign_is_not_compromise(self):
        ids, _ = self.ids([F("logs.ssh-breakin", "critical")])
        self.assertNotIn("server-compromised", ids)

    def test_no_path_without_every_step(self):
        ids, _ = self.ids([F("host.open-service", "high", title="Redis listens on all addresses (port 6379)")])
        self.assertEqual(ids, set())
        ids, _ = self.ids([F("host.open-service", "medium", title="nginx on port 8080"), F("host.no-firewall", "medium")])
        self.assertEqual(ids, set())                                  # not a database

    def test_web_paths(self):
        found = [F("zap.40012", "high", "https://shop.test/search", cwe=["CWE-79"], title="Reflected XSS"),
                 F("web.cookie-flags", "medium", "https://shop.test/"), F("auth.csrf-missing", "medium", "https://shop.test/account"),
                 F("web.cors-reflect", "high", "https://shop.test/api"), F("auth.idor", "high", "https://shop.test/orders/2"),
                 F("web.password-over-http", "high", "http://shop.test/login"), F("web.hsts-missing", "low", "https://shop.test/")]
        ids, _ = self.ids(found, "url")
        self.assertEqual(ids, {"session-theft", "cross-site-requests", "cors-data-theft", "password-sniffing"})

    def test_same_host_grouping(self):
        found = [F("surface.internal-name-exposed", "low", "dev.shop.test"), F("surface.open-port", "high", "dev.shop.test:6379", tags=["surface"]),
                 F("surface.internal-name-exposed", "low", "staging.shop.test"), F("surface.open-port", "high", "www.shop.test:3306")]
        ids, chains = self.ids(found, "domain")
        self.assertEqual(ids, {"test-site-open:dev.shop.test"})
        self.assertIn("dev.shop.test", chains[0]["title"])


class ReportTest(unittest.TestCase):
    def test_reports_and_order(self):
        from secagent.agent import ScanOptions, run_scan
        from secagent.fixtures import VulnerableApp  # noqa: F401 - only to make sure fixtures import
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "public/uploads"))
        open(os.path.join(d, "public/uploads/i.php"), "w").write("<?php sys" "tem($_GET['c']); ?>")
        os.makedirs(os.path.join(d, "tests"))
        open(os.path.join(d, "tests/i.php"), "w").write("<?php sys" "tem($_GET['c']); ?>")
        with mock.patch.dict(os.environ, {"SECAGENT_NO_DOCKER": "1", "SECAGENT_HOME": d}):
            r = run_scan(d, ScanOptions(offline=True, only=["builtin-malware"]), log=lambda m: None)
        shells = [f for f in r.findings if f.rule_id == "malware.webshell-request-exec"]
        self.assertEqual([f.location for f in shells], ["public/uploads/i.php", "tests/i.php"])   # same severity, risk decides
        self.assertGreater(shells[0].risk, shells[1].risk)
        js = to_json(r)
        self.assertIn("chains", js)
        self.assertIn("risk", js["findings"][0])
        self.assertIn("risk", to_html(r))
        r.chains = [{"id": "x", "title": "Demo path", "severity": "high", "why": "w", "fix": "f",
                     "steps": [{"label": "a", "title": "t", "location": "l", "severity": "high", "fingerprint": "1", "rule_id": "r"}]}]
        self.assertIn("### Attack paths", to_markdown(r))
        self.assertIn("Attack paths", to_html(r))


if __name__ == "__main__":
    unittest.main()
