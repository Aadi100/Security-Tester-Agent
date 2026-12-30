"""Round 19: compliance evidence (PCI DSS, ISO 27001, CIS Controls) and tickets (GitHub issues, Jira)."""
from __future__ import annotations

import base64
import http.server
import json
import os
import re
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from secagent import compliance, tickets
from secagent.models import EngineRun, Finding, Level, ScanResult, Severity
from secagent.target import Target


def F(rule_id, sev="high", loc="x", **kw):
    return Finding(rule_id=rule_id, title=kw.pop("title", rule_id), severity=Severity.parse(sev), engine="t", location=loc, **kw)


def result(kind, findings, engine="builtin-host"):
    return ScanResult(target=Target(raw="t", kind=kind), level=Level.PASSIVE, findings=findings,
                      runs=[EngineRun(engine, "ok")], plan=[], started="s", finished="2026-12-29T12:00:00")


def statuses(r, key):
    return {c["id"]: c["status"] for c in compliance.coverage(r, (key,))[0]["categories"]}


class ComplianceTest(unittest.TestCase):
    def test_server_check(self):
        r = result("host", [F("host.no-firewall", "medium"), F("host.ssh-passwords", "medium"), F("host.security-updates", "high"),
                            F("malware.miner-running", "critical", tags=["malware"]), F("logs.ssh-brute-force", "medium")])
        pci = statuses(r, "pci")
        self.assertEqual(pci["1.3"], "issues")               # no firewall
        self.assertEqual(pci["5.2"], "issues")               # malware
        self.assertEqual(pci["6.3.3"], "issues")             # missing patches
        self.assertEqual(pci["8.3.4"], "issues")             # guessing not limited
        self.assertEqual(pci["11.5"], "issues")              # miner = intrusion
        self.assertEqual(pci["8.6.2"], "checked")            # server check looks at readable secrets, found none
        self.assertEqual(pci["6.4.3"], "not-checked")        # payment page scripts need a website scan
        self.assertEqual(pci["3.5"], "manual")
        iso = statuses(r, "iso27001")
        self.assertEqual((iso["A.8.7"], iso["A.8.8"], iso["A.8.20"]), ("issues", "issues", "issues"))
        cis = statuses(r, "cis")
        self.assertEqual((cis["4.4"], cis["10.1"], cis["9.5"]), ("issues", "issues", "not-checked"))
        lst = compliance.coverage(r, ("pci",))[0]
        c = next(x for x in lst["categories"] if x["id"] == "6.4.3")
        self.assertIn("website scan", c["advice"])
        self.assertEqual(next(x for x in lst["categories"] if x["id"] == "5.2")["worst"], "critical")

    def test_website_and_code(self):
        web = result("url", [F("zap.40012", "high", cwe=["CWE-79"]), F("web.sri-missing", "low"), F("web.hsts-missing", "low"),
                             F("web.dns-dmarc-missing", "medium")], "builtin-web")
        pci = statuses(web, "pci")
        self.assertEqual((pci["6.2.4"], pci["6.4.3"], pci["4.2"]), ("issues", "issues", "issues"))
        self.assertEqual(statuses(web, "cis")["9.5"], "issues")
        code = result("codebase", [F("secret.aws-key", "critical", tags=["secret"]), F("dep.CVE-2021-44228", "critical", cve="CVE-2021-44228")],
                      "builtin-code")
        pci = statuses(code, "pci")
        self.assertEqual((pci["8.6.2"], pci["6.3.3"], pci["6.2.4"]), ("issues", "issues", "checked"))

    def test_false_positives_and_failed_scans(self):
        r = result("host", [F("host.no-firewall", "medium", verdict="likely_false_positive")])
        self.assertEqual(statuses(r, "pci")["1.3"], "checked")
        r.runs = [EngineRun("builtin-host", "error")]
        r.findings = []
        self.assertEqual(statuses(r, "pci")["1.3"], "not-checked")      # nothing ran: never "checked"

    def test_reports(self):
        from secagent.report.writers import to_json, to_markdown, write_all
        r = result("host", [F("host.no-firewall", "medium", loc="this server")])
        self.assertEqual([x["key"] for x in to_json(r)["compliance"]], ["pci", "iso27001", "cis"])
        self.assertIn("Compliance evidence", to_markdown(r))
        d = tempfile.mkdtemp()
        paths = write_all(r, d)
        page = open(paths["compliance-pci"]).read()
        self.assertIn("PCI DSS v4.0", page)
        self.assertIn("not a certification", page)
        self.assertIn("No firewall" if False else "host.no-firewall", page)


class FakeTracker:
    """GitHub issues and Jira, enough for create + look-up, recording every request."""

    def __init__(self):
        self.issues, self.jira, self.seen = [], [], []
        test = self

        class H(http.server.BaseHTTPRequestHandler):
            def reply(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                test.seen.append(("GET", self.path, self.headers.get("Authorization")))
                u = urlsplit(self.path)
                q = parse_qs(u.query)
                if u.path == "/repos/acme/shop/issues":
                    lab = q.get("labels", [""])[0]
                    return self.reply(200, [i for i in test.issues if lab in i["labels"]][:1])
                if u.path == "/rest/api/2/search":
                    lab = re.search(r'labels = "([^"]+)"', q["jql"][0]).group(1)
                    return self.reply(200, {"issues": [{"key": j["key"]} for j in test.jira if lab in j["fields"]["labels"]]})
                self.reply(404, {"message": "Not Found"})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                test.seen.append(("POST", self.path, self.headers.get("Authorization")))
                if self.path == "/repos/acme/shop/issues":
                    if self.headers.get("Authorization") != "Bearer gh-test-token":
                        return self.reply(401, {"message": "Bad credentials"})
                    n = len(test.issues) + 1
                    test.issues.append({**body, "number": n, "html_url": f"https://github.test/acme/shop/issues/{n}"})
                    return self.reply(201, test.issues[-1])
                if self.path == "/rest/api/2/issue":
                    if "priority" in body["fields"]:
                        return self.reply(400, {"errors": {"priority": "Field 'priority' cannot be set."}})
                    key = f"SEC-{len(test.jira) + 1}"
                    test.jira.append({**body, "key": key})
                    return self.reply(201, {"key": key})
                self.reply(404, {"message": "Not Found"})

            def log_message(self, *a):
                pass
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


FIND = {"fingerprint": "abc123", "severity": "high", "title": "SQL injection in /search", "location": "app/search.py:12",
        "description": "User input reaches a query.", "fix": "Use parameters.", "evidence": "cursor.execute(f\"...{q}\")",
        "rule_id": "code.py-sqli", "cwe": ["CWE-89"], "owasp": [], "tags": []}
SECRET = {"fingerprint": "def456", "severity": "critical", "title": "AWS key in config", "location": "config.py:3",
          "evidence": "AKIA" + "XXXXXXXXXXXXXXXX", "rule_id": "secret.aws", "tags": ["secret"], "fix": "Rotate it."}


class TicketTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = FakeTracker()

    def test_github(self):
        gh = tickets.GitHubIssues("acme/shop", "gh-test-token", api=self.t.url)
        url, made = gh.create(FIND, "https://secagent.test/#/scan/1", "app repo")
        self.assertTrue(made)
        again, made2 = gh.create(FIND)
        self.assertEqual((again, made2), (url, False))                   # no duplicate
        issue = self.t.issues[0]
        self.assertIn("secagent-abc123", issue["labels"])
        self.assertTrue(issue["title"].startswith("[secagent] High:"))
        self.assertIn("Use parameters.", issue["body"])
        self.assertIn("https://secagent.test/#/scan/1", issue["body"])
        gh.create(SECRET)
        self.assertNotIn("AKIA", self.t.issues[-1]["body"])            # secrets never go into tickets
        with self.assertRaises(tickets.TicketError):
            tickets.GitHubIssues("acme/shop", "wrong", api=self.t.url).create({**FIND, "fingerprint": "zzz"})

    def test_jira(self):
        j = tickets.JiraIssues(self.t.url, "SEC", "Bug", email="me@acme.test", token="jira-tok")
        url, made = j.create(FIND)
        self.assertEqual((url, made), (f"{self.t.url}/browse/SEC-1", True))     # retried without the hidden priority field
        self.assertEqual(j.create(FIND), (url, False))
        f = self.t.jira[0]["fields"]
        self.assertEqual(f["project"], {"key": "SEC"})
        self.assertIn("h3. How to fix", f["description"])
        auth = [a for m, p, a in self.t.seen if p.startswith("/rest/")][0]
        self.assertEqual(base64.b64decode(auth.split()[1]).decode(), "me@acme.test:jira-tok")

    def test_settings_validation(self):
        ok = tickets.validate_config({"kind": "github", "repo": "https://github.com/acme/shop.git"})
        self.assertEqual((ok["repo"], ok["token_env"]), ("acme/shop", "SECAGENT_GITHUB_TOKEN"))
        for bad in ({"kind": "jira", "base": "http://jira.acme.test", "project": "SEC"},
                    {"kind": "jira", "base": "https://acme.atlassian.net", "project": "SEC", "token": "secret!"},
                    {"kind": "jira", "base": "https://acme.atlassian.net", "project": "sec 1"},
                    {"kind": "github", "repo": "acme/shop", "token_env": "lowercase"}, {"kind": "slack"}):
            with self.assertRaises(tickets.TicketError):
                tickets.validate_config(bad)


class CliTest(unittest.TestCase):
    def test_tickets_command(self):
        from secagent.cli import main
        t = FakeTracker()
        rep = os.path.join(tempfile.mkdtemp(), "report.json")
        json.dump({"target": {"raw": "app"}, "findings": [FIND, {**FIND, "fingerprint": "low1", "severity": "low"}]}, open(rep, "w"))
        with mock.patch.dict(os.environ, {"SECAGENT_GITHUB_API": t.url, "SECAGENT_GITHUB_TOKEN": "gh-test-token"}):
            self.assertEqual(main(["tickets", rep, "--github", "acme/shop"]), 0)
            self.assertEqual(main(["tickets", rep, "--github", "acme/shop"]), 0)
            self.assertEqual(main(["tickets", rep, "--github", "acme/shop", "--min-severity", "low", "--dry-run"]), 0)
        self.assertEqual(len(t.issues), 1)                  # high only, once
        with mock.patch.dict(os.environ, {"SECAGENT_GITHUB_API": t.url, "SECAGENT_GITHUB_TOKEN": ""}):
            from secagent.cli import EXIT_ERROR
            self.assertEqual(main(["tickets", rep, "--github", "acme/shop"]), EXIT_ERROR)    # no token: stops, says why


try:
    from fastapi.testclient import TestClient
except ImportError:  # pragma: no cover
    TestClient = None


@unittest.skipIf(TestClient is None, "web extras not installed")
class WebTicketTest(unittest.TestCase):
    H = {"X-Requested-With": "secagent"}

    def test_flow(self):
        from secagent.web.app import create_app
        t = FakeTracker()
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "code"))
        open(os.path.join(d, "code", "i.php"), "w").write("<?php sys" "tem($_GET['c']); ?>")
        env = {"SECAGENT_WEB_PASSWORD": "correct horse battery", "SECAGENT_NO_DOCKER": "1", "SECAGENT_WEB_ALLOW_PATHS": "1",
               "SA_GH_TOKEN": "gh-test-token", "SECAGENT_GITHUB_API": t.url}
        with mock.patch.dict(os.environ, env):
            c = TestClient(create_app(tempfile.mkdtemp(), 1, run_scheduler=False))
            c.post("/api/login", json={"password": "correct horse battery"}, headers=self.H)
            sid = c.post("/api/scans", data={"target_type": "path", "target": os.path.join(d, "code"), "offline": "true"}, headers=self.H).json()["id"]
            for _ in range(120):
                if c.get(f"/api/scans/{sid}").json()["status"] not in ("queued", "running"):
                    break
                time.sleep(0.5)
            data = c.get(f"/api/scans/{sid}/findings").json()
            self.assertEqual([x["key"] for x in data["compliance"]], ["pci", "iso27001", "cis"])
            self.assertIn("compliance-pci.html", c.get(f"/api/scans/{sid}").json()["reports"])
            self.assertIn("PCI DSS", c.get(f"/api/scans/{sid}/compliance-pci.html").text)
            r = c.post(f"/api/scans/{sid}/tickets", json={"kind": "github"}, headers=self.H)
            self.assertIn("Settings", r.json().get("error") or r.json().get("detail"))
            self.assertEqual(c.post("/api/tickets/config", json={"kind": "github", "repo": "acme/shop", "token_env": "SA_GH_TOKEN",
                                                                 "min_severity": "high"}, headers=self.H).status_code, 200)
            self.assertTrue(c.get("/api/tickets/config").json()["github"]["ready"])
            r = c.post(f"/api/scans/{sid}/tickets", json={"kind": "github"}, headers=self.H).json()
            self.assertGreaterEqual(r["created"], 1)
            r2 = c.post(f"/api/scans/{sid}/tickets", json={"kind": "github"}, headers=self.H).json()
            self.assertEqual((r2["created"], r2["existing"]), (0, r["created"]))
            links = c.get(f"/api/scans/{sid}/tickets").json()
            self.assertTrue(all(v[0]["url"].startswith("https://github.test/acme/shop/issues/") for v in links.values()))
            acts = [a["action"] for a in c.get("/api/activity").json()]
            self.assertTrue(any(a.startswith("Made 0 GitHub issue(s), ") for a in acts))
            self.assertIn("Set up GitHub issues tickets", acts)


if __name__ == "__main__":
    unittest.main()
