"""Round 4: pull request scans and GitHub publishing, against a local git repo and a fake GitHub API."""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from secagent import github as gh_mod
from secagent import prscan
from secagent.agent import ScanOptions
from secagent.cli import main as cli_main

BASE_PY = "import subprocess, pickle\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\ndef load(data):\n    return pickle.loads(data)\n"


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid"))


def make_pr_repo(dest: str) -> tuple[str, str]:
    """main: shell=True + pickle. feature: lines shifted down, pickle fixed, yaml.load added, a symlink to /etc/passwd."""
    git(dest, "init", "-q", "-b", "main")
    Path(dest, "app.py").write_text(BASE_PY)
    git(dest, "add", "-A")
    git(dest, "commit", "-qm", "base")
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dest, capture_output=True, text=True).stdout.strip()
    git(dest, "checkout", "-qb", "feature")
    s = BASE_PY.replace("import subprocess, pickle\n", "import subprocess, pickle, yaml\n# helper\n\n\n")
    s = s.replace("    return pickle.loads(data)\n", "    return {}\n") + "def cfg(p):\n    return yaml.load(open(p))\n"
    Path(dest, "app.py").write_text(s)
    os.symlink("/etc/passwd", os.path.join(dest, "leak.txt"))
    git(dest, "add", "-A")
    git(dest, "commit", "-qm", "feature")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dest, capture_output=True, text=True).stdout.strip()
    return base, head


OPTS = lambda: ScanOptions(use_docker=False, offline=True, only={"builtin-code"})


class FakeGitHub:
    """Enough of the GitHub REST API for publish(): comments, review comments, reviews, statuses, pulls."""
    def __init__(self):
        self.calls, self.comments, self.review_comments, self.statuses, self.pulls = [], [], [], [], {}
        self.created_pulls = []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            def _send(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n) or b"{}")

            def do_GET(self):
                fake.calls.append(("GET", self.path, self.headers.get("Authorization")))
                path = self.path.split("?")[0]
                m = re.search(r"[?&]page=(\d+)", self.path)
                page = int(m.group(1)) if m else 1
                if path.endswith("/comments") and "/issues/" in path:
                    return self._send(200, fake.comments if page == 1 else [])
                if path.endswith("/comments") and "/pulls/" in path:
                    return self._send(200, fake.review_comments if page == 1 else [])
                m = re.match(r"^/repos/([^/]+/[^/]+)/pulls/(\d+)$", path)
                if m and m.group(0) in fake.pulls:
                    return self._send(200, fake.pulls[m.group(0)])
                if re.match(r"^/repos/[^/]+/[^/]+$", path):
                    return self._send(200, {"full_name": path[7:], "default_branch": "main"})
                self._send(404, {"message": "Not Found"})

            def do_POST(self):
                body = self._body()
                fake.calls.append(("POST", self.path, body))
                if self.path.endswith("/comments"):
                    fake.comments.append({"id": len(fake.comments) + 1, "body": body["body"]})
                    return self._send(201, fake.comments[-1])
                if self.path.endswith("/reviews"):
                    for c in body.get("comments", []):
                        fake.review_comments.append({"id": len(fake.review_comments) + 1, **c})
                    return self._send(200, {"id": 1})
                if "/statuses/" in self.path:
                    fake.statuses.append(body)
                    return self._send(201, body)
                if self.path.endswith("/pulls"):
                    fake.created_pulls.append(body)
                    n = len(fake.created_pulls)
                    return self._send(201, {"number": n, "html_url": f"https://github.com/{self.path.split('/')[2]}/{self.path.split('/')[3]}/pull/{n}"})
                self._send(404, {"message": "Not Found"})

            def do_PATCH(self):
                body = self._body()
                fake.calls.append(("PATCH", self.path, body))
                cid = int(self.path.rsplit("/", 1)[-1])
                for c in fake.comments:
                    if c["id"] == cid:
                        c["body"] = body["body"]
                self._send(200, {"id": cid})

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def stop(self):
        self.srv.shutdown()


class CompareTest(unittest.TestCase):
    def test_moved_lines_are_not_new(self):
        f = lambda rule, loc, ev="x", fp=None: {"rule_id": rule, "location": loc, "evidence": ev, "title": rule,
                                               "fingerprint": fp or f"{rule}|{loc}", "severity": "high"}
        base = [f("a", "app.py:3", "subprocess.run(cmd, shell=True)"), f("b", "app.py:5", "pickle.loads(d)"),
                f("c", "app.py:9", "eval(x)"), f("c", "app.py:12", "eval(x)")]
        head = [f("a", "app.py:6", "subprocess.run(cmd,  shell=True)"), f("c", "app.py:12", "eval(x)"),
                f("c", "app.py:15", "eval(x)"), f("c", "app.py:20", "eval(x)"), f("d", "app.py:30", "yaml.load(p)")]
        added, fixed, still = prscan.compare(base, head)
        self.assertEqual(sorted(x["rule_id"] for x in added), ["c", "d"])       # third eval is new, yaml is new
        self.assertEqual([x["rule_id"] for x in fixed], ["b"])
        self.assertEqual(still, 3)

    def test_markdown_is_neutralised(self):
        t = prscan.md_escape("@octocat <img src=x onerror=alert(1)> | [x](http://evil)")
        self.assertNotIn("<img", t)
        self.assertNotIn("@octocat", t)
        self.assertNotIn("](", t)
        self.assertIn("\\|", t)

    def test_signature(self):
        body = b'{"a":1}'
        sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
        self.assertTrue(gh_mod.verify_signature("s3cret", body, sig))
        self.assertFalse(gh_mod.verify_signature("s3cret", body + b" ", sig))
        self.assertFalse(gh_mod.verify_signature("", body, sig))


class PrScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.base, cls.head = make_pr_repo(cls.dir)
        cls.r = prscan.scan_pr(cls.dir, "main", "feature", OPTS(), log=lambda *_: None)

    def test_only_what_the_pr_adds(self):
        self.assertEqual([x["title"] for x in self.r.new], ["yaml.load without SafeLoader"])
        self.assertTrue(self.r.new[0]["in_diff"])
        self.assertEqual(self.r.new[0]["path"], "app.py")
        self.assertEqual(len(self.r.fixed), 1)
        self.assertEqual(self.r.still_open, 1)
        self.assertEqual((self.r.base_sha, self.r.head_sha), (self.base, self.head))

    def test_symlinks_are_not_followed(self):
        blob = json.dumps([f.to_dict() for f in self.r.head.findings])
        self.assertNotIn("root:", blob)
        self.assertNotIn("leak.txt", blob)

    def test_publish_once_then_update(self):
        fake = FakeGitHub()
        try:
            gh = gh_mod.GitHub("tok", api=fake.url)
            out = gh_mod.publish(gh, "me/app", 7, self.r, "high", "high", link="https://scanner.example.test/#/scan/x")
            self.assertEqual(out[0], "posted a PR comment")
            self.assertIn("added 1 inline note", out[1])
            self.assertEqual(fake.statuses[-1]["state"], "failure")
            self.assertEqual(fake.review_comments[0]["path"], "app.py")
            out = gh_mod.publish(gh, "me/app", 7, self.r, "high", "high")
            self.assertEqual(out[0], "updated the PR comment")
            self.assertEqual(out[1], "no new inline notes")             # a new push doesn't repeat line notes
            self.assertEqual(len(fake.comments), 1)
            self.assertTrue(all(c[2] == "Bearer tok" for c in fake.calls if c[0] == "GET"))
            out = gh_mod.publish(gh, "me/app", 7, self.r, "high", "critical")
            self.assertEqual(fake.statuses[-1]["state"], "success")    # only a high was added; fails from critical
        finally:
            fake.stop()


class CliPrTest(unittest.TestCase):
    def test_in_github_actions(self):
        d = tempfile.mkdtemp()
        base, head = make_pr_repo(d)
        fake = FakeGitHub()
        out = tempfile.mkdtemp()
        event = Path(out, "event.json")
        event.write_text(json.dumps({"pull_request": {"number": 3, "base": {"sha": base}, "head": {"sha": head}},
                                     "repository": {"full_name": "me/app"}}))
        summary = Path(out, "summary.md")
        env = {"GITHUB_EVENT_PATH": str(event), "GITHUB_TOKEN": "tok", "SECAGENT_GITHUB_API": fake.url,
               "GITHUB_STEP_SUMMARY": str(summary)}
        try:
            with mock.patch.dict(os.environ, env), mock.patch("builtins.print"):
                rc = cli_main(["pr", d, "--github", "--no-docker", "--offline", "--only", "builtin-code", "--out", str(Path(out, "rep"))])
            self.assertEqual(rc, 1)
            self.assertIn("adds 1 security issue", summary.read_text())
            self.assertEqual(len(fake.comments), 1)
            self.assertTrue(Path(out, "rep", "report.sarif").exists())
            pr = json.loads(Path(out, "rep", "pr.json").read_text())
            self.assertEqual(pr["head_sha"], head)
        finally:
            fake.stop()


try:
    from fastapi.testclient import TestClient
except Exception:
    TestClient = None


@unittest.skipIf(TestClient is None, "web and dev extras not installed")
class WebhookTest(unittest.TestCase):
    H = {"X-Requested-With": "secagent"}
    SECRET = "webhook-secret-for-tests"

    @classmethod
    def setUpClass(cls):
        from secagent.web.app import create_app
        cls.repo = tempfile.mkdtemp()
        cls.base, cls.head = make_pr_repo(cls.repo)
        cls.fake = FakeGitHub()
        cls.env = mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": "correct horse battery", "SECAGENT_NO_DOCKER": "1",
                                               "SECAGENT_GITHUB_WEBHOOK_SECRET": cls.SECRET, "SA_GH_TOKEN": "tok",
                                               "SECAGENT_GITHUB_API": cls.fake.url})
        cls.env.start()

        def fake_fetch(dest, clone_url, number, base_sha, head_sha, token):
            assert token == "tok"
            shutil.rmtree(dest)
            subprocess.run(["git", "clone", "-q", "--no-local", cls.repo, dest], check=True, capture_output=True)
            return head_sha
        cls.fetch = mock.patch.object(gh_mod, "fetch_pr", fake_fetch)
        cls.fetch.start()
        cls.app = create_app(tempfile.mkdtemp(), 1, run_scheduler=False)
        cls.c = TestClient(cls.app)
        cls.c.post("/api/login", json={"password": "correct horse battery"}, headers=cls.H)

    @classmethod
    def tearDownClass(cls):
        cls.fetch.stop()
        cls.env.stop()
        cls.fake.stop()

    def hook(self, payload, event="pull_request", delivery="d1", secret=None):
        body = json.dumps(payload).encode()
        sig = "sha256=" + hmac.new((secret or self.SECRET).encode(), body, hashlib.sha256).hexdigest()
        return self.c.post("/api/github/webhook", content=body, headers={
            "X-GitHub-Event": event, "X-GitHub-Delivery": delivery, "X-Hub-Signature-256": sig, "Content-Type": "application/json"})

    def payload(self, action="opened"):
        return {"action": action, "repository": {"full_name": "me/app"},
                "pull_request": {"number": 9, "title": "Add config loader", "html_url": "https://github.com/me/app/pull/9",
                                 "user": {"login": "dev"}, "head": {"sha": self.head},
                                 "base": {"sha": self.base, "repo": {"clone_url": "https://github.com/me/app.git"}}}}

    def test_flow(self):
        self.assertEqual(self.hook(self.payload(), secret="wrong").status_code, 401)
        self.assertEqual(self.hook({}, event="ping").json()["note"], "pong")
        self.assertIn("not set up", self.hook(self.payload(), delivery="d0").json()["ignored"])
        r = self.c.post("/api/github/repos", json={"full_name": "me/app", "token": "ghp_x"}, headers=self.H)
        self.assertIn("environment variable", r.json()["error"])
        self.assertTrue(self.c.post("/api/github/repos", json={"full_name": "https://github.com/me/app", "token_env": "SA_GH_TOKEN", "engines": "builtin-code"},
                                    headers=self.H).json()["ok"])
        self.assertIn("action closed", self.hook(self.payload("closed"), delivery="d2").json()["ignored"])
        sid = self.hook(self.payload(), delivery="d3").json()["queued"]
        self.assertIn("already handled", self.hook(self.payload(), delivery="d3").json()["ignored"])
        for _ in range(120):
            s = self.c.get(f"/api/scans/{sid}").json()
            if s["status"] not in ("queued", "running"):
                break
            time.sleep(1)
        self.assertEqual(s["status"], "done", s.get("error"))
        self.assertEqual([x["title"] for x in s["diff"]["new"]], ["yaml.load without SafeLoader"])
        self.assertEqual(self.fake.statuses[0]["state"], "pending")
        self.assertEqual(self.fake.statuses[-1]["state"], "failure")
        self.assertIn("adds 1 security issue", self.fake.comments[0]["body"])
        info = self.c.get("/api/github").json()
        self.assertTrue(info["secret_set"])
        self.assertEqual(info["runs"][0]["new"], 1)


if __name__ == "__main__":
    unittest.main()


class BundledRulesTest(unittest.TestCase):
    def test_semgrep_folder_holds_only_semgrep_rules(self):
        from secagent.engines.external import BUNDLED_RULES
        files = list(Path(BUNDLED_RULES).glob("*.y*ml"))
        self.assertTrue(files)
        for f in files:
            self.assertRegex(f.read_text(), r"(?m)^rules:", f.name)   # a Nuclei template here breaks Semgrep
