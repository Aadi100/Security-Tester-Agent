"""Round 14: attack surface of a domain (subdomains, certificates, takeovers, open ports) and alerts on changes."""
from __future__ import annotations

import http.server
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from secagent import diffing
from secagent.engines import ScanContext, by_name
from secagent.engines import builtin_surface as bs
from secagent.models import Level
from secagent.target import detect

DNS = {
    "shop.test": {"ips": ["198.51.100.10"]},
    "www.shop.test": {"cname": "shop.test"},
    "dev.shop.test": {"ips": ["198.51.100.20"]},
    "blog.shop.test": {"cname": "shop-blog.github.io"},
    "shop-blog.github.io": {"ips": ["198.51.100.30"]},
    "promo.shop.test": {"cname": "shop-promo-2024.herokuapp.com"},
    "pos2023.shop.test": {"ips": ["198.51.100.40"]},
}
CT = [{"name_value": "shop.test\nwww.shop.test"}, {"name_value": "*.dev.shop.test\ndev.shop.test"},
      {"name_value": "promo.shop.test"}, {"name_value": "blog.shop.test"}, {"name_value": "pos2023.shop.test"},
      {"name_value": "other-company.com"}]
CERTS = {"198.51.100.10": {"days": 60, "error": None}, "198.51.100.40": {"days": -30, "error": "certificate has expired"},
         "198.51.100.20": {"days": 5, "error": "self-signed certificate"}}
OPEN = {("198.51.100.20", 6379), ("198.51.100.10", 22), ("198.51.100.20", 2375)}
PAGES = {"198.51.100.30": "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"}


class FakeWorld:
    """Fake DNS, certificate log, certificates, ports and pages, so nothing leaves the machine."""

    def __init__(self, dns=None):
        self.dir = tempfile.mkdtemp()
        self.dns_path = os.path.join(self.dir, "dns.json")
        self.ct_path = os.path.join(self.dir, "ct.json")
        self.set(dns or DNS)
        with open(self.ct_path, "w") as fh:
            json.dump(CT, fh)
        self.knocked = []

    def set(self, dns):
        with open(self.dns_path, "w") as fh:
            json.dump(dns, fh)

    def port_open(self, ip, port, timeout=2.5):
        self.knocked.append((ip, port))
        return (ip, port) in OPEN

    def __enter__(self):
        self.patches = [mock.patch.dict(os.environ, {"SECAGENT_DNS_OVERRIDES": self.dns_path, "SECAGENT_CT_FILE": self.ct_path}),
                        mock.patch.object(bs, "cert_info", lambda ip, host, *a, **k: CERTS.get(ip)),
                        mock.patch.object(bs, "port_open", self.port_open),
                        mock.patch.object(bs.recon, "which_available", lambda ctx: {}),   # don't run the real recon tools in tests
                        mock.patch.object(bs, "page", lambda ip, host, https, *a, **k: PAGES.get(ip, ""))]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *a):
        for p in reversed(self.patches):
            p.stop()


def scan(raw="domain://shop.test"):
    t = detect(raw)
    ctx = ScanContext(target=t, level=Level.PASSIVE, workdir=tempfile.mkdtemp(), options={}, log=lambda m: None)
    return {f.rule_id + "|" + f.location: f for f in bs.BuiltinSurface().run(ctx)}, ctx


class SurfaceTest(unittest.TestCase):
    def test_target(self):
        t = detect("domain://Shop.Test")
        self.assertEqual((t.kind, t.host, t.raw), ("domain", "shop.test", "domain://shop.test"))
        for bad in ("domain://", "domain://nodot", "domain://-x.com", "domain://a..b.com", "domain://a b.com"):
            with self.assertRaises(ValueError):
                bs.parse_target(bad)
        self.assertIn("builtin-surface", by_name())

    def test_finds_everything_planted(self):
        with FakeWorld() as w:
            got, ctx = scan()
        rules = {k.split("|")[0] for k in got}
        self.assertTrue({"surface.subdomain", "surface.takeover", "surface.dangling-cname", "surface.cert-expired",
                         "surface.cert-expiring", "surface.cert-untrusted", "surface.open-port", "surface.internal-name-exposed"} <= rules)
        self.assertIn("surface.takeover|blog.shop.test", got)
        self.assertIn("surface.dangling-cname|promo.shop.test", got)
        self.assertIn("surface.cert-expired|pos2023.shop.test", got)
        self.assertEqual(got["surface.cert-expiring|dev.shop.test"].severity.label, "medium")   # 5 days left
        self.assertEqual(got["surface.open-port|dev.shop.test:2375"].severity.label, "critical")
        self.assertEqual(got["surface.open-port|shop.test:22"].severity.label, "info")
        self.assertIn("surface.internal-name-exposed|dev.shop.test", got)
        # the expired certificate isn't also reported as untrusted; the CA error on dev is
        self.assertNotIn("surface.cert-untrusted|pos2023.shop.test", got)
        self.assertIn("surface.cert-untrusted|dev.shop.test", got)
        # only names under the domain were touched
        self.assertFalse(any("other-company" in k for k in got))
        self.assertTrue(all(ip.startswith("198.51.100.") for ip, _ in w.knocked))
        self.assertFalse(any(k.endswith("|api.shop.test") for k in got))           # common name that doesn't exist
        self.assertTrue(any("nothing sent" in n for n in ctx.options["engine_notes"]))

    def test_quiet_domain(self):
        with FakeWorld({"shop.test": {"ips": ["198.51.100.10"]}}):
            got, _ = scan()
        self.assertEqual({k for k in got if not k.startswith("surface.subdomain")}, {"surface.open-port|shop.test:22"})

    def test_ct_log_down_is_a_note(self):
        with FakeWorld() as w, mock.patch.dict(os.environ, {"SECAGENT_CT_FILE": ""}), \
                mock.patch("urllib.request.urlopen", side_effect=OSError("down")):
            got, ctx = scan()
        self.assertTrue(any("crt.sh" in n for n in ctx.options["engine_notes"]))
        self.assertIn("surface.subdomain|dev.shop.test", got)                      # still found through common names
        self.assertNotIn("surface.subdomain|pos2023.shop.test", got)                   # only the certificate log knew it

    def test_needs_confirmation(self):
        from secagent.agent import ScanOptions, run_scan
        from secagent.scope import AuthorizationError
        with self.assertRaises(AuthorizationError):
            run_scan("domain://shop.test", ScanOptions(), log=lambda m: None)


class ChangeAlertTest(unittest.TestCase):
    def test_worth_alert(self):
        new = [{"fingerprint": "a", "severity": "info", "rule_id": "surface.subdomain", "title": "Live name: x", "location": "x"},
               {"fingerprint": "b", "severity": "low", "rule_id": "surface.internal-name-exposed", "title": "t", "location": "x"},
               {"fingerprint": "c", "severity": "high", "rule_id": "surface.open-port", "title": "Redis", "location": "x:6379"}]
        self.assertEqual([x["fingerprint"] for x in diffing.worth_alert(new, "high")], ["c", "a"])
        self.assertEqual([x["fingerprint"] for x in diffing.worth_alert(new, "high", changes=False)], ["c"])


try:
    from fastapi.testclient import TestClient
except ImportError:  # pragma: no cover
    TestClient = None


@unittest.skipIf(TestClient is None, "web extras not installed")
class WatchScheduleTest(unittest.TestCase):
    H = {"X-Requested-With": "secagent"}

    @classmethod
    def setUpClass(cls):
        from secagent.web.app import create_app
        cls.hits = []
        test = cls

        class Hook(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                test.hits.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass
        cls.hook = http.server.HTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=cls.hook.serve_forever, daemon=True).start()
        cls.env = mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": "correct horse battery", "SECAGENT_NO_DOCKER": "1",
                                               "SA_TEST_HOOK": f"http://127.0.0.1:{cls.hook.server_address[1]}/"})
        cls.env.start()
        cls.world = FakeWorld({k: v for k, v in DNS.items() if k != "pos2023.shop.test"}).__enter__()
        cls.app = create_app(tempfile.mkdtemp(), 1, run_scheduler=False)
        cls.c = TestClient(cls.app)
        cls.c.post("/api/login", json={"password": "correct horse battery"}, headers=cls.H)

    @classmethod
    def tearDownClass(cls):
        cls.world.__exit__()
        cls.env.stop()
        cls.hook.shutdown()

    def wait(self, i):
        for _ in range(120):
            s = self.c.get(f"/api/scans/{i}").json()
            if s["status"] not in ("queued", "running"):
                time.sleep(0.5)
                return self.c.get(f"/api/scans/{i}").json()
            time.sleep(0.5)
        self.fail("scan did not finish")

    def hits_after(self, n, patience=10):
        """Alerts go out just after a run is marked done, so give them a moment."""
        for _ in range(patience * 10):
            if len(self.hits) >= n:
                break
            time.sleep(0.1)
        return list(self.hits)

    def test_new_subdomain_alert(self):
        body = {"name": "shop surface", "target_type": "domain", "target": "https://Shop.test/", "freq": "daily", "at_time": "03:00",
                "tz": "Asia/Karachi", "alert": {"min_severity": "critical", "webhook_env": "SA_TEST_HOOK"}}
        self.assertIn("confirm", self.c.post("/api/schedules", json=body, headers=self.H).json()["error"])
        r = self.c.post("/api/schedules", json={**body, "confirmed": True, "run_now": True}, headers=self.H).json()
        sid = r["id"]
        sched = self.c.get(f"/api/schedules/{sid}").json()
        self.assertEqual(sched["target"], "domain://shop.test")
        self.assertTrue(sched["alert"]["changes"])
        s1 = self.wait(r["first_scan"])
        self.assertEqual(s1["status"], "done", s1.get("error"))
        first = self.hits_after(1)
        self.assertEqual(len(first), 1)                       # the Docker API on dev is critical; no list of today's names
        self.assertNotIn("subdomain", first[0]["text"].split("\n")[0])
        self.world.set(DNS)                                   # pos2023.shop.test appears
        s2 = self.wait(self.c.post(f"/api/schedules/{sid}/run", headers=self.H).json()["id"])
        self.assertEqual(s2["status"], "done")
        self.assertEqual(len(self.hits_after(2)), 2)
        self.assertIn("1 new subdomain", json.dumps(self.hits[1]))
        self.assertIn("pos2023.shop.test", json.dumps(self.hits[1]))
        s3 = self.wait(self.c.post(f"/api/schedules/{sid}/run", headers=self.H).json()["id"])
        self.assertEqual(s3["status"], "done")
        self.assertEqual(len(self.hits_after(3, 3)), 2)      # nothing changed, no alert
        self.c.put(f"/api/schedules/{sid}", json={**body, "confirmed": True, "alert": {**body["alert"], "changes": False}}, headers=self.H)
        self.assertFalse(self.c.get(f"/api/schedules/{sid}").json()["alert"]["changes"])


@unittest.skipUnless(os.environ.get("SECAGENT_LIVE_SURFACELAB"),
                     "set SECAGENT_LIVE_SURFACELAB=/path/to/dns.json,/path/to/ct.json for the Docker practice domain")
class LiveLabTest(unittest.TestCase):
    def test_practice_domain(self):
        dns, ct = os.environ["SECAGENT_LIVE_SURFACELAB"].split(",")
        with mock.patch.dict(os.environ, {"SECAGENT_DNS_OVERRIDES": dns, "SECAGENT_CT_FILE": ct}):
            got, _ = scan("domain://shop-practice.test")
        for k in ("surface.takeover|blog.shop-practice.test", "surface.dangling-cname|promo.shop-practice.test",
                  "surface.cert-expired|old-shop.shop-practice.test", "surface.open-port|dev.shop-practice.test:6379",
                  "surface.open-port|staging.shop-practice.test:6379"):
            self.assertIn(k, got)


if __name__ == "__main__":
    unittest.main()
