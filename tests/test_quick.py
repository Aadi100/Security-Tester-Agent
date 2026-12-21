"""Paste-a-URL scans: bare domains, unreachable sites, proxies, the internal-address guard and the opt-in deeper scan."""
from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from secagent import net
from secagent.agent import ScanOptions, run_scan
from secagent.cli import main as cli_main
from secagent.models import Level


def quiet(*_):
    pass


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class UnreachableTest(unittest.TestCase):
    def test_unreachable_site_is_never_graded_clean(self):
        res = run_scan(f"http://127.0.0.1:{free_port()}/", ScanOptions(use_docker=False, offline=True, only={"builtin-web"}), log=quiet)
        self.assertEqual(res.grade(), "?")
        self.assertIn("Could not scan", res.summary)
        self.assertIn("refused", res.incomplete)

    def test_cli_exit_code_and_bare_target(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("builtins.print"):
            rc = cli_main([f"http://127.0.0.1:{free_port()}/", "--no-docker", "--offline", "--out", d, "--only", "builtin-web"])
        self.assertEqual(rc, 2)


class ProxyTest(unittest.TestCase):
    def test_proxy_settings(self):
        px = "http://user:p%40ss@proxy.corp.test:3128"
        env = {"HTTPS_PROXY": px, "https_proxy": px, "NO_PROXY": "intranet.corp.test", "no_proxy": "intranet.corp.test"}
        with mock.patch.dict(os.environ, env, clear=False):
            self.assertIsNone(net.proxy_for("https", "127.0.0.1"))          # local addresses go direct
            self.assertIsNone(net.proxy_for("https", "intranet.corp.test"))
            host, port, auth = net.proxy_for("https", "shop.example.com")
            self.assertEqual((host, port), ("proxy.corp.test", 3128))
            import base64
            self.assertEqual(base64.b64decode(auth.split()[1]).decode(), "user:p@ss")

    def test_requests_go_through_the_proxy(self):
        seen = []
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)

        def serve():
            for _ in range(2):
                c, _ = srv.accept()
                data = c.recv(65536).decode()
                seen.append(data.split("\r\n", 1)[0])
                if data.startswith("CONNECT"):
                    c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                else:
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                c.close()
        threading.Thread(target=serve, daemon=True).start()
        proxy = f"http://127.0.0.1:{srv.getsockname()[1]}"
        with mock.patch.dict(os.environ, {"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "http_proxy": proxy, "https_proxy": proxy, "NO_PROXY": "", "no_proxy": ""}), \
                mock.patch.object(net, "_is_local", lambda h: False):
            http = net.SafeHttp({"shop.example.test"}, rate=50)
            r = http.get("http://shop.example.test/page")
            self.assertEqual((r.status, r.text), (200, "ok"))
            with self.assertRaises(OSError) as e:
                net.connect("shop.example.test", 443, 5)
            self.assertIn("proxy refused", str(e.exception))
        srv.close()
        self.assertEqual(seen, ["GET http://shop.example.test/page HTTP/1.1", "CONNECT shop.example.test:443 HTTP/1.1"])


try:
    from fastapi.testclient import TestClient
except Exception:
    TestClient = None


@unittest.skipIf(TestClient is None, "web and dev extras not installed")
class QuickScanApiTest(unittest.TestCase):
    H = {"X-Requested-With": "secagent"}

    @classmethod
    def setUpClass(cls):
        from secagent.fixtures import VulnerableApp
        from secagent.web.app import create_app
        cls.shop = VulnerableApp()
        cls.env = mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": "correct horse battery", "SECAGENT_NO_DOCKER": "1"})
        cls.env.start()
        cls.app = create_app(tempfile.mkdtemp(), 1, run_scheduler=False)
        cls.c = TestClient(cls.app)
        cls.c.post("/api/login", json={"password": "correct horse battery"}, headers=cls.H)

    @classmethod
    def tearDownClass(cls):
        cls.env.stop()
        cls.shop.stop()

    def wait(self, i):
        for _ in range(120):
            s = self.c.get(f"/api/scans/{i}").json()
            if s["status"] not in ("queued", "running"):
                return s
            time.sleep(1)
        self.fail("scan did not finish")

    def test_normalize(self):
        from fastapi import HTTPException
        from secagent.web.app import normalize_url
        self.assertEqual(normalize_url(" myshop.com "), "https://myshop.com")
        self.assertEqual(normalize_url("www.myshop.com/shop?x=1"), "https://www.myshop.com/shop?x=1")
        self.assertEqual(normalize_url("http://myshop.com"), "http://myshop.com")
        for bad in ("", "myshop", "ftp://myshop.com", "my shop.com", "javascript:alert(1)"):
            with self.assertRaises(HTTPException, msg=bad):
                normalize_url(bad)

    def test_internal_addresses_need_scope(self):
        for url in ("localhost:8080", "127.0.0.1", "http://169.254.169.254/latest/meta-data/", "10.0.0.5"):
            r = self.c.post("/api/quick-scan", json={"url": url}, headers=self.H)
            self.assertEqual(r.status_code, 400, url)
            self.assertIn("internal address", r.json()["error"])

    def test_quick_then_deeper(self):
        # a passive quick scan of a public site needs nothing but the address; the demo shop is local, so we
        # create its passive scan directly and check the opt-in step that follows
        sid = self.app.state.store.create_scan(self.shop.url + "/", "url", "passive", {"confirmed": False, "profile": "quick"})
        self.app.state.runner.submit(sid)
        self.assertEqual(self.wait(sid)["status"], "done")
        self.assertIn("confirm", self.c.post(f"/api/scans/{sid}/deeper", json={}, headers=self.H).json()["error"])
        r = self.c.post(f"/api/scans/{sid}/deeper", json={"confirmed": True}, headers=self.H).json()
        self.assertTrue(r["scope_added"])
        deep = self.wait(r["id"])
        self.assertEqual((deep["status"], deep["level"]), ("done", "safe"))
        rules = {f["rule_id"] for f in self.c.get(f"/api/scans/{r['id']}/findings").json()["findings"]}
        self.assertIn("web.exposed-env", rules)        # only the Safe level probes for exposed files
        self.assertEqual([x["host"] for x in self.c.get("/api/scope").json()], ["127.0.0.1"])

    def test_unreachable_quick_scan_fails_plainly(self):
        port = free_port()
        sid = self.app.state.store.create_scan(f"http://127.0.0.1:{port}/", "url", "passive", {"profile": "quick"})
        self.app.state.runner.submit(sid)
        s = self.wait(sid)
        self.assertEqual(s["status"], "failed")
        self.assertIn("Could not scan", s["error"])


if __name__ == "__main__":
    unittest.main()
