"""Round 20: professional recon tools (subfinder, amass, dnsx, httpx, naabu) feeding the domain scan."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from secagent.engines import recon
from secagent.engines import builtin_surface as bs
from secagent.engines import ScanContext
from secagent.models import Level
from secagent.target import detect


class ParseTest(unittest.TestCase):
    def test_subfinder(self):
        out = "api.shop.test\nmail.shop.test\nevil.other.com\n{\"host\":\"vpn.shop.test\"}\nnot a host"
        self.assertEqual(recon.parse_subfinder(out, "shop.test"), {"api.shop.test", "mail.shop.test", "vpn.shop.test"})

    def test_amass_text_and_json(self):
        out = "www.shop.test (FQDN) --> a_record --> 1.2.3.4\n{\"name\":\"api.shop.test\"}\nx.other.com (FQDN)"
        self.assertEqual(recon.parse_amass(out, "shop.test"), {"www.shop.test", "api.shop.test"})

    def test_dnsx(self):
        out = ('{"host":"a.shop.test.","a":["1.2.3.4"],"cname":["x.github.io."],"status_code":"NOERROR"}\n'
               '{"host":"b.shop.test","status_code":"NXDOMAIN"}\nnot json')
        d = recon.parse_dnsx(out)
        self.assertEqual(d["a.shop.test"], {"ips": ["1.2.3.4"], "cname": "x.github.io", "nxdomain": False})
        self.assertTrue(d["b.shop.test"]["nxdomain"])

    def test_httpx(self):
        out = '{"input":"http://a.shop.test","title":"Shop","webserver":"nginx/1.25","tech":["Nginx:1.25","PHP"],"status_code":200}'
        d = recon.parse_httpx(out)
        self.assertEqual(d["a.shop.test"]["tech"], ["Nginx:1.25", "PHP"])
        self.assertEqual(d["a.shop.test"]["webserver"], "nginx/1.25")

    def test_naabu(self):
        self.assertEqual(recon.parse_naabu('{"ip":"1.1.1.1","port":443}\n{"ip":"1.1.1.1","port":22}\n2.2.2.2:8080'),
                         {"1.1.1.1": [443, 22], "2.2.2.2": [8080]})

    def test_httpx_name_collision(self):
        # a local "httpx" that is the Python HTTP client (prints Usage on -version) must be rejected
        d = tempfile.mkdtemp()
        fake = os.path.join(d, "httpx")
        with open(fake, "w") as fh:
            fh.write("#!/bin/sh\necho 'Usage: httpx [OPTIONS] URL' >&2\nexit 2\n")
        os.chmod(fake, 0o755)
        recon._verified.clear()
        with mock.patch.dict(os.environ, {"PATH": d}):
            self.assertFalse(recon._is_real_tool("httpx"))
        recon._verified.clear()


class IntegrationTest(unittest.TestCase):
    """The surface scan uses the tools when they're there; everything is mocked so no tool actually runs."""

    def scan(self, tools, **mocks):
        import json as _json
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "ct.json"), "w") as fh:
            fh.write("[]")
        with open(os.path.join(d, "dns.json"), "w") as fh:
            _json.dump({"shop.test": {"ips": ["203.0.113.1"]}}, fh)
        ctx = ScanContext(target=detect("domain://shop.test"), level=Level.PASSIVE, workdir=tempfile.mkdtemp(),
                          log=lambda m: None, options={})
        base = {"which_available": lambda ctx: {t: "docker" for t in tools}, "subfinder": lambda dom, ctx: set(),
                "amass": lambda dom, ctx: set(), "dnsx": lambda names, ctx: {}, "httpx": lambda hosts, ctx: {},
                "naabu": lambda ip, ctx, top=1000: []}
        base.update(mocks)
        with mock.patch.dict(os.environ, {"SECAGENT_CT_FILE": os.path.join(d, "ct.json"), "SECAGENT_DNS_OVERRIDES": os.path.join(d, "dns.json")}), \
                mock.patch.object(bs, "cert_info", lambda *a, **k: None), \
                mock.patch.object(bs, "port_open", lambda *a, **k: False), \
                mock.patch.object(bs, "page", lambda *a, **k: ""), \
                mock.patch.multiple(bs.recon, **{k: mock.Mock(side_effect=v) for k, v in base.items()}):
            found = bs.BuiltinSurface().run(ctx)
        return {f.rule_id + "|" + f.location: f for f in found}, ctx

    def test_subfinder_adds_names_and_dnsx_resolves(self):
        got, ctx = self.scan(
            ["subfinder", "dnsx"],
            subfinder=lambda dom, ctx: {"hidden.shop.test", "api.shop.test"},
            dnsx=lambda names, ctx: {"hidden.shop.test": {"ips": ["203.0.113.5"], "cname": None, "nxdomain": False},
                                     "shop.test": {"ips": ["203.0.113.1"], "cname": None, "nxdomain": False}})
        self.assertIn("surface.subdomain|hidden.shop.test", got)
        self.assertIn("surface.subdomain|shop.test", got)
        self.assertTrue(any("subfinder" in n for n in ctx.options["engine_notes"]))

    def test_httpx_tech_finding(self):
        got, _ = self.scan(
            ["dnsx", "httpx"],
            dnsx=lambda names, ctx: {"shop.test": {"ips": ["203.0.113.1"], "cname": None, "nxdomain": False}},
            httpx=lambda hosts, ctx: {"shop.test": {"title": "Shop", "webserver": "nginx/1.25",
                                                    "tech": ["WordPress", "PHP:8.1", "Nginx:1.25"], "status": 200}})
        tech = got.get("surface.tech|shop.test")
        self.assertIsNotNone(tech)
        self.assertIn("WordPress", tech.title)
        self.assertIn("PHP:8.1", tech.evidence)

    def test_naabu_ports(self):
        got, _ = self.scan(
            ["dnsx", "naabu"],
            dnsx=lambda names, ctx: {"shop.test": {"ips": ["93.184.216.34"], "cname": None, "nxdomain": False}},
            naabu=lambda ip, ctx, top=1000: [22, 6379, 8080])
        self.assertEqual(got["surface.open-port|shop.test:6379"].severity.label, "high")    # Redis, risky
        self.assertEqual(got["surface.open-port|shop.test:22"].severity.label, "info")
        self.assertIn("surface.open-port|shop.test:8080", got)                               # extra port naabu found

    def test_no_tools_still_works(self):
        got, ctx = self.scan([])      # nothing installed: falls back to the built-in checks, still finds the domain
        self.assertIn("surface.subdomain|shop.test", got)


@unittest.skipUnless(shutil.which("docker") and not os.environ.get("SECAGENT_NO_DOCKER")
                     and subprocess.run(["docker", "image", "inspect", recon._docker_ref("naabu")], capture_output=True).returncode == 0,
                     "needs the naabu/httpx images pulled")
class LiveReconTest(unittest.TestCase):
    """naabu and httpx run against a local web server (no outbound internet needed)."""

    @classmethod
    def setUpClass(cls):
        subprocess.run(["docker", "rm", "-f", "sa-recontest"], capture_output=True)
        r = subprocess.run(["docker", "run", "-d", "--name", "sa-recontest", "-p", "127.0.0.1:8080:80", "nginx:alpine"],
                           capture_output=True)
        cls.ok = r.returncode == 0
        import time
        time.sleep(2)

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["docker", "rm", "-f", "sa-recontest"], capture_output=True)

    def ctx(self):
        return types.SimpleNamespace(workdir=tempfile.mkdtemp(), use_docker=True, offline=False, rate=4.0)

    def test_naabu_and_httpx(self):
        self.assertTrue(self.ok)
        ports = recon.naabu("127.0.0.1", self.ctx(), top=1000, timeout=180)
        self.assertIn(8080, ports)
        probe = recon.httpx(["http://127.0.0.1:8080"], self.ctx(), timeout=120)
        self.assertTrue(any("nginx" in (v["webserver"] + str(v["tech"])).lower() for v in probe.values()))


if __name__ == "__main__":
    unittest.main()
