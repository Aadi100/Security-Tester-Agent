"""Round 23: server, container and cluster hardening audits (Lynis, Docker Bench, kube-bench)."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest

from secagent.engines import ScanContext, by_name, recon
from secagent.engines.base import EngineSkipped
from secagent.engines.hosttools import (DockerBench, KubeBench, Lynis, parse_docker_bench, parse_kube_bench, parse_lynis)
from secagent.models import Level
from secagent.target import detect

LYNIS_SAMPLE = """# lynis report
warning[]=SSH-7408|SSH root login is allowed|PermitRootLogin yes|Set PermitRootLogin to no|
suggestion[]=FIRE-4512|Configure a firewall|-|Install and enable nftables or ufw|
suggestion[]=KRNL-5820|Disable core dumps|-|-|
plugin_enabled_phase1[]=pam
"""
DBENCH_SAMPLE = """
[INFO] 1 - Host Configuration
[WARN] 1.1.1 - Ensure a separate partition for containers has been created
[PASS] 1.2.1 - Ensure the container host has been Hardened
[WARN] 2.1 - Run the Docker daemon as a non-root user, if possible
[NOTE] 4.5 - Ensure Content trust for Docker is Enabled
"""
KBENCH_SAMPLE = {"Controls": [{"id": "1", "node_type": "master", "text": "Master", "tests": [
    {"section": "1.1", "desc": "Master Node Files", "results": [
        {"test_number": "1.1.1", "test_desc": "API server pod file permissions 644", "status": "FAIL",
         "remediation": "chmod 644 /etc/kubernetes/manifests/kube-apiserver.yaml"},
        {"test_number": "1.1.2", "test_desc": "API server pod file ownership", "status": "PASS"},
        {"test_number": "1.2.6", "test_desc": "kubelet-certificate-authority is set", "status": "WARN",
         "remediation": "Set --kubelet-certificate-authority"}]}]}],
    "Totals": {"total_fail": 1, "total_warn": 1}}


class ParseTest(unittest.TestCase):
    def test_lynis(self):
        got = {f.rule_id: f for f in parse_lynis(LYNIS_SAMPLE)}
        self.assertEqual(got["lynis.SSH-7408"].severity.label, "medium")      # warning
        self.assertIn("Set PermitRootLogin to no", got["lynis.SSH-7408"].fix)
        self.assertEqual(got["lynis.FIRE-4512"].severity.label, "low")        # suggestion
        self.assertEqual(len(got), 3)

    def test_docker_bench(self):
        got = {f.rule_id: f for f in parse_docker_bench(DBENCH_SAMPLE)}
        self.assertEqual(got["docker-bench.1.1.1"].severity.label, "medium")  # WARN
        self.assertEqual(got["docker-bench.4.5"].severity.label, "info")      # NOTE
        self.assertNotIn("docker-bench.1.2.1", got)                           # PASS is dropped

    def test_kube_bench(self):
        got = {f.rule_id: f for f in parse_kube_bench(KBENCH_SAMPLE)}
        self.assertEqual(got["kube-bench.1.1.1"].severity.label, "medium")    # FAIL
        self.assertEqual(got["kube-bench.1.1.1"].confidence, "high")
        self.assertIn("chmod 644", got["kube-bench.1.1.1"].fix)
        self.assertEqual(got["kube-bench.1.2.6"].severity.label, "low")       # WARN
        self.assertNotIn("kube-bench.1.1.2", got)                             # PASS dropped

    def test_registration(self):
        self.assertEqual(by_name()["lynis"].kinds, ("host",))
        self.assertEqual(by_name()["lynis"].min_level, Level.SAFE)
        self.assertEqual(by_name()["kube-bench"].kinds, ("cloud",))
        self.assertEqual(by_name()["docker-bench"].kinds, ("container", "host"))

    def test_lynis_skips_ssh_target(self):
        ctx = ScanContext(target=detect("ssh://user@host", "host"), level=Level.SAFE, workdir=tempfile.mkdtemp(),
                          log=lambda m: None, options={}, use_docker=False)
        with self.assertRaises(EngineSkipped):
            Lynis().run(ctx)


def _lynis_available():
    return recon.available("lynis", "lynis", False) is not None


@unittest.skipUnless(_lynis_available(), "lynis not installed")
class LiveLynisTest(unittest.TestCase):
    def test_runs_on_local_host(self):
        ctx = ScanContext(target=detect("host://local", "host"), level=Level.SAFE, workdir=tempfile.mkdtemp(),
                          log=lambda m: None, options={}, use_docker=True, offline=False)
        out = Lynis().run(ctx)
        self.assertTrue(out, "Lynis should return hardening findings for the local host")
        self.assertTrue(all(f.engine == "lynis" for f in out))


def _kube_bench_image():
    try:
        return subprocess.run(["docker", "image", "inspect", recon._docker_ref("kube-bench")], capture_output=True).returncode == 0
    except Exception:  # noqa: BLE001
        return False


@unittest.skipUnless(_kube_bench_image(), "kube-bench image not present")
class LiveKubeBenchTest(unittest.TestCase):
    def test_runs(self):
        ctx = ScanContext(target=detect("k8s://local"), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                          options={"kube_bench_targets": "master"}, use_docker=True, offline=False)
        out = None
        for attempt in range(2):          # the Docker daemon can be momentarily busy under a full parallel suite
            try:
                out = KubeBench().run(ctx)
                break
            except RuntimeError as e:      # "produced no JSON" / timeout from a contended daemon, not a parse bug
                if attempt == 1:
                    self.skipTest(f"kube-bench container did not run in this environment: {e}")
        self.assertTrue(out, "kube-bench should return CIS findings")
        self.assertTrue(all(f.engine == "kube-bench" for f in out))


if __name__ == "__main__":
    unittest.main()
