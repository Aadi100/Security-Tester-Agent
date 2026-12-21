"""Round 10: Kubernetes cluster checks (built-in kubectl checks and Trivy's k8s scanner)."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from secagent.engines import EngineSkipped, ScanContext, by_name
from secagent.engines.builtin_cloud import BuiltinCloud, check_k8s_workload
from secagent.engines.external import Prowler, TrivyK8s, is_k8s_builtin, parse_trivy_k8s
from secagent.models import Level, Severity
from secagent.target import detect

HERE = Path(__file__).resolve().parent
FIX = HERE / "fixtures"


def ctx_for(raw, **o):
    return ScanContext(target=detect(raw), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None, options=o)


def pod(spec, kind="Deployment", ns="shop", name="web"):
    return {"kind": kind, "metadata": {"namespace": ns, "name": name}, "spec": {"template": {"spec": spec}}}


class TargetTest(unittest.TestCase):
    def test_detect(self):
        t = detect("k8s://")
        self.assertEqual((t.kind, t.platform, t.meta["account"]), ("cloud", "k8s", ""))
        self.assertEqual(detect("k8s://arn:aws:eks:us-east-1:1:cluster/prod").meta["account"], "arn:aws:eks:us-east-1:1:cluster/prod")
        self.assertEqual(detect("k8s://admin@kind-dev").meta["account"], "admin@kind-dev")
        with self.assertRaises(ValueError):
            detect("k8s://bad name; rm -rf", "cloud")

    def test_needs_confirmation(self):
        from secagent.agent import ScanOptions, run_scan
        from secagent.scope import AuthorizationError
        with self.assertRaises(AuthorizationError):
            run_scan("k8s://", ScanOptions(), log=lambda m: None)

    def test_engines(self):
        self.assertIn("trivy-k8s", by_name())


class WorkloadTest(unittest.TestCase):
    def rules(self, spec):
        return {f.rule_id.split(".")[-1] for f in check_k8s_workload(pod(spec))}

    def test_risky_pod(self):
        spec = {"hostNetwork": True, "hostPID": True,
                "volumes": [{"name": "s", "hostPath": {"path": "/var/run/docker.sock"}}, {"name": "e", "hostPath": {"path": "/etc"}}],
                "containers": [{"name": "app", "image": "nginx",
                                "securityContext": {"privileged": True, "capabilities": {"add": ["SYS_ADMIN"]}},
                                "env": [{"name": "DB_PASSWORD", "value": "hunter2-not-real"}]}]}
        self.assertEqual(self.rules(spec), {"host-namespaces", "runtime-socket", "sensitive-hostpath", "privileged", "dangerous-caps",
                                            "secret-in-env", "no-limits", "mutable-image"})   # privileged already says more than hardening

    def test_hardened_pod_is_quiet(self):
        spec = {"securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{"name": "app", "image": "nginx:1.27.3",
                                "resources": {"limits": {"memory": "128Mi"}},
                                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                    "capabilities": {"drop": ["ALL"]}},
                                "env": [{"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "pw"}}}]}]}
        self.assertEqual(self.rules(spec), set())

    def test_secret_values_never_in_report(self):
        spec = {"containers": [{"name": "app", "image": "x:1", "env": [{"name": "STRIPE_KEY", "value": "sk_live_not_a_real_key_123456"}]}]}
        text = json.dumps([f.__dict__ for f in check_k8s_workload(pod(spec))], default=str)
        self.assertIn("STRIPE_KEY", text)
        self.assertNotIn("sk_live_not_a_real_key", text)


class ClusterTest(unittest.TestCase):
    """Runs the whole engine against a pretend kubectl serving a real practice cluster's answers."""

    def setUp(self):
        self.bin = tempfile.mkdtemp()
        shutil.copy(HERE / "fake_kubectl.py", os.path.join(self.bin, "kubectl"))
        os.chmod(os.path.join(self.bin, "kubectl"), 0o755)
        self.log = os.path.join(self.bin, "calls.log")
        self.env = mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_KUBE_LOG": self.log,
                                                "FAKE_KUBE_DATA": str(FIX / "kubectl-practice.json")})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def calls(self):
        return Path(self.log).read_text().splitlines()

    def test_finds_every_planted_issue(self):
        found = BuiltinCloud().run(ctx_for("k8s://practice"))
        rules = {f.rule_id.split(".")[-1] for f in found}
        for r in ("host-namespaces", "runtime-socket", "privileged", "dangerous-caps", "secret-in-env", "broad-binding",
                  "sa-cluster-admin", "wildcard-role", "no-network-policy", "service-exposed", "old-version", "mutable-image"):
            self.assertIn(r, rules)
        self.assertFalse([f for f in found if "secure" in f.location and f.severity >= Severity.MEDIUM],
                         "the hardened namespace should be clean")
        for c in self.calls():
            self.assertTrue(c.split()[1] in ("version", "get"), c)            # only read calls
            self.assertIn("--context practice", c)
            self.assertNotIn("secrets", c.split()[2:3])                     # never lists Secret objects

    def test_trivy_and_builtin_merge_into_one_finding(self):
        from secagent.triage import merge
        found = BuiltinCloud().run(ctx_for("k8s://")) + parse_trivy_k8s(json.loads((FIX / "trivy-k8s-practice.json").read_text()))
        merged = {f.rule_id: f for f in merge(found)}
        for r in ("runtime-socket", "privileged", "host-namespaces", "dangerous-caps", "wildcard-role"):
            self.assertEqual(merged[f"cloud.k8s.{r}"].engines, ["builtin-cloud", "trivy-k8s"], r)
            self.assertEqual(merged[f"cloud.k8s.{r}"].confidence, "high")

    def test_denied_kinds_are_skipped_not_guessed(self):
        os.environ["FAKE_KUBE_DENY"] = "clusterrolebindings"
        ctx = ctx_for("k8s://")
        found = BuiltinCloud().run(ctx)
        rules = {f.rule_id.split(".")[-1] for f in found}
        self.assertNotIn("sa-cluster-admin", rules)
        self.assertIn("privileged", rules)
        self.assertTrue(any("clusterrolebindings" in n or "cluster role bindings" in n.lower() for n in ctx.options.get("engine_notes", [])),
                        ctx.options.get("engine_notes"))

    def test_unreachable_cluster(self):
        os.environ["FAKE_KUBE_DOWN"] = "1"
        with self.assertRaises(EngineSkipped):
            BuiltinCloud().run(ctx_for("k8s://"))


class TrivyK8sTest(unittest.TestCase):
    def test_parse_practice_cluster(self):
        found = parse_trivy_k8s(json.loads((FIX / "trivy-k8s-practice.json").read_text()))
        titles = " ".join(f.title for f in found)
        self.assertIn("docker.sock", titles)
        self.assertIn("shop/do-anything", titles)
        self.assertFalse([f for f in found if "kube-system" in f.location])

    def test_builtin_roles_left_out(self):
        self.assertTrue(is_k8s_builtin({"Namespace": "", "Name": "system:controller:job-controller"}))
        self.assertTrue(is_k8s_builtin({"Namespace": "", "Name": "cluster-admin"}))
        self.assertTrue(is_k8s_builtin({"Namespace": "", "Name": "k3s-cloud-controller-manager"}))
        self.assertTrue(is_k8s_builtin({"Namespace": "kube-system", "Name": "coredns"}))
        self.assertFalse(is_k8s_builtin({"Namespace": "", "Name": "secret-reader"}))
        self.assertFalse(is_k8s_builtin({"Namespace": "shop", "Name": "system:odd-but-yours"}))

    def test_command_is_read_only_and_mounts_kubeconfig_read_only(self):
        kc = Path(tempfile.mkdtemp()) / "config"
        kc.write_text("apiVersion: v1\nclusters:\n- cluster: {server: 'https://127.0.0.1:6443'}\n  name: c\n")
        seen = {}

        def fake_exec(ctx, args, **kw):
            seen.update(args=args, **kw)
            return mock.Mock(stdout=json.dumps({"ClusterName": "c", "Resources": []}))

        eng = TrivyK8s()
        with mock.patch.dict(os.environ, {"KUBECONFIG": str(kc)}), mock.patch.object(eng, "using_docker", return_value=True), \
                mock.patch.object(eng, "exec", side_effect=fake_exec):
            self.assertEqual(eng.run(ctx_for("k8s://dev")), [])
        self.assertIn("--disable-node-collector", seen["args"])
        self.assertEqual(seen["args"][-1], "dev")
        self.assertNotIn("--context", seen["args"])
        self.assertIn(f"{kc}:/kube/config:ro", seen["docker_args"])
        self.assertIn("host", seen["docker_args"])                      # cluster on 127.0.0.1
        self.assertEqual(seen["env"]["TRIVY_DISABLE_TELEMETRY"], "true")

    def test_file_paths_in_kubeconfig_are_embedded_for_docker(self):
        d = Path(tempfile.mkdtemp())
        shutil.copy(HERE / "fake_kubectl.py", d / "kubectl"); os.chmod(d / "kubectl", 0o755)
        kc = d / "config"
        kc.write_text("apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority: /home/me/ca.crt\n    server: https://10.0.0.1:6443\n  name: c\n")
        seen = {}

        def fake_exec(ctx, args, **kw):
            mount = kw["docker_args"][1].split(":/kube/config")[0]
            seen.update(mount=mount, text=Path(mount).read_text(), mode=os.stat(mount).st_mode & 0o777, args=kw["docker_args"])
            return mock.Mock(stdout=json.dumps({"Resources": []}))

        eng = TrivyK8s()
        with mock.patch.dict(os.environ, {"KUBECONFIG": str(kc), "PATH": f"{d}{os.pathsep}{os.environ['PATH']}"}), \
                mock.patch.object(eng, "using_docker", return_value=True), mock.patch.object(eng, "exec", side_effect=fake_exec):
            eng.run(ctx_for("k8s://"))
        self.assertNotEqual(seen["mount"], str(kc))
        self.assertIn("certificate-authority-data", seen["text"])
        self.assertEqual(seen["mode"], 0o600)
        self.assertFalse(os.path.exists(seen["mount"]))              # the copy with credentials is deleted
        self.assertNotIn("host", seen["args"])                         # remote cluster: normal network

    def test_skips_other_clouds(self):
        with self.assertRaises(EngineSkipped):
            TrivyK8s().run(ctx_for("aws://"))
        self.assertFalse(Prowler().available(ctx_for("k8s://"))[0])


class WebTest(unittest.TestCase):
    def test_k8s_target_accepted_and_confirmed(self):
        from secagent.web.app import check_target
        from fastapi import HTTPException
        self.assertEqual(check_target("cloud", "k8s://"), "k8s://")
        self.assertEqual(check_target("cloud", "k8s://arn:aws:eks:us-east-1:1:cluster/prod"), "k8s://arn:aws:eks:us-east-1:1:cluster/prod")
        with self.assertRaises(HTTPException):
            check_target("cloud", "k8s://x; whoami")


if __name__ == "__main__":
    unittest.main()
