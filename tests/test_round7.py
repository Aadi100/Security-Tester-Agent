"""Round 7: cloud account checks (AWS, Google Cloud, Azure) and Prowler."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from secagent.engines import ScanContext, by_name
from secagent.engines.builtin_cloud import BuiltinCloud, Denied, Runner, _open_ports, check_aws, policy_is_public
from secagent.engines.external import Prowler, parse_prowler
from secagent.models import Level
from secagent.target import detect

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
READ_VERBS = ("list", "get-", "describe", "get_", "get ")


def ctx_for(raw, **o):
    return ScanContext(target=detect(raw), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None, options=o)


class TargetTest(unittest.TestCase):
    def test_detect(self):
        t = detect("aws://")
        self.assertEqual((t.kind, t.platform, t.meta["account"]), ("cloud", "aws", ""))
        self.assertEqual(detect("aws://prod-audit").meta["account"], "prod-audit")
        self.assertEqual(detect("gcp://demo-proj").platform, "gcp")
        self.assertEqual(detect("azure://0000-1111").platform, "azure")
        with self.assertRaises(ValueError):
            detect("not-a-cloud", "cloud")

    def test_needs_confirmation(self):
        from secagent.agent import ScanOptions, run_scan
        from secagent.scope import AuthorizationError
        with self.assertRaises(AuthorizationError):
            run_scan("aws://", ScanOptions(), log=lambda m: None)

    def test_registered(self):
        self.assertIn("builtin-cloud", by_name())
        self.assertIn("prowler", by_name())


class HelpersTest(unittest.TestCase):
    def test_policy_is_public(self):
        self.assertTrue(policy_is_public('{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject"}]}'))
        self.assertTrue(policy_is_public({"Statement": {"Effect": "Allow", "Principal": {"AWS": ["*"]}}}))
        self.assertFalse(policy_is_public({"Statement": [{"Effect": "Allow", "Principal": "*", "Condition": {"IpAddress": {}}}]}))
        self.assertFalse(policy_is_public({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"}}]}))
        self.assertFalse(policy_is_public("not json"))

    def test_open_ports(self):
        self.assertEqual(_open_ports(22, 22, "tcp"), ["SSH (22)"])
        self.assertEqual(_open_ports(None, None, "-1"), ["all ports"])
        self.assertEqual(_open_ports(443, 443, "tcp"), [])
        self.assertIn("Remote Desktop (3389)", _open_ports(1000, 5000, "tcp"))


class FakeAws(Runner):
    """Answers aws CLI calls from a table, like the real CLI's JSON output."""

    def __init__(self, table, deny=()):
        super().__init__("aws", "aws", [])
        self.table, self.deny, self.calls = table, deny, []

    def __call__(self, *args, ok_missing=()):
        key = " ".join(a for a in args if not a.startswith("--") and a not in ("us-east-1",))
        self.calls.append(args)
        if any(d in key for d in self.deny):
            raise Denied(key)
        for k in sorted(self.table, key=len, reverse=True):
            if key.startswith(k):
                v = self.table[k]
                if isinstance(v, str) and v.startswith("missing:"):
                    if v[8:] in ok_missing:
                        return None
                    raise RuntimeError(v)
                return v
        raise RuntimeError(f"unknown {key}")


AWS_TABLE = {
    "sts get-caller-identity": {"Account": "111122223333"},
    "iam get-account-summary": {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}},
    "iam get-account-password-policy": {"PasswordPolicy": {"MinimumPasswordLength": 8}},
    "iam list-users": {"Users": [{"UserName": "alice"}, {"UserName": "ci-bot"}]},
    "iam get-login-profile alice": {"LoginProfile": {"UserName": "alice"}},
    "iam get-login-profile ci-bot": "missing:NoSuchEntity",
    "iam list-mfa-devices alice": {"MFADevices": []},
    "iam list-access-keys alice": {"AccessKeyMetadata": []},
    "iam list-access-keys ci-bot": {"AccessKeyMetadata": [{"AccessKeyId": "AKIAOLDKEY1234567890", "Status": "Active",
                                                           "CreateDate": "2024-01-01T00:00:00Z"}]},
    "iam list-attached-user-policies alice": {"AttachedPolicies": [{"PolicyName": "AdministratorAccess"}]},
    "iam list-attached-user-policies ci-bot": {"AttachedPolicies": []},
    "s3control get-public-access-block": "missing:NoSuchPublicAccessBlockConfiguration",
    "s3api list-buckets": {"Buckets": [{"Name": "pub"}, {"Name": "acl"}, {"Name": "locked"}, {"Name": "loose"}]},
    "s3api get-public-access-block pub": "missing:NoSuchPublicAccessBlockConfiguration",
    "s3api get-public-access-block acl": "missing:NoSuchPublicAccessBlockConfiguration",
    "s3api get-public-access-block loose": "missing:NoSuchPublicAccessBlockConfiguration",
    "s3api get-public-access-block locked": {"PublicAccessBlockConfiguration": dict.fromkeys(
        ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)},
    "s3api get-bucket-policy-status pub": {"PolicyStatus": {"IsPublic": True}},
    "s3api get-bucket-policy-status": "missing:NoSuchBucketPolicy",
    "s3api get-bucket-acl acl": {"Grants": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]},
    "s3api get-bucket-acl": {"Grants": []},
    "ec2 describe-security-groups": {"SecurityGroups": [{"GroupName": "web", "GroupId": "sg-1", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}]},
    "cloudtrail describe-trails": {"trailList": [{"Name": "t1", "IsMultiRegionTrail": False}]},
    "cloudtrail get-trail-status": {"IsLogging": True},
    "ec2 get-ebs-encryption-by-default": {"EbsEncryptionByDefault": True},
    "rds describe-db-instances": {"DBInstances": [{"DBInstanceIdentifier": "orders", "PubliclyAccessible": True, "StorageEncrypted": False}]},
    "guardduty list-detectors": {"DetectorIds": []},
}


class AwsTest(unittest.TestCase):
    def test_finds_the_weak_settings(self):
        r = FakeAws(AWS_TABLE)
        rules = {f.rule_id.split(".")[-1] for f in check_aws(r, "us-east-1")}
        self.assertEqual(rules, {"root-no-mfa", "root-access-keys", "weak-password-policy", "user-no-mfa", "old-access-key",
                                 "user-admin", "s3-public-policy", "s3-public-acl", "s3-no-block", "sg-open", "no-cloudtrail",
                                 "rds-public", "rds-unencrypted", "guardduty-off"})
        for args in r.calls:
            self.assertTrue(any(v in " ".join(args) for v in READ_VERBS), args)       # only read calls

    def test_denied_checks_are_reported_not_guessed(self):
        r = FakeAws(AWS_TABLE, deny=("iam list-users", "guardduty"))
        rules = {f.rule_id.split(".")[-1] for f in check_aws(r, None)}
        self.assertNotIn("user-no-mfa", rules)
        self.assertNotIn("guardduty-off", rules)
        self.assertEqual(r.skipped, ["IAM users", "GuardDuty"])

    @unittest.skipUnless(os.environ.get("SECAGENT_LIVE_AWS"), "set SECAGENT_LIVE_AWS=1 with LocalStack and the aws CLI for a real run")
    def test_live_localstack(self):
        res = subprocess.run([sys.executable, "-m", "secagent", "scan", "aws://", "--i-own-this", "--only", "builtin-cloud",
                              "--out", tempfile.mkdtemp(), "--format", "json", "--fail-on", "never"], cwd=ROOT,
                             capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(res.returncode, 0, res.stderr)


class CliCloudBase(unittest.TestCase):
    def setUp(self):
        self.bin = tempfile.mkdtemp()
        for name in ("gcloud", "az"):
            shutil.copy(HERE / "fake_cloud_cli.py", os.path.join(self.bin, name))
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.log = os.path.join(self.bin, "calls.log")
        self.env = mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_CLOUD_LOG": self.log})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def calls(self):
        return Path(self.log).read_text().splitlines()


class GcpAzureTest(CliCloudBase):
    def test_gcp(self):
        found = BuiltinCloud().run(ctx_for("gcp://demo-proj"))
        rules = {f.rule_id for f in found}
        self.assertEqual(rules, {"cloud.gcp.project-public", "cloud.gcp.sa-owner", "cloud.gcp.bucket-public", "cloud.gcp.bucket-acl",
                                 "cloud.gcp.firewall-open", "cloud.gcp.sql-open", "cloud.gcp.sql-no-ssl", "cloud.gcp.old-sa-key"})
        fw = [f for f in found if f.rule_id == "cloud.gcp.firewall-open"]
        self.assertEqual([f.title for f in fw], ["Firewall rule allow-ssh opens SSH (22) to the internet"])
        self.assertTrue(all(c.split()[1] in ("projects", "storage", "compute", "sql", "iam") and
                            any(v in c for v in ("list", "get-iam-policy")) for c in self.calls()))

    def test_azure(self):
        ctx = ctx_for("azure://s1")
        found = BuiltinCloud().run(ctx)
        rules = {f.rule_id for f in found}
        self.assertEqual(rules, {"cloud.azure.storage-public", "cloud.azure.storage-http", "cloud.azure.storage-tls",
                                 "cloud.azure.nsg-open", "cloud.azure.sql-open", "cloud.azure.sql-tls", "cloud.azure.kv-purge",
                                 "cloud.azure.defender-off"})
        self.assertTrue(all("--subscription s1" in c for c in self.calls()))

    def test_azure_denied(self):
        with mock.patch.dict(os.environ, {"FAKE_CLOUD_DENY": "keyvault"}):
            ctx = ctx_for("azure://s1")
            rules = {f.rule_id for f in BuiltinCloud().run(ctx)}
        self.assertNotIn("cloud.azure.kv-purge", rules)
        self.assertTrue(any("key vaults" in n and "can't read" in n for n in ctx.options["engine_notes"]))

    def test_needs_project(self):
        from secagent.engines.base import EngineSkipped
        with self.assertRaises(EngineSkipped):
            BuiltinCloud().run(ctx_for("gcp://"))

    def test_cli_end_to_end(self):
        out = tempfile.mkdtemp()
        r = subprocess.run([sys.executable, "-m", "secagent", "scan", "azure://s1", "--i-own-this", "--only", "builtin-cloud",
                            "--out", out, "--format", "json,html,sarif", "--fail-on", "never"], cwd=ROOT, capture_output=True,
                           text=True, env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(Path(out, "report.json").read_text())
        self.assertEqual(data["target"]["kind"], "cloud")
        self.assertGreaterEqual(len(data["findings"]), 8)
        self.assertTrue(Path(out, "report.html").exists())


class ProwlerTest(unittest.TestCase):
    SAMPLE = json.loads((HERE / "fixtures" / "prowler-localstack.ocsf.json").read_text())

    def test_parse_real_output(self):
        found = parse_prowler(self.SAMPLE)
        by = {f.rule_id: f for f in found}
        self.assertIn("prowler.s3_bucket_public_access", by)
        self.assertEqual(str(by["prowler.s3_bucket_public_access"].severity.name).lower(), "critical")
        snap = by["prowler.ec2_ebs_snapshots_encrypted"]
        self.assertIn("fails on 12 resources", snap.title)              # grouped, not 12 separate findings
        self.assertFalse(any(f.rule_id.startswith("prowler.") and "PASS" in f.title for f in found))
        self.assertNotIn("**", by["prowler.s3_bucket_public_access"].description)

    def test_engine_command(self):
        seen = {}

        def fake_exec(self, ctx, args, *, mounts=None, env=None, docker_args=None, **kw):
            seen.update(args=args, env=env, docker_args=docker_args)
            Path(next(iter(mounts)), "prowler.ocsf.json").write_text(json.dumps(ProwlerTest.SAMPLE))
        home = tempfile.mkdtemp()
        os.makedirs(os.path.join(home, ".aws"))
        with mock.patch.object(Prowler, "exec", fake_exec), mock.patch.object(Prowler, "using_docker", lambda s: True), \
                mock.patch.dict(os.environ, {"HOME": home, "AWS_ACCESS_KEY_ID": "AKIAEXAMPLE", "AWS_SECRET_ACCESS_KEY": "s3cr3t"}):
            found = Prowler().run(ctx_for("aws://audit"))
        self.assertTrue(found)
        self.assertEqual(seen["args"][:3], ["aws", "--profile", "audit"])
        self.assertIn(f"{home}/.aws:/home/prowler/.aws:ro", seen["docker_args"])
        self.assertEqual(seen["env"]["AWS_SECRET_ACCESS_KEY"], "s3cr3t")          # passed by name with -e, never in argv
        self.assertNotIn("s3cr3t", " ".join(seen["args"] + seen["docker_args"]))


if __name__ == "__main__":
    unittest.main()


try:
    from fastapi.testclient import TestClient
except Exception:  # noqa: BLE001
    TestClient = None


@unittest.skipIf(TestClient is None, "web and dev extras not installed")
class WebCloudTest(CliCloudBase):
    H = {"X-Requested-With": "secagent"}

    def test_cloud_scan_from_web(self):
        import time
        from secagent.web.app import create_app
        with mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": "correct horse battery", "SECAGENT_NO_DOCKER": "1"}):
            c = TestClient(create_app(tempfile.mkdtemp(), 1, run_scheduler=False))
            c.post("/api/login", json={"password": "correct horse battery"}, headers=self.H)
            post = lambda **d: c.post("/api/scans", data={"target_type": "cloud", "profile": "quick", **d}, headers=self.H)
            self.assertIn("confirm", post(target="azure://s1").json()["error"])
            self.assertEqual(post(target="azure://", confirmed="true").status_code, 400)
            self.assertEqual(post(target="ftp://x", confirmed="true").status_code, 400)
            r = post(target="azure://s1", confirmed="true")
            self.assertEqual(r.status_code, 200, r.text)
            sid = r.json()["id"]
            for _ in range(100):
                s = c.get(f"/api/scans/{sid}", headers=self.H).json()
                if s["status"] not in ("queued", "running"):
                    break
                time.sleep(0.2)
            self.assertEqual(s["status"], "done", s.get("error"))
            self.assertEqual(s["kind"], "cloud")
            self.assertGreaterEqual(sum(s["counts"].values()), 8)
