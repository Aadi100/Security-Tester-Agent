"""Cloud account checks (AWS, Google Cloud, Azure) through each provider's own command-line tool.

Read-only: every call lists or describes; nothing is created, changed or deleted. secagent uses whatever
credentials the CLI already has (an AWS profile or role, `gcloud auth`, `az login`), so give it a read-only
identity: AWS SecurityAudit or ViewOnlyAccess, Google "Security Reviewer" + "Viewer", Azure "Reader".
A check the identity isn't allowed to run is reported as skipped, never guessed.

Targets: aws:// (or aws://PROFILE), gcp://PROJECT_ID, azure://SUBSCRIPTION_ID, k8s:// (or k8s://KUBECONTEXT).
For Kubernetes give secagent a read-only identity too (the built-in "view" role plus read access to RBAC objects,
or a ClusterRole with get/list on everything); it never reads the contents of Secrets.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess

from ..models import Finding, Severity
from .base import Engine, EngineSkipped, ScanContext

CIS = "CIS cloud benchmark"
OPEN_PORTS = {22: "SSH", 3389: "Remote Desktop", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 6379: "Redis",
              27017: "MongoDB", 9200: "Elasticsearch", 5601: "Kibana", 23: "Telnet", 445: "SMB"}
CLI = {"aws": "aws", "gcp": "gcloud", "azure": "az", "k8s": "kubectl"}
KEY_AGE_DAYS = 90


class Denied(Exception):
    pass


def _F(cloud, rule, title, sev, resource, why, fix, cwe="CWE-284", ev="", conf="high") -> Finding:
    return Finding(rule_id=f"cloud.{cloud}.{rule}", title=title, severity=sev, engine="builtin-cloud", location=resource,
                   description=why, fix=fix, cwe=[cwe], owasp=["A02:2025 Security Misconfiguration"], evidence=ev,
                   confidence=conf, tags=["cloud", cloud])


class Runner:
    """Runs one CLI with JSON output. Permission errors become Denied so the check can be marked as skipped."""

    def __init__(self, cloud: str, binary: str, base: list[str], timeout: int = 120, log=print):
        self.cloud, self.bin, self.base, self.timeout, self.log = cloud, binary, base, timeout, log
        self.skipped: list[str] = []          # the identity isn't allowed to read these
        self.failed: list[str] = []           # the provider returned an error (service off in a region, not supported...)

    def __call__(self, *args: str, ok_missing: tuple[str, ...] = ()):
        p = subprocess.run([self.bin, *args, *self.base], capture_output=True, text=True, timeout=self.timeout,
                           env={**os.environ, "AWS_PAGER": "", "CLOUDSDK_CORE_DISABLE_PROMPTS": "1"})
        if p.returncode != 0:
            err = (p.stderr or p.stdout or "").strip()
            for m in ok_missing:
                if m in err:
                    return None
            if any(x in err for x in ("AccessDenied", "UnauthorizedOperation", "AuthorizationFailed", "PERMISSION_DENIED",
                                      "403", "does not have permission", "is not authorized", "Forbidden")):
                raise Denied(" ".join(args[:2]))
            raise RuntimeError(f"{self.bin} {' '.join(args[:2])}: {err.splitlines()[-1][:200] if err else p.returncode}")
        out = p.stdout.strip()
        return json.loads(out) if out else None

    def safe(self, what: str, *args: str, ok_missing: tuple[str, ...] = ()):
        try:
            return self(*args, ok_missing=ok_missing)
        except Denied:
            self.skipped.append(what)
        except (RuntimeError, ValueError):
            self.failed.append(what)
        return None


def _age_days(ts: str | None) -> int | None:
    if not ts:
        return None
    try:
        t = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=dt.timezone.utc)
        return (dt.datetime.now(dt.timezone.utc) - t).days
    except ValueError:
        return None


def _open_ports(from_port, to_port, proto) -> list[str]:
    if str(proto) in ("-1", "all", "*"):
        return ["all ports"]
    lo, hi = int(from_port or 0), int(to_port if to_port is not None else 65535)
    hits = [f"{n} ({p})" for p, n in OPEN_PORTS.items() if lo <= p <= hi]
    if not hits and hi - lo >= 1000:
        hits = [f"ports {lo}-{hi}"]
    return hits


# ---------------------------------------------------------------- AWS

def policy_is_public(doc) -> bool:
    """True if a bucket policy allows anyone (Principal "*") with no condition narrowing it."""
    try:
        d = json.loads(doc) if isinstance(doc, str) else (doc or {})
    except ValueError:
        return False
    stmts = d.get("Statement", [])
    for st in stmts if isinstance(stmts, list) else [stmts]:
        pr = st.get("Principal")
        anyone = pr == "*" or (isinstance(pr, dict) and ("*" in (pr.get("AWS") if isinstance(pr.get("AWS"), list) else [pr.get("AWS")])))
        if st.get("Effect") == "Allow" and anyone and not st.get("Condition"):
            return True
    return False

def check_aws(r: Runner, region: str | None) -> list[Finding]:
    out: list[Finding] = []
    ident = r("sts", "get-caller-identity")
    acct = ident.get("Account", "?")
    reg = ["--region", region] if region else []
    s = r.safe("root account settings", "iam", "get-account-summary")
    if s:
        m = s.get("SummaryMap", {})
        if m.get("AccountMFAEnabled") == 0:
            out.append(_F("aws", "root-no-mfa", "Root account has no MFA", Severity.CRITICAL, f"aws:{acct}:root",
                          "Anyone with the root password controls the whole account, including billing and closing it.",
                          "Turn on MFA for the root user (a hardware key if you can) and lock the password away.", "CWE-308"))
        if m.get("AccountAccessKeysPresent") == 1:
            out.append(_F("aws", "root-access-keys", "Root account has access keys", Severity.CRITICAL, f"aws:{acct}:root",
                          "A leaked root key gives full, unrestricted control of the account.",
                          "Delete the root access keys and use IAM roles or users with limited permissions.", "CWE-250"))
    pp = r.safe("password policy", "iam", "get-account-password-policy", ok_missing=("NoSuchEntity",))
    if pp is None and "password policy" not in r.skipped:
        out.append(_F("aws", "no-password-policy", "No IAM password policy", Severity.MEDIUM, f"aws:{acct}:iam",
                      "Console users can pick short or reused passwords.", "Set a password policy with at least 14 characters.",
                      "CWE-521"))
    elif pp and int(pp.get("PasswordPolicy", {}).get("MinimumPasswordLength", 0)) < 14:
        out.append(_F("aws", "weak-password-policy", "IAM password policy allows short passwords", Severity.LOW, f"aws:{acct}:iam",
                      f"Minimum length is {pp['PasswordPolicy'].get('MinimumPasswordLength')}.", "Raise the minimum to 14 or more.", "CWE-521"))
    users = (r.safe("IAM users", "iam", "list-users") or {}).get("Users", [])[:200]
    for u in users:
        name = u.get("UserName", "?")
        login = r.safe(f"login profile of {name}", "iam", "get-login-profile", "--user-name", name, ok_missing=("NoSuchEntity",))
        if login:
            mfa = (r.safe(f"MFA of {name}", "iam", "list-mfa-devices", "--user-name", name) or {}).get("MFADevices", None)
            if mfa == []:
                out.append(_F("aws", "user-no-mfa", f"Console user {name} has no MFA", Severity.HIGH, f"aws:{acct}:user/{name}",
                              "A stolen or guessed password is enough to sign in to the console as this user.",
                              "Require MFA for every console user (an IAM policy can deny actions without MFA).", "CWE-308"))
        for k in (r.safe(f"access keys of {name}", "iam", "list-access-keys", "--user-name", name) or {}).get("AccessKeyMetadata", []):
            age = _age_days(k.get("CreateDate"))
            if k.get("Status") == "Active" and age is not None and age > KEY_AGE_DAYS:
                out.append(_F("aws", "old-access-key", f"Access key of {name} is {age} days old", Severity.MEDIUM,
                              f"aws:{acct}:user/{name}", "Long-lived keys pile up in laptops, scripts and CI logs; the older, the likelier one leaked.",
                              f"Rotate keys at least every {KEY_AGE_DAYS} days, or switch to roles and short-lived credentials.",
                              "CWE-324", ev=f"{k.get('AccessKeyId', '')[:8]}…"))
        pol = (r.safe(f"policies of {name}", "iam", "list-attached-user-policies", "--user-name", name) or {}).get("AttachedPolicies", [])
        if any(p.get("PolicyName") == "AdministratorAccess" for p in pol):
            out.append(_F("aws", "user-admin", f"User {name} has AdministratorAccess directly", Severity.MEDIUM, f"aws:{acct}:user/{name}",
                          "Full admin rights tied to a long-lived user make that user's credentials the keys to everything.",
                          "Give admin rights through a role that people assume with MFA, not to users directly.", "CWE-250"))
    acct_block = r.safe("account-level S3 public access block", "s3control", "get-public-access-block", "--account-id", acct,
                        ok_missing=("NoSuchPublicAccessBlockConfiguration",))
    acct_cfg = (acct_block or {}).get("PublicAccessBlockConfiguration", {})
    for b in ((r.safe("S3 buckets", "s3api", "list-buckets") or {}).get("Buckets") or [])[:100]:
        name = b.get("Name")
        pab = r.safe(f"public access block of {name}", "s3api", "get-public-access-block", "--bucket", name,
                     ok_missing=("NoSuchPublicAccessBlockConfiguration",))
        cfg = (pab or {}).get("PublicAccessBlockConfiguration", {})
        on = lambda k: bool(acct_cfg.get(k) or cfg.get(k))
        try:
            st = r("s3api", "get-bucket-policy-status", "--bucket", name, ok_missing=("NoSuchBucketPolicy",))
            public_policy = bool(st and st.get("PolicyStatus", {}).get("IsPublic"))
        except (Denied, RuntimeError, ValueError):       # not available: read the policy and judge it ourselves
            pol = r.safe(f"policy of {name}", "s3api", "get-bucket-policy", "--bucket", name, ok_missing=("NoSuchBucketPolicy",))
            public_policy = policy_is_public((pol or {}).get("Policy")) and not on("RestrictPublicBuckets")
        if public_policy:
            out.append(_F("aws", "s3-public-policy", f"S3 bucket {name} is public", Severity.CRITICAL, f"s3://{name}",
                          "Its bucket policy lets anyone on the internet read (or write) objects.",
                          "Remove the public statement from the bucket policy and turn on Block Public Access.", "CWE-284"))
        acl = r.safe(f"ACL of {name}", "s3api", "get-bucket-acl", "--bucket", name) if not on("IgnorePublicAcls") else None
        public = [g for g in (acl or {}).get("Grants", []) if "AllUsers" in str(g.get("Grantee", {}).get("URI", ""))
                  or "AuthenticatedUsers" in str(g.get("Grantee", {}).get("URI", ""))]
        if public:
            out.append(_F("aws", "s3-public-acl", f"S3 bucket {name} grants access to everyone", Severity.HIGH, f"s3://{name}",
                          "The bucket ACL gives " + ", ".join(sorted({g.get('Permission', '?') for g in public})) + " to all users.",
                          "Remove the AllUsers/AuthenticatedUsers grants and turn on Block Public Access.", "CWE-284"))
        if not all(on(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")) \
                and f"public access block of {name}" not in r.skipped and not public_policy and not public:
            out.append(_F("aws", "s3-no-block", f"S3 bucket {name} doesn't fully block public access", Severity.LOW, f"s3://{name}",
                          "Nothing stops a future policy or ACL change from making the bucket public.",
                          "Turn on all four Block Public Access settings (account-wide if you can).", "CWE-284", conf="medium"))
    for g in (r.safe("security groups", "ec2", "describe-security-groups", *reg) or {}).get("SecurityGroups", []):
        for perm in g.get("IpPermissions", []):
            world = [x.get("CidrIp") for x in perm.get("IpRanges", []) if x.get("CidrIp") == "0.0.0.0/0"] + \
                    [x.get("CidrIpv6") for x in perm.get("Ipv6Ranges", []) if x.get("CidrIpv6") == "::/0"]
            ports = _open_ports(perm.get("FromPort"), perm.get("ToPort"), perm.get("IpProtocol")) if world else []
            if ports:
                out.append(_F("aws", "sg-open", f"Security group {g.get('GroupName')} opens {', '.join(ports)} to the internet",
                              Severity.HIGH, f"aws:{acct}:{region or 'default'}:{g.get('GroupId')}",
                              "Anyone can reach these ports; admin and database ports are scanned and brute-forced within minutes.",
                              "Allow only your office/VPN ranges, or use Session Manager / a bastion instead of open SSH or RDP.",
                              "CWE-284", ev=", ".join(world)))
    trails = (r.safe("CloudTrail", "cloudtrail", "describe-trails", *reg) or {}).get("trailList")
    if trails is not None:
        logging = False
        for t in trails:
            stt = r.safe(f"trail {t.get('Name')}", "cloudtrail", "get-trail-status", "--name", t.get("TrailARN") or t.get("Name"), *reg)
            if stt and stt.get("IsLogging") and t.get("IsMultiRegionTrail"):
                logging = True
        if not logging:
            out.append(_F("aws", "no-cloudtrail", "No multi-region CloudTrail is logging", Severity.HIGH, f"aws:{acct}:cloudtrail",
                          "Without CloudTrail you can't see who did what in the account, so a break-in may go unnoticed.",
                          "Create a multi-region trail that logs to a separate, locked-down bucket.", "CWE-778"))
    ebs = r.safe("EBS default encryption", "ec2", "get-ebs-encryption-by-default", *reg)
    if ebs and ebs.get("EbsEncryptionByDefault") is False:
        out.append(_F("aws", "ebs-default-unencrypted", "New EBS volumes aren't encrypted by default", Severity.LOW, f"aws:{acct}:{region or 'default'}:ebs",
                      "Disks and their snapshots can be created unencrypted.", "Turn on EBS encryption by default in each region.", "CWE-311"))
    for db in (r.safe("RDS databases", "rds", "describe-db-instances", *reg) or {}).get("DBInstances", []):
        if db.get("PubliclyAccessible"):
            out.append(_F("aws", "rds-public", f"Database {db.get('DBInstanceIdentifier')} is reachable from the internet", Severity.HIGH,
                          db.get("DBInstanceArn") or db.get("DBInstanceIdentifier", "?"),
                          "A public database endpoint can be attacked directly with password guessing and known exploits.",
                          "Set PubliclyAccessible to false and reach it from inside the VPC.", "CWE-284"))
        if db.get("StorageEncrypted") is False:
            out.append(_F("aws", "rds-unencrypted", f"Database {db.get('DBInstanceIdentifier')} isn't encrypted", Severity.MEDIUM,
                          db.get("DBInstanceArn") or db.get("DBInstanceIdentifier", "?"), "Its storage and snapshots are stored in plain form.",
                          "Encrypt it (restore a snapshot copy with encryption on).", "CWE-311"))
    gd = r.safe("GuardDuty", "guardduty", "list-detectors", *reg)
    if gd is not None and not gd.get("DetectorIds"):
        out.append(_F("aws", "guardduty-off", "GuardDuty threat detection is off", Severity.MEDIUM, f"aws:{acct}:{region or 'default'}:guardduty",
                      "Nothing is watching for stolen credentials, crypto mining or unusual API calls.",
                      "Turn on GuardDuty in every region you use.", "CWE-778"))
    return out


# ---------------------------------------------------------------- Google Cloud

def _public_members(policy: dict | None) -> list[tuple[str, str]]:
    return [(b.get("role", "?"), m) for b in (policy or {}).get("bindings", []) for m in b.get("members", [])
            if m in ("allUsers", "allAuthenticatedUsers")]


def check_gcp(r: Runner, project: str) -> list[Finding]:
    out: list[Finding] = []
    pol = r.safe("project IAM policy", "projects", "get-iam-policy", project)
    for role, m in _public_members(pol):
        out.append(_F("gcp", "project-public", f"Project role {role} is granted to {m}", Severity.CRITICAL, f"gcp:{project}",
                      "Everyone on the internet (or every Google account) gets this role on the whole project.",
                      f"Remove {m} from the project's IAM policy."))
    for b in (pol or {}).get("bindings", []):
        if b.get("role") in ("roles/owner", "roles/editor"):
            for m in b.get("members", []):
                if m.startswith("serviceAccount:"):
                    out.append(_F("gcp", "sa-owner", f"Service account has {b['role'].split('/')[-1]} on the project", Severity.MEDIUM,
                                  f"gcp:{project}:{m.split(':', 1)[1]}",
                                  "If this service account's key or workload is compromised, the attacker controls the whole project.",
                                  "Give the service account only the specific roles it needs.", "CWE-250"))
    for b in (r.safe("storage buckets", "storage", "buckets", "list", "--project", project) or [])[:100]:
        name = (b.get("name") or b.get("id") or "").removeprefix("gs://")
        bp = r.safe(f"IAM of gs://{name}", "storage", "buckets", "get-iam-policy", f"gs://{name}")
        for role, m in _public_members(bp):
            out.append(_F("gcp", "bucket-public", f"Bucket gs://{name} is public ({role})", Severity.CRITICAL, f"gs://{name}",
                          f"{m} has {role}, so anyone can reach its objects.",
                          "Remove allUsers/allAuthenticatedUsers and turn on public access prevention."))
        if b.get("uniform_bucket_level_access") is False:
            out.append(_F("gcp", "bucket-acl", f"Bucket gs://{name} uses per-object ACLs", Severity.LOW, f"gs://{name}",
                          "Per-object ACLs make it easy to share one file publicly by mistake.", "Turn on uniform bucket-level access.",
                          conf="medium"))
    for fw in r.safe("firewall rules", "compute", "firewall-rules", "list", "--project", project) or []:
        if fw.get("direction", "INGRESS") != "INGRESS" or fw.get("disabled"):
            continue
        if not any(x in ("0.0.0.0/0", "::/0") for x in fw.get("sourceRanges", [])):
            continue
        ports = []
        for a in fw.get("allowed", []):
            if a.get("IPProtocol") == "all" or not a.get("ports"):
                ports += ["all ports"] if a.get("IPProtocol") in ("all", "tcp") else []
            for pr in a.get("ports", []):
                lo, _, hi = str(pr).partition("-")
                ports += _open_ports(lo, hi or lo, a.get("IPProtocol"))
        if ports:
            out.append(_F("gcp", "firewall-open", f"Firewall rule {fw.get('name')} opens {', '.join(sorted(set(ports)))} to the internet",
                          Severity.HIGH, f"gcp:{project}:firewall/{fw.get('name')}",
                          "Anyone can reach these ports on the instances the rule applies to.",
                          "Limit sourceRanges to your own ranges, or use IAP TCP forwarding for SSH and RDP."))
    for inst in r.safe("Cloud SQL instances", "sql", "instances", "list", "--project", project) or []:
        ipc = (inst.get("settings") or {}).get("ipConfiguration") or {}
        if any(n.get("value") in ("0.0.0.0/0", "::/0") for n in ipc.get("authorizedNetworks", [])):
            out.append(_F("gcp", "sql-open", f"Cloud SQL {inst.get('name')} accepts connections from anywhere", Severity.HIGH,
                          f"gcp:{project}:sql/{inst.get('name')}", "Its authorized networks include 0.0.0.0/0.",
                          "Remove 0.0.0.0/0; use private IP or the Cloud SQL Auth Proxy."))
        if ipc.get("ipv4Enabled") and not ipc.get("requireSsl") and ipc.get("sslMode") not in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"):
            out.append(_F("gcp", "sql-no-ssl", f"Cloud SQL {inst.get('name')} allows unencrypted connections", Severity.MEDIUM,
                          f"gcp:{project}:sql/{inst.get('name')}", "Passwords and data can cross the network in plain text.",
                          "Set the SSL mode to require encrypted connections.", "CWE-319"))
    for sa in (r.safe("service accounts", "iam", "service-accounts", "list", "--project", project) or [])[:100]:
        email = sa.get("email", "?")
        for k in r.safe(f"keys of {email}", "iam", "service-accounts", "keys", "list", "--iam-account", email, "--managed-by", "user") or []:
            age = _age_days(k.get("validAfterTime"))
            if age is not None and age > KEY_AGE_DAYS:
                out.append(_F("gcp", "old-sa-key", f"Service account key for {email} is {age} days old", Severity.MEDIUM,
                              f"gcp:{project}:{email}", "Downloaded keys never expire and are easy to leak.",
                              "Rotate or delete user-managed keys; prefer Workload Identity.", "CWE-324"))
    return out


# ---------------------------------------------------------------- Azure

def check_azure(r: Runner, sub: str) -> list[Finding]:
    out: list[Finding] = []
    for a in r.safe("storage accounts", "storage", "account", "list") or []:
        name = a.get("name", "?")
        if a.get("allowBlobPublicAccess"):
            out.append(_F("azure", "storage-public", f"Storage account {name} allows public blob access", Severity.HIGH, a.get("id", name),
                          "Any container in it can be switched to anonymous access.", "Set allowBlobPublicAccess to false."))
        if a.get("enableHttpsTrafficOnly") is False:
            out.append(_F("azure", "storage-http", f"Storage account {name} accepts plain HTTP", Severity.MEDIUM, a.get("id", name),
                          "Data and access keys can cross the network unencrypted.", "Turn on 'Secure transfer required'.", "CWE-319"))
        if a.get("minimumTlsVersion") in ("TLS1_0", "TLS1_1"):
            out.append(_F("azure", "storage-tls", f"Storage account {name} allows {a['minimumTlsVersion'].replace('_', ' ')}", Severity.MEDIUM,
                          a.get("id", name), "Old TLS versions have known weaknesses.", "Set the minimum TLS version to 1.2.", "CWE-326"))
    for nsg in r.safe("network security groups", "network", "nsg", "list") or []:
        for rule in nsg.get("securityRules", []):
            if rule.get("direction") != "Inbound" or rule.get("access") != "Allow":
                continue
            srcs = [rule.get("sourceAddressPrefix")] + list(rule.get("sourceAddressPrefixes") or [])
            if not any(s in ("*", "Internet", "0.0.0.0/0", "Any") for s in srcs if s):
                continue
            ports = []
            for pr in [rule.get("destinationPortRange")] + list(rule.get("destinationPortRanges") or []):
                if not pr:
                    continue
                if pr == "*":
                    ports.append("all ports")
                    continue
                lo, _, hi = str(pr).partition("-")
                ports += _open_ports(lo, hi or lo, rule.get("protocol"))
            if ports:
                out.append(_F("azure", "nsg-open", f"NSG {nsg.get('name')} rule {rule.get('name')} opens {', '.join(sorted(set(ports)))} to the internet",
                              Severity.HIGH, rule.get("id") or nsg.get("id", "?"), "Anyone can reach these ports on the attached machines.",
                              "Restrict the source to your own ranges, or use Azure Bastion / just-in-time access."))
    for srv in r.safe("SQL servers", "sql", "server", "list") or []:
        rg = (srv.get("resourceGroup") or "")
        for fw in r.safe(f"firewall of {srv.get('name')}", "sql", "server", "firewall-rule", "list", "-g", rg, "-s", srv.get("name", "")) or []:
            if fw.get("startIpAddress") == "0.0.0.0" and fw.get("endIpAddress") == "255.255.255.255":
                out.append(_F("azure", "sql-open", f"SQL server {srv.get('name')} accepts connections from any address", Severity.HIGH,
                              fw.get("id") or srv.get("id", "?"), f"Firewall rule {fw.get('name')} allows the whole internet.",
                              "Delete that rule and allow only the addresses that need access, or use private endpoints."))
        if srv.get("publicNetworkAccess") == "Enabled" and srv.get("minimalTlsVersion") in ("1.0", "1.1"):
            out.append(_F("azure", "sql-tls", f"SQL server {srv.get('name')} allows TLS {srv['minimalTlsVersion']}", Severity.MEDIUM,
                          srv.get("id", "?"), "Old TLS versions have known weaknesses.", "Set the minimal TLS version to 1.2.", "CWE-326"))
    for kv in r.safe("key vaults", "keyvault", "list") or []:
        props = kv.get("properties") or {}
        if props.get("enablePurgeProtection") is not True:
            out.append(_F("azure", "kv-purge", f"Key vault {kv.get('name')} has no purge protection", Severity.LOW, kv.get("id", "?"),
                          "Someone with access could delete the vault's keys and secrets for good.", "Turn on purge protection.",
                          "CWE-693", conf="medium"))
    pricing = r.safe("Defender for Cloud", "security", "pricing", "list")
    plans = pricing.get("value", pricing) if isinstance(pricing, dict) else pricing
    free = [p.get("name") for p in plans or [] if p.get("pricingTier") == "Free" and p.get("name") in ("VirtualMachines", "SqlServers", "StorageAccounts", "KeyVaults")]
    if free:
        out.append(_F("azure", "defender-off", f"Defender for Cloud is off for {', '.join(free)}", Severity.MEDIUM, f"azure:{sub}",
                      "These resources have no threat detection.", "Turn on the Defender plans for the resource types you use.", "CWE-778"))
    return out


# ---------------------------------------------------------------- Kubernetes

SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease", "local-path-storage", "gatekeeper-system", "kyverno"}
RUNTIME_SOCKETS = ("docker.sock", "containerd.sock", "crio.sock", "cri-dockerd.sock")
SENSITIVE_HOSTPATHS = ("/", "/etc", "/root", "/var/lib/kubelet", "/var/lib/docker", "/var/lib/containerd", "/proc", "/sys", "/home")
BAD_CAPS = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_RAW", "BPF"}
SECRET_ENV_NAME = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|dsn|database_url|(?:^|_)key$)")
BROAD_GROUPS = {"system:authenticated", "system:unauthenticated", "system:anonymous"}
OLDEST_SUPPORTED_MINOR = 34          # Kubernetes keeps the newest three minor releases patched; update with each release


def _pod_specs(item: dict) -> dict | None:
    k = item.get("kind")
    spec = item.get("spec") or {}
    if k == "Pod":
        return spec
    if k == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
    return (spec.get("template") or {}).get("spec")


def check_k8s_workload(item: dict) -> list[Finding]:
    from .builtin_code import scan_text_for_secrets
    out = []
    md = item.get("metadata") or {}
    ns, name, kind = md.get("namespace", "default"), md.get("name", "?"), item.get("kind", "?")
    where = f"k8s:{ns}/{kind.lower()}/{name}"
    spec = _pod_specs(item) or {}
    label = f"{kind} {ns}/{name}"
    hosts = [h for h in ("hostNetwork", "hostPID", "hostIPC") if spec.get(h)]
    if hosts:
        out.append(_F("k8s", "host-namespaces", f"{label} shares the node's {', '.join(h[4:].lower() for h in hosts)}", Severity.HIGH, where,
                      "Its pods see the node's network, processes or shared memory, so a break-in reaches the whole node.",
                      f"Remove {', '.join(hosts)} unless this is a node agent that truly needs it.", "CWE-250"))
    for v in spec.get("volumes") or []:
        hp = (v.get("hostPath") or {}).get("path")
        if not hp:
            continue
        if hp.endswith(RUNTIME_SOCKETS):
            out.append(_F("k8s", "runtime-socket", f"{label} mounts the container runtime socket ({hp})", Severity.CRITICAL, where,
                          "Anyone who gets into this pod can start privileged containers on the node, which is root on the node.",
                          "Remove the socket mount; use a build service (Kaniko, BuildKit rootless) instead of the node's runtime.", "CWE-250"))
        elif hp.rstrip("/") in [p.rstrip("/") for p in SENSITIVE_HOSTPATHS] or hp == "/":
            out.append(_F("k8s", "sensitive-hostpath", f"{label} mounts the node folder {hp}", Severity.HIGH, where,
                          "The pod can read (and maybe write) the node's own files, including other pods' credentials.",
                          "Use a PersistentVolume, ConfigMap or Secret instead of hostPath.", "CWE-250"))
    containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
    pod_sc = spec.get("securityContext") or {}
    weak, no_limits, latest, secrets = [], [], [], []
    for c in containers:
        sc = c.get("securityContext") or {}
        cn = c.get("name", "?")
        if sc.get("privileged"):
            out.append(_F("k8s", "privileged", f"{label} runs a privileged container ({cn})", Severity.HIGH, where,
                          "A privileged container has every capability and the node's devices; escaping to the node is trivial.",
                          "Remove privileged: true and add back only the capabilities it really needs.", "CWE-250"))
        caps = set((sc.get("capabilities") or {}).get("add") or []) & BAD_CAPS
        if caps:
            out.append(_F("k8s", "dangerous-caps", f"{label} adds powerful Linux capabilities ({', '.join(sorted(caps))})", Severity.HIGH, where,
                          "These capabilities let a process break out of the container or spy on the node's network.",
                          "Drop ALL capabilities and add back only narrow ones like NET_BIND_SERVICE.", "CWE-250"))
        missing = []
        if not (sc.get("runAsNonRoot") or pod_sc.get("runAsNonRoot") or (sc.get("runAsUser") or pod_sc.get("runAsUser") or 0) > 0):
            missing.append("runAsNonRoot")
        if sc.get("allowPrivilegeEscalation") is not False:
            missing.append("allowPrivilegeEscalation: false")
        if not sc.get("readOnlyRootFilesystem"):
            missing.append("readOnlyRootFilesystem")
        if "ALL" not in ((sc.get("capabilities") or {}).get("drop") or []):
            missing.append("drop ALL capabilities")
        if missing and not sc.get("privileged"):
            weak.append(f"{cn}: {', '.join(missing)}")
        if not ((c.get("resources") or {}).get("limits") or {}).get("memory"):
            no_limits.append(cn)
        img = c.get("image", "")
        if "@sha256:" not in img and (":" not in img.rsplit("/", 1)[-1] or img.endswith(":latest")):
            latest.append(img)
        for e in c.get("env") or []:
            val = e.get("value")
            if not isinstance(val, str) or len(val) < 8:
                continue
            if SECRET_ENV_NAME.search(e.get("name", "")) or scan_text_for_secrets(f"{e.get('name')}={val}", "env", "k8s"):
                secrets.append(e.get("name", "?"))
    if secrets:
        out.append(_F("k8s", "secret-in-env", f"{label} has secrets written into its spec ({', '.join(secrets[:4])})", Severity.HIGH, where,
                      "Anyone who can read the deployment (many roles can) or its git history sees these values in plain text.",
                      "Move them to a Secret (or an external secret store) and reference them with valueFrom.secretKeyRef; rotate the exposed values.",
                      "CWE-798"))
    if weak:
        out.append(_F("k8s", "weak-security-context", f"{label} is missing container hardening", Severity.LOW, where,
                      "Without these settings a compromised process runs as root, can gain more privileges and can change its own files.",
                      "Set runAsNonRoot, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true and drop ALL capabilities.",
                      "CWE-250", ev="; ".join(weak)[:200], conf="medium"))
    if no_limits:
        out.append(_F("k8s", "no-limits", f"{label} has no memory limit ({', '.join(no_limits[:4])})", Severity.LOW, where,
                      "One runaway or attacked pod can use up the node's memory and take other pods down with it.",
                      "Set resources.limits.memory (and requests) for every container.", "CWE-770", conf="medium"))
    if latest:
        out.append(_F("k8s", "mutable-image", f"{label} uses an image without a fixed version ({latest[0]})", Severity.LOW, where,
                      "':latest' or no tag means a restart can pull different code than what was tested.",
                      "Pin images by version and, ideally, by digest (@sha256:...).", "CWE-1104", conf="medium"))
    return out


def check_k8s(r: Runner) -> list[Finding]:
    out: list[Finding] = []
    items: list[dict] = []
    for kind in ("deployments", "daemonsets", "statefulsets", "cronjobs", "pods"):
        data = r.safe(kind, "get", kind, "-A")
        for it in (data or {}).get("items", []):
            it.setdefault("kind", {"deployments": "Deployment", "daemonsets": "DaemonSet", "statefulsets": "StatefulSet",
                                   "cronjobs": "CronJob", "pods": "Pod"}[kind])
            ns = (it.get("metadata") or {}).get("namespace", "")
            if ns in SYSTEM_NS:
                continue
            if kind == "pods" and (it.get("metadata") or {}).get("ownerReferences"):
                continue                     # reported on its Deployment/Job instead
            items.append(it)
    for it in items[:500]:
        out += check_k8s_workload(it)
    # RBAC
    for kind in ("clusterrolebindings", "rolebindings"):
        for b in ((r.safe(kind, "get", kind, "-A") or {}).get("items") or []):
            md = b.get("metadata") or {}
            name = md.get("name", "")
            if name.startswith("system:") or md.get("namespace") in SYSTEM_NS:
                continue
            role = (b.get("roleRef") or {}).get("name", "")
            subs = b.get("subjects") or []
            where = f"k8s:{md.get('namespace') + '/' if md.get('namespace') else ''}{kind[:-1]}/{name}"
            broad = [x.get("name") for x in subs if x.get("kind") == "Group" and x.get("name") in BROAD_GROUPS] + \
                    [x.get("name") for x in subs if x.get("kind") == "User" and x.get("name") == "system:anonymous"]
            if broad:
                out.append(_F("k8s", "broad-binding", f"Role {role} is granted to {', '.join(broad)}", Severity.CRITICAL, where,
                              f"Binding {name} gives every {'signed-in identity, including any pod service account' if 'system:authenticated' in broad else 'anonymous caller'} "
                              f"the permissions in {role}.", "Bind the role to specific users, groups or service accounts instead.", "CWE-284"))
            if role == "cluster-admin":
                for x in subs:
                    if x.get("kind") == "ServiceAccount" and x.get("namespace") not in SYSTEM_NS:
                        sev = Severity.CRITICAL if x.get("name") == "default" else Severity.HIGH
                        out.append(_F("k8s", "sa-cluster-admin", f"Service account {x.get('namespace')}/{x.get('name')} is cluster-admin", sev, where,
                                      "Any pod running as this service account controls the whole cluster"
                                      + (", and every pod in the namespace uses 'default' unless told otherwise." if x.get("name") == "default" else "."),
                                      "Give the service account a role with only the permissions it needs.", "CWE-250"))
    for kind in ("clusterroles", "roles"):
        for ro in ((r.safe(kind, "get", kind, "-A") or {}).get("items") or []):
            md = ro.get("metadata") or {}
            name = md.get("name", "")
            if name.startswith("system:") or name in ("cluster-admin", "admin", "edit") or md.get("namespace") in SYSTEM_NS \
                    or (md.get("labels") or {}).get("kubernetes.io/bootstrapping"):
                continue
            for rule in ro.get("rules") or []:
                if "*" in (rule.get("verbs") or []) and "*" in (rule.get("resources") or []):
                    out.append(_F("k8s", "wildcard-role", f"{'ClusterRole' if kind == 'clusterroles' else 'Role'} {name} allows everything ('*' on '*')",
                                  Severity.MEDIUM, f"k8s:{md.get('namespace') + '/' if md.get('namespace') else ''}{kind[:-1]}/{name}",
                                  "Whoever gets this role can do anything in its scope, including reading secrets and changing workloads.",
                                  "List the exact resources and verbs the role needs.", "CWE-250"))
                    break
    # namespaces: network policies and Pod Security labels
    nss = [n for n in ((r.safe("namespaces", "get", "namespaces") or {}).get("items") or [])
           if (n.get("metadata") or {}).get("name") not in SYSTEM_NS]
    pols = {(p.get("metadata") or {}).get("namespace") for p in ((r.safe("network policies", "get", "networkpolicies", "-A") or {}).get("items") or [])}
    used = {(i.get("metadata") or {}).get("namespace") for i in items}
    for n in nss:
        name = n["metadata"]["name"]
        if name in used and name not in pols and "network policies" not in r.skipped:
            out.append(_F("k8s", "no-network-policy", f"Namespace {name} has no network policy", Severity.MEDIUM, f"k8s:namespace/{name}",
                          "Every pod in it can talk to every other pod in the cluster, so one compromised pod can reach databases and internal APIs.",
                          "Add a default-deny NetworkPolicy and allow only the traffic each app needs.", "CWE-923"))
    no_psa = [n["metadata"]["name"] for n in nss if n["metadata"]["name"] in used
              and not ((n["metadata"].get("labels") or {}).get("pod-security.kubernetes.io/enforce"))]
    if no_psa:
        out.append(_F("k8s", "no-pod-security", f"{len(no_psa)} namespace(s) don't enforce Pod Security ({', '.join(no_psa[:4])})", Severity.LOW,
                      "k8s:namespaces", "Nothing stops someone from deploying a privileged pod there.",
                      "Label namespaces with pod-security.kubernetes.io/enforce=restricted (or baseline where needed).", "CWE-693"))
    for svc in ((r.safe("services", "get", "services", "-A") or {}).get("items") or []):
        md, sp = svc.get("metadata") or {}, svc.get("spec") or {}
        if sp.get("type") not in ("LoadBalancer", "NodePort") or md.get("namespace") in SYSTEM_NS - {"kube-system"}:
            continue
        name = f"{md.get('namespace')}/{md.get('name')}"
        dash = "dashboard" in md.get("name", "") or "dashboard" in md.get("namespace", "")
        out.append(_F("k8s", "dashboard-exposed" if dash else "service-exposed",
                      f"{'Kubernetes dashboard' if dash else 'Service'} {name} is exposed outside the cluster ({sp.get('type')})",
                      Severity.HIGH if dash else Severity.LOW, f"k8s:{md.get('namespace')}/service/{md.get('name')}",
                      "Anyone who can reach the node or load balancer can connect to it." + (" The dashboard is a common way in." if dash else ""),
                      "Put it behind an Ingress with authentication, limit loadBalancerSourceRanges, or use ClusterIP.", "CWE-284",
                      conf="high" if dash else "medium"))
    ver = r.safe("cluster version", "version")
    sv = (ver or {}).get("serverVersion") or {}
    try:
        minor = int(re.sub(r"\D", "", str(sv.get("minor", ""))) or 0)
    except ValueError:
        minor = 0
    if minor and minor < OLDEST_SUPPORTED_MINOR:
        out.append(_F("k8s", "old-version", f"Kubernetes {sv.get('major')}.{minor} is probably out of support", Severity.MEDIUM, "k8s:cluster",
                      "Old releases stop getting security fixes; the upstream project patches only the newest three.",
                      "Upgrade the control plane and nodes to a supported release (check your provider's support calendar).", "CWE-1104",
                      ev=sv.get("gitVersion", ""), conf="medium"))
    return out


# ---------------------------------------------------------------- engine

class BuiltinCloud(Engine):
    name = "builtin-cloud"
    kinds = ("cloud",)
    builtin = True
    weight = 2
    description = "Read-only cloud account checks: AWS (aws CLI), Google Cloud (gcloud), Azure (az)"

    def available(self, ctx: ScanContext | None = None) -> tuple[bool, str]:
        plat = ctx.target.platform if ctx else None
        if plat in CLI:
            b = shutil.which(CLI[plat])
            return (True, f"local {CLI[plat]}") if b else (False, f"install the {CLI[plat]} command-line tool and sign it in")
        return True, "built-in"

    def run(self, ctx: ScanContext) -> list[Finding]:
        t = ctx.target
        b = shutil.which(CLI.get(t.platform, ""))
        if not b:
            raise EngineSkipped(f"install the {CLI.get(t.platform)} command-line tool and sign it in")
        acct = t.meta.get("account") or ""
        notes = ctx.options.setdefault("engine_notes", [])
        if t.platform == "aws":
            base = ["--output", "json"] + (["--profile", acct] if acct else [])
            r = Runner("aws", b, base, log=ctx.log)
            try:
                found = check_aws(r, ctx.options.get("cloud_region") or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"))
            except (Denied, RuntimeError) as e:
                raise EngineSkipped(f"AWS credentials didn't work ({e}); sign in with aws configure or aws sso login") from None
        elif t.platform == "gcp":
            if not acct:
                raise EngineSkipped("name the project: gcp://PROJECT_ID")
            r = Runner("gcp", b, ["--format", "json", "--quiet"], log=ctx.log)
            found = check_gcp(r, acct)
        elif t.platform == "k8s":
            r = Runner("k8s", b, ["-o", "json"] + (["--context", acct] if acct else []), log=ctx.log)
            try:
                r("version")
            except (Denied, RuntimeError) as e:
                raise EngineSkipped(f"kubectl couldn't reach the cluster ({e}); check your kubeconfig and context") from None
            found = check_k8s(r)
        else:
            if not acct:
                raise EngineSkipped("name the subscription: azure://SUBSCRIPTION_ID")
            r = Runner("azure", b, ["--output", "json", "--subscription", acct], log=ctx.log)
            found = check_azure(r, acct)
        cloud = {"aws": "AWS", "gcp": "Google Cloud", "azure": "Azure", "k8s": "Kubernetes"}[t.platform]
        if r.skipped:
            notes.append(f"Some {cloud} checks were skipped because the signed-in identity can't read them: "
                         f"{', '.join(r.skipped[:8])}{' …' if len(r.skipped) > 8 else ''}. Give it a read-only security role to cover them.")
        if r.failed:
            notes.append(f"{cloud} returned an error for: {', '.join(r.failed[:8])}{' …' if len(r.failed) > 8 else ''}. "
                         "Those checks are missing from this report.")
        return found
