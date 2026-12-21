#!/usr/bin/env python3
"""Pretend `gcloud` and `az` (chosen by the name it is run as) with one deliberately weak project/subscription.
FAKE_CLOUD_DENY=word makes any command containing that word fail with a permission error. Every call is logged to
FAKE_CLOUD_LOG so tests can check that only read commands were used."""
import json, os, sys

tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]
line = " ".join(args)
if os.environ.get("FAKE_CLOUD_LOG"):
    with open(os.environ["FAKE_CLOUD_LOG"], "a") as fh:
        fh.write(f"{tool} {line}\n")
deny = os.environ.get("FAKE_CLOUD_DENY")
if deny and deny in line:
    sys.stderr.write("ERROR: (gcloud) PERMISSION_DENIED: caller does not have permission\n" if tool == "gcloud"
                     else "ERROR: (AuthorizationFailed) The client does not have authorization to perform action\n")
    sys.exit(1)
SA = "ci@demo-proj.iam.gserviceaccount.com"
G = {
    "projects get-iam-policy": {"bindings": [{"role": "roles/viewer", "members": ["allUsers"]},
                                             {"role": "roles/owner", "members": [f"serviceAccount:{SA}", "user:owner@example.com"]}]},
    "storage buckets list": [{"name": "pub-assets", "uniform_bucket_level_access": False},
                             {"name": "private-data", "uniform_bucket_level_access": True}],
    "storage buckets get-iam-policy gs://pub-assets": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]},
    "storage buckets get-iam-policy gs://private-data": {"bindings": [{"role": "roles/storage.admin", "members": ["user:owner@example.com"]}]},
    "compute firewall-rules list": [
        {"name": "allow-ssh", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
        {"name": "allow-https", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]},
        {"name": "internal", "direction": "INGRESS", "sourceRanges": ["10.0.0.0/8"], "allowed": [{"IPProtocol": "all"}]}],
    "sql instances list": [{"name": "orders-db", "settings": {"ipConfiguration": {"ipv4Enabled": True, "requireSsl": False,
                                                                                 "authorizedNetworks": [{"value": "0.0.0.0/0"}]}}}],
    "iam service-accounts list": [{"email": SA}],
    "iam service-accounts keys": [{"name": "k1", "validAfterTime": "2025-01-01T00:00:00Z"}],
}
A = {
    "storage account list": [
        {"name": "shopdata", "id": "/subscriptions/s1/storageAccounts/shopdata", "allowBlobPublicAccess": True,
         "enableHttpsTrafficOnly": False, "minimumTlsVersion": "TLS1_0"},
        {"name": "goodstore", "id": "/subscriptions/s1/storageAccounts/goodstore", "allowBlobPublicAccess": False,
         "enableHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2"}],
    "network nsg list": [{"name": "web-nsg", "id": "/subscriptions/s1/nsg/web-nsg", "securityRules": [
        {"name": "rdp", "id": "/subscriptions/s1/nsg/web-nsg/rdp", "direction": "Inbound", "access": "Allow",
         "sourceAddressPrefix": "*", "destinationPortRange": "3389", "protocol": "Tcp"},
        {"name": "https", "direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "Internet",
         "destinationPortRange": "443", "protocol": "Tcp"}]}],
    "sql server list": [{"name": "sql1", "id": "/subscriptions/s1/sql/sql1", "resourceGroup": "rg1", "minimalTlsVersion": "1.0",
                         "publicNetworkAccess": "Enabled"}],
    "sql server firewall-rule": [{"name": "AllowAll", "id": "/subscriptions/s1/sql/sql1/fw/AllowAll",
                                  "startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}],
    "keyvault list": [{"name": "kv1", "id": "/subscriptions/s1/kv/kv1", "properties": {"enablePurgeProtection": None}}],
    "security pricing list": {"value": [{"name": "VirtualMachines", "pricingTier": "Free"}, {"name": "KeyVaults", "pricingTier": "Standard"}]},
}
table = G if tool == "gcloud" else A
for k in sorted(table, key=len, reverse=True):
    if line.startswith(k):
        print(json.dumps(table[k]))
        sys.exit(0)
sys.stderr.write(f"fake {tool}: unknown command {line}\n")
sys.exit(2)
