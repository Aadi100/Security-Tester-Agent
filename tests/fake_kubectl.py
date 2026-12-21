#!/usr/bin/env python3
"""Pretend `kubectl`, answering from tests/fixtures/kubectl-practice.json (saved from a real k3s practice cluster
seeded with risky settings). FAKE_KUBE_DENY=word makes calls containing that word fail with Forbidden;
FAKE_KUBE_DOWN=1 makes every call fail like an unreachable cluster. Calls are logged to FAKE_KUBE_LOG."""
import json, os, sys

args = sys.argv[1:]
line = " ".join(args)
if os.environ.get("FAKE_KUBE_LOG"):
    with open(os.environ["FAKE_KUBE_LOG"], "a") as fh:
        fh.write(f"kubectl {line}\n")
if os.environ.get("FAKE_KUBE_DOWN"):
    sys.stderr.write("The connection to the server 127.0.0.1:6443 was refused - did you specify the right host or port?\n")
    sys.exit(1)
deny = os.environ.get("FAKE_KUBE_DENY")
if deny and deny in line:
    sys.stderr.write(f'Error from server (Forbidden): {deny} is forbidden: User "auditor" cannot list resource "{deny}"\n')
    sys.exit(1)
if args[:2] == ["config", "view"]:
    print("apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: ZmFrZQ==\n    server: https://10.0.0.1:6443\n  name: c")
    sys.exit(0)
data = json.load(open(os.environ["FAKE_KUBE_DATA"]))
words = [a for a in args if not a.startswith("-") and a not in ("json",)]
if "--context" in args:
    words.remove(args[args.index("--context") + 1])
if words[:1] == ["version"]:
    print(json.dumps(data["version"]))
elif words[:1] == ["get"] and words[1] in data:
    print(json.dumps(data[words[1]]))
else:
    sys.stderr.write(f"error: unknown command {line}\n")
    sys.exit(1)
