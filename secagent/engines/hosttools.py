"""Round 23: server, container and cluster hardening audits (read-only).

- Lynis:        audits a Linux server against hardening best practice — SSH config, firewall, kernel, file
                permissions, accounts, logging. Runs on the local host.
- Docker Bench: the CIS Docker Benchmark — host, daemon, image and container settings for a Docker host.
- kube-bench:   the CIS Kubernetes Benchmark — control-plane and node configuration for a cluster.

All three only read configuration; none changes a setting, sends attack traffic or signs in by force. Each is
skipped (with a note) when its tool, Docker image, or the thing it audits is not reachable.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile

from ..models import Finding, Level, Severity
from .base import Engine, EngineSkipped, ScanContext
from . import recon

A02 = "A02:2025 Security Misconfiguration"


def _docker_run(key: str, args: list[str], mounts: list[str], ctx: ScanContext, timeout: int, network: str = "none") -> tuple[int, str, str]:
    argv = ["docker", "run", "--rm", "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--network", network, *mounts,
            recon._docker_ref(key), *args]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=ctx.workdir)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"


# ============================================================ Lynis

def parse_lynis(report_text: str) -> list[Finding]:
    out = []
    for line in report_text.splitlines():
        for prefix, sev, kind in (("warning[]=", Severity.MEDIUM, "warning"), ("suggestion[]=", Severity.LOW, "suggestion")):
            if line.startswith(prefix):
                parts = line[len(prefix):].split("|")
                cid = parts[0] if parts else "LYNIS"
                text = parts[1] if len(parts) > 1 and parts[1] not in ("-", "") else cid
                detail = parts[2] if len(parts) > 2 and parts[2] not in ("-", "") else ""
                sol = parts[3] if len(parts) > 3 and parts[3] not in ("-", "") else ""
                out.append(Finding(rule_id=f"lynis.{cid}", title=f"Lynis {kind}: {text}"[:160], severity=sev, engine="lynis",
                                   location="host", description=text + ((" " + detail) if detail else ""),
                                   fix=sol or "Apply the hardening Lynis recommends for this control; see its control reference.",
                                   cwe=["CWE-16"], owasp=[A02], confidence="medium",
                                   references=[f"https://cisofy.com/lynis/controls/{cid}/"], tags=["host", "hardening"]))
                break
    return out


class Lynis(Engine):
    name = "lynis"
    kinds = ("host",)
    min_level = Level.SAFE
    binary = "lynis"
    weight = 4
    description = "Lynis Linux hardening audit: SSH, firewall, kernel, file permissions, accounts, logging"

    def run(self, ctx: ScanContext) -> list[Finding]:
        raw = (ctx.target.raw or "")
        if raw.startswith("ssh://") or (ctx.target.meta or {}).get("ssh"):
            raise EngineSkipped("Lynis here audits only the local host; the built-in host self-check covers the SSH target")
        if recon.available("lynis", "lynis", False) is None:
            raise EngineSkipped("lynis is not installed; install it (git clone https://github.com/CISOfy/lynis) for a hardening audit")
        rep = os.path.join(ctx.workdir, "lynis.dat")
        import shutil
        resolved = shutil.which("lynis") or "lynis"
        # a git-clone lynis must run from its own directory (to find include/ and db/); a packaged one runs anywhere
        base = os.path.dirname(os.path.realpath(resolved))
        run_cwd = base if os.path.isdir(os.path.join(base, "include")) else ctx.workdir
        try:
            subprocess.run([resolved, "audit", "system", "--quick", "--quiet", "--no-colors", "--report-file", rep],
                           capture_output=True, text=True, timeout=600, cwd=run_cwd)
        except subprocess.TimeoutExpired:
            raise RuntimeError("lynis timed out")
        try:
            text = open(rep).read()
        except OSError:
            raise RuntimeError("lynis produced no report (it usually needs to run as root)")
        return parse_lynis(text)


# ============================================================ Docker Bench

_DBENCH = re.compile(r"\[(WARN|INFO|NOTE)\]\s+([0-9][0-9.]*)\s*-?\s*(.+)")


def parse_docker_bench(text: str) -> list[Finding]:
    out = []
    seen = set()
    for m in _DBENCH.finditer(text):
        level, cid, desc = m.group(1), m.group(2), m.group(3).strip()
        if cid in seen:
            continue
        seen.add(cid)
        sev = Severity.MEDIUM if level == "WARN" else Severity.INFO
        out.append(Finding(rule_id=f"docker-bench.{cid}", title=f"Docker CIS {cid}: {desc}"[:160], severity=sev, engine="docker-bench",
                           location="docker host", description=desc,
                           fix="Apply the CIS Docker Benchmark remediation for this control.", cwe=["CWE-16"], owasp=[A02],
                           confidence="medium", references=["https://www.cisecurity.org/benchmark/docker"], tags=["container", "hardening"]))
    return out


class DockerBench(Engine):
    name = "docker-bench"
    kinds = ("container", "host")
    min_level = Level.SAFE
    docker_image = "docker-bench"
    weight = 3
    description = "Docker Bench (CIS Docker Benchmark): host, daemon, image and container hardening settings"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.use_docker or recon.available("docker-bench", "docker-bench-security", ctx.use_docker) is None:
            raise EngineSkipped("the docker-bench Docker image is not available; skipped")
        if not os.path.exists("/var/run/docker.sock"):
            raise EngineSkipped("no Docker socket to audit; run on the Docker host for the CIS Docker Benchmark")
        code, out, err = _docker_run("docker-bench", [], ["--net", "host", "--pid", "host", "--cap-add", "audit_control",
                                     "-v", "/var/run/docker.sock:/var/run/docker.sock:ro", "-v", "/etc:/etc:ro"],
                                     ctx, timeout=600, network="host")
        findings = parse_docker_bench(out + err)
        if not findings and "WARN" not in (out + err):
            raise EngineSkipped("docker-bench returned no results in this environment (needs a real Docker host)")
        return findings


# ============================================================ kube-bench

def parse_kube_bench(data: dict) -> list[Finding]:
    out = []
    for control in data.get("Controls", []) or []:
        node = control.get("node_type", "")
        for test in control.get("tests", []) or []:
            section = test.get("section", "")
            for r in test.get("results", []) or []:
                status = r.get("status", "")
                if status not in ("FAIL", "WARN"):
                    continue
                sev = Severity.MEDIUM if status == "FAIL" else Severity.LOW
                num = r.get("test_number", section)
                out.append(Finding(rule_id=f"kube-bench.{num}", title=f"K8s CIS {num}: {r.get('test_desc', '')}"[:160], severity=sev,
                                   engine="kube-bench", location=f"{node or 'cluster'} / {section}", description=r.get("test_desc", ""),
                                   fix=(r.get("remediation") or "Apply the CIS Kubernetes Benchmark remediation.").strip()[:600],
                                   cwe=["CWE-16"], owasp=[A02], confidence="high" if status == "FAIL" else "medium",
                                   references=["https://www.cisecurity.org/benchmark/kubernetes"], tags=["kubernetes", "hardening"]))
    return out


class KubeBench(Engine):
    name = "kube-bench"
    kinds = ("cloud",)
    min_level = Level.PASSIVE
    docker_image = "kube-bench"
    weight = 3
    description = "kube-bench (CIS Kubernetes Benchmark): control-plane and node configuration of a cluster"

    def run(self, ctx: ScanContext) -> list[Finding]:
        meta = ctx.target.meta or {}
        if meta.get("platform") not in (None, "kubernetes", "k8s") and (ctx.target.platform or "") not in ("", "kubernetes", "k8s"):
            # cloud target that isn't a kubernetes cluster (e.g. aws://) -> not for kube-bench
            raise EngineSkipped("kube-bench audits a Kubernetes cluster; this cloud target is not a cluster")
        if not ctx.use_docker or recon.available("kube-bench", "kube-bench", ctx.use_docker) is None:
            raise EngineSkipped("the kube-bench Docker image is not available; skipped")
        targets = ctx.options.get("kube_bench_targets") or "master,node"
        kcfg = meta.get("kubeconfig") or ctx.options.get("kubeconfig")
        mounts = ["--network", "host"]
        if kcfg and os.path.exists(kcfg):
            mounts = ["--network", "host", "-v", f"{os.path.abspath(kcfg)}:/root/.kube/config:ro"]
        argv = ["docker", "run", "--rm", "--security-opt", "no-new-privileges", *mounts, recon._docker_ref("kube-bench"),
                "run", "--targets", targets, "--json"]
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=600, cwd=ctx.workdir)
            out = p.stdout or ""
        except subprocess.TimeoutExpired:
            raise RuntimeError("kube-bench timed out")
        start = out.find("{")
        if start < 0:
            raise RuntimeError("kube-bench produced no JSON: " + (out or p.stderr)[-200:])
        try:
            data = json.loads(out[start:])
        except ValueError:
            # kube-bench can print several JSON docs; take the first complete object
            data = json.loads(out[start:out.rfind("}") + 1])
        return parse_kube_bench(data)
