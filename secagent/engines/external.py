"""Wrappers around professional open-source scanners.

Each wrapper builds a fixed argument list (never a shell string), runs the local binary or the
pinned Docker image, and converts the tool's JSON into Finding objects. The `parse_*` functions are
pure so they can be tested without the tools installed.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, Level, Severity
from .base import Engine, EngineSkipped, ScanContext, docker_argv, load_json, rel

BUNDLED_RULES = str(Path(__file__).resolve().parent.parent / "rules" / "semgrep")   # Semgrep rules only; Nuclei templates live beside it
A02, A03, A04, A05 = ("A02:2025 Security Misconfiguration", "A03:2025 Software Supply Chain Failures",
                      "A04:2025 Cryptographic Failures", "A05:2025 Injection")


def _cwes(values) -> list[str]:
    out = []
    for v in values or []:
        m = re.search(r"CWE-?(\d+)", str(v), re.I) or (re.fullmatch(r"\d+", str(v)) and re.match(r"(\d+)", str(v)))
        if m:
            out.append(f"CWE-{m.group(1)}")
    return list(dict.fromkeys(out))


def _owasp(values) -> list[str]:
    return [str(v) for v in (values or []) if v][:3]


# ============================================================ Semgrep / Opengrep

def _rule_id(check_id: str) -> str:
    # local rule files get their folder path prepended (mnt.x.rules.secagent.python...); keep the rule's own id
    m = re.search(r"secagent\.(python|js|go|java|ruby|php|generic)\..+$", check_id)
    return m.group(0) if m else check_id


# Equivalent checks in other IaC engines, so triage can merge them with secagent's own findings.
IAC_CWE = {"CKV_DOCKER_3": "CWE-250", "DS002": "CWE-250", "CKV_DOCKER_7": "CWE-1357", "DS001": "CWE-1357",
           "CKV_GHA_2": "CWE-78", "CKV2_GHA_1": "CWE-250", "CKV_AWS_24": "CWE-284", "CKV_AWS_25": "CWE-284",
           "CKV_AWS_20": "CWE-732", "CKV_AWS_57": "CWE-732", "CKV_AWS_17": "CWE-284", "CKV_K8S_16": "CWE-250",
           "CKV_K8S_20": "CWE-250", "KSV017": "CWE-250", "KSV001": "CWE-250", "AVD-AWS-0107": "CWE-284"}


def parse_semgrep(data: dict, root: str | None, engine="semgrep") -> list[Finding]:
    out = []
    for r in (data or {}).get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        sev = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM)
        if str(meta.get("impact", "")).upper() == "HIGH" and str(meta.get("likelihood", "")).upper() == "HIGH":
            sev = max(sev, Severity.HIGH)
        path = r.get("path", "")
        out.append(Finding(
            rule_id=f"sast.{_rule_id(r.get('check_id', 'rule'))}", title=(extra.get("message") or r.get("check_id", ""))[:140],
            severity=sev, engine=engine, location=f"{rel(path, root)}:{r.get('start', {}).get('line', 0)}",
            description=extra.get("message", ""), evidence=(extra.get("lines") or "")[:200],
            fix=extra.get("fix") and f"Suggested replacement: {extra['fix']}" or "See the rule's reference for the safe pattern.",
            cwe=_cwes(meta.get("cwe") if isinstance(meta.get("cwe"), list) else [meta.get("cwe")]),
            owasp=_owasp(meta.get("owasp") if isinstance(meta.get("owasp"), list) else [meta.get("owasp")]),
            confidence=str(meta.get("confidence", "medium")).lower(), references=list(meta.get("references", []))[:3]))
    return out


class Semgrep(Engine):
    name = "semgrep"
    kinds = ("codebase",)
    binary = "semgrep"
    docker_image = "semgrep"
    docker_cache = "/root/.semgrep"
    weight = 3
    description = "Semgrep / Opengrep SAST (data-flow-aware rules for 30+ languages)"

    def local_path(self):
        from .base import find_binary
        return find_binary("opengrep") or find_binary("semgrep")

    def run(self, ctx: ScanContext) -> list[Finding]:
        cfg = ctx.options.get("semgrep_config", "p/default")
        registry = cfg.startswith(("p/", "r/", "auto"))
        configs = [] if (registry and ctx.offline) else [cfg]
        src = ctx.target.path
        docker = not self.local_path()
        bundled = "/rules" if docker else BUNDLED_RULES
        try:
            return self._run(ctx, src, configs + [bundled], docker)
        except RuntimeError as e:
            if not (registry and configs):
                raise
            ctx.log(f"  [semgrep] registry rules unavailable ({str(e)[:80]}); using secagent's bundled rules only")
            return self._run(ctx, src, [bundled], docker)

    def _run(self, ctx, src, configs, docker):
        flags = [x for c in configs for x in ("--config", c)]
        if not docker:
            args = ["scan", *flags, "--json", "--metrics=off", "--disable-version-check", "--quiet", "--timeout", "30", src]
            proc = self.exec(ctx, args, ok_codes=(0, 1))
            return parse_semgrep(load_json(proc.stdout, {}), src, self.name)
        args = ["semgrep", "scan", *flags, "--json", "--metrics=off", "--disable-version-check", "--quiet", "/src"]
        proc = self.exec(ctx, args, mounts={src: "/src", BUNDLED_RULES: "/rules"}, ok_codes=(0, 1),
                         network=any(c.startswith(("p/", "r/", "auto")) for c in configs))
        return parse_semgrep(load_json(proc.stdout, {}), "/src", self.name)


# ============================================================ Gitleaks

def parse_gitleaks(items: list, root: str | None, engine="gitleaks") -> list[Finding]:
    out = []
    for it in items or []:
        loc = f"{rel(it.get('File', ''), root)}:{it.get('StartLine', 0)}"
        commit = it.get("Commit")
        out.append(Finding(
            rule_id=f"secret.gitleaks.{it.get('RuleID', 'secret')}", title=f"Hardcoded secret: {it.get('Description') or it.get('RuleID')}",
            severity=Severity.HIGH, engine=engine, location=loc,
            description="A credential is committed" + (f" (in git history, commit {commit[:10]})" if commit else "") + ".",
            evidence=it.get("Match", "")[:120], fix="Revoke and rotate it, then remove it from the code and git history.",
            cwe=["CWE-798"], owasp=["A07:2025 Authentication Failures"], confidence="high", tags=["secret"]))
    return out


class Gitleaks(Engine):
    name = "gitleaks"
    kinds = ("codebase",)
    binary = "gitleaks"
    docker_image = "gitleaks"
    weight = 2
    description = "Gitleaks secret scanning of files and full git history"

    def run(self, ctx: ScanContext) -> list[Finding]:
        src = ctx.target.path
        out_dir = tempfile.mkdtemp(prefix="secagent-gl-", dir=ctx.workdir)
        os.chmod(out_dir, 0o777)
        docker = self.using_docker()
        s = "/src" if docker else src
        rp = "/out/gl.json" if docker else os.path.join(out_dir, "gl.json")
        mode = ["git", s] if os.path.isdir(os.path.join(src, ".git")) else ["dir", s]
        args = [*mode, "--report-format", "json", "--report-path", rp, "--redact", "--exit-code", "0", "--no-banner"]
        self.exec(ctx, args, mounts={src: "/src", out_dir: "/out"})
        try:
            items = json.loads(Path(out_dir, "gl.json").read_text())
        except (OSError, ValueError):
            items = []
        return parse_gitleaks(items, s, self.name)


# ============================================================ Trivy

def parse_trivy(data: dict, root: str | None, engine="trivy") -> list[Finding]:
    out = []
    for res in (data or {}).get("Results", []) or []:
        tgt = rel(res.get("Target", ""), root)
        for v in res.get("Vulnerabilities") or []:
            out.append(Finding(
                rule_id=f"dep.{v.get('VulnerabilityID')}", title=f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('Title') or v.get('VulnerabilityID')}"[:160],
                severity=Severity.parse(v.get("Severity")), engine=engine, location=tgt,
                description=(v.get("Description") or "")[:800],
                fix=f"Upgrade {v.get('PkgName')} to {v['FixedVersion']}." if v.get("FixedVersion") else "No fixed version yet; consider an alternative package or mitigation.",
                cwe=_cwes(v.get("CweIDs")), owasp=[A03], confidence="high", cve=v.get("VulnerabilityID"),
                package=v.get("PkgName"), installed_version=v.get("InstalledVersion"), fixed_version=v.get("FixedVersion"),
                references=[v["PrimaryURL"]] if v.get("PrimaryURL") else [], tags=["dependency"]))
        for m in res.get("Misconfigurations") or []:
            if m.get("Status") == "PASS":
                continue
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            mid = m.get("ID") or m.get("AVDID")
            out.append(Finding(
                cwe=[IAC_CWE[mid]] if mid in IAC_CWE else [],
                rule_id=f"iac.trivy.{m.get('ID') or m.get('AVDID')}", title=m.get("Title", "Misconfiguration"), severity=Severity.parse(m.get("Severity")),
                engine=engine, location=f"{tgt}:{line}" if line else tgt, description=m.get("Description", ""),
                fix=m.get("Resolution", ""), owasp=[A02], confidence="high", references=m.get("References", [])[:2]))
        for s in res.get("Secrets") or []:
            out.append(Finding(
                rule_id=f"secret.trivy.{s.get('RuleID')}", title=f"Hardcoded secret: {s.get('Title')}", severity=Severity.parse(s.get("Severity")),
                engine=engine, location=f"{tgt}:{s.get('StartLine', 0)}", evidence=s.get("Match", "")[:120],
                description="A credential is committed in the source.", fix="Revoke and rotate it, and load it from a secret manager.",
                cwe=["CWE-798"], owasp=["A07:2025 Authentication Failures"], confidence="high", tags=["secret"]))
    return out


class Trivy(Engine):
    name = "trivy"
    kinds = ("codebase", "desktop", "container")
    binary = "trivy"
    docker_image = "trivy"
    docker_cache = "/tmp/trivy-cache"
    weight = 3
    description = "Trivy: vulnerable dependencies, IaC misconfigurations and secrets; container images"

    def run(self, ctx: ScanContext) -> list[Finding]:
        warn = self.bad_version_warning()
        if warn:
            raise EngineSkipped(f"refusing to run a known-compromised Trivy build: {warn}")
        t = ctx.target
        docker = self.using_docker()
        cache = ["--cache-dir", "/tmp/trivy-cache"] if docker else []
        if t.kind == "container":
            if docker:
                raise EngineSkipped("scanning images through the Trivy container needs the Docker socket; install trivy locally")
            args = ["image", "--format", "json", "--quiet", "--scanners", "vuln,secret", t.meta["image"]]
            return parse_trivy(load_json(self.exec(ctx, args, env=dict(TRIVY_QUIET_ENV)).stdout, {}), None, self.name)
        src = t.path
        mount_src = "/src" if os.path.isdir(src) else f"/src/{os.path.basename(src)}"
        mounts = {src if os.path.isdir(src) else os.path.dirname(src): "/src"}
        mode = "fs" if t.kind == "codebase" else "rootfs"
        scanners = "vuln,misconfig,secret" if t.kind == "codebase" else "vuln,secret"
        args = [mode, "--format", "json", "--quiet", "--scanners", scanners, *cache, mount_src if docker else src]
        if ctx.offline:
            args.insert(1, "--skip-db-update")
        proc = self.exec(ctx, args, mounts=mounts, network=not ctx.offline, env=dict(TRIVY_QUIET_ENV))
        return parse_trivy(load_json(proc.stdout, {}), "/src" if docker else src, self.name)


# ============================================================ Grype

def parse_grype(data: dict, root: str | None, engine="grype") -> list[Finding]:
    out = []
    for m in (data or {}).get("matches", []) or []:
        v, a = m.get("vulnerability", {}), m.get("artifact", {})
        rel_ids = [r.get("id") for r in m.get("relatedVulnerabilities", []) or []]
        cve = next((i for i in [v.get("id"), *rel_ids] if i and i.startswith("CVE-")), v.get("id"))
        fixes = (v.get("fix") or {}).get("versions") or []
        locs = a.get("locations") or [{}]
        out.append(Finding(
            rule_id=f"dep.{v.get('id')}", title=f"{a.get('name')} {a.get('version')}: {cve}", severity=Severity.parse(v.get("severity")),
            engine=engine, location=rel(locs[0].get("path", ""), root), description=(v.get("description") or "")[:800],
            fix=f"Upgrade {a.get('name')} to {fixes[0]}." if fixes else "No fixed version listed yet.",
            owasp=[A03], confidence="high", cve=cve, package=a.get("name"), installed_version=a.get("version"),
            fixed_version=fixes[0] if fixes else None, references=(v.get("urls") or [])[:2], tags=["dependency", a.get("type", "")]))
    return out


class Grype(Engine):
    name = "grype"
    kinds = ("codebase", "desktop", "container", "mobile")
    binary = "grype"
    docker_image = "grype"
    docker_cache = "/root/.cache/grype"
    weight = 3
    description = "Anchore Grype (with Syft SBOM): known CVEs in packages, binaries and app bundles"

    def run(self, ctx: ScanContext) -> list[Finding]:
        t = ctx.target
        docker = self.using_docker()
        if t.kind == "container":
            if docker:
                raise EngineSkipped("install grype locally to scan images")
            src_arg, mounts, root = t.meta["image"], {}, None
        elif os.path.isdir(t.path):
            src_arg, mounts, root = ("dir:/src" if docker else f"dir:{t.path}"), {t.path: "/src"}, ("/src" if docker else t.path)
        else:
            src_arg = f"file:/src/{os.path.basename(t.path)}" if docker else f"file:{t.path}"
            mounts, root = {os.path.dirname(t.path): "/src"}, None
        proc = self.exec(ctx, [src_arg, "-o", "json", "-q"], mounts=mounts, network=not ctx.offline,
                         env={"GRYPE_CHECK_FOR_APP_UPDATE": "false", "GRYPE_DB_AUTO_UPDATE": "false" if ctx.offline else "true"})
        return parse_grype(load_json(proc.stdout, {}), root, self.name)


# ============================================================ OSV-Scanner

def parse_osv_scanner(data: dict, root: str | None, engine="osv-scanner") -> list[Finding]:
    from .builtin_deps import Package, vuln_to_finding
    out = []
    for res in (data or {}).get("results", []) or []:
        src = rel((res.get("source") or {}).get("path", ""), root)
        for p in res.get("packages", []) or []:
            pk = p.get("package", {})
            pkg = Package(pk.get("ecosystem", ""), pk.get("name", ""), pk.get("version", ""), src)
            for v in p.get("vulnerabilities", []) or []:
                f = vuln_to_finding(v, pkg, engine)
                out.append(f)
    return out


class OsvScanner(Engine):
    name = "osv-scanner"
    kinds = ("codebase",)
    binary = "osv-scanner"
    weight = 2
    description = "Google OSV-Scanner: lockfile vulnerabilities from OSV.dev"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.offline:
            raise EngineSkipped("needs internet (OSV.dev)")
        args = ["scan", "source", "-r", "--format", "json", ctx.target.path]
        proc = self.exec(ctx, args, ok_codes=(0, 1, 128))
        return parse_osv_scanner(load_json(proc.stdout, {}), ctx.target.path, self.name)


# ============================================================ Checkov

def parse_checkov(data, root: str | None, engine="checkov") -> list[Finding]:
    reports = data if isinstance(data, list) else [data or {}]
    out = []
    for rep in reports:
        for c in ((rep or {}).get("results") or {}).get("failed_checks", []) or []:
            lines = c.get("file_line_range") or [0]
            path = (c.get("file_path") or "").lstrip("/")
            cid = c.get("check_id")
            out.append(Finding(
                rule_id=f"iac.checkov.{cid}", title=c.get("check_name", "IaC misconfiguration"), cwe=[IAC_CWE[cid]] if cid in IAC_CWE else [],
                severity=Severity.parse(c.get("severity") or "medium"), engine=engine, location=f"{path}:{lines[0]}" if lines[0] else path,
                description=f"Resource {c.get('resource', '')} fails {c.get('check_id')}.", fix=c.get("guideline") or "See the Checkov guideline for this check.",
                owasp=[A02], confidence="high", references=[c["guideline"]] if c.get("guideline") else []))
    return out


class Checkov(Engine):
    name = "checkov"
    kinds = ("codebase",)
    binary = "checkov"
    docker_image = "checkov"
    weight = 3
    description = "Checkov: Terraform, CloudFormation, Kubernetes, Helm, Dockerfile, GitHub Actions policies"

    def applies(self, target, level):
        if not super().applies(target, level):
            return False
        root = Path(target.path)
        if root.is_file():
            return False
        pats = ("*.tf", "Dockerfile", "*.yaml", "*.yml", "*.json", "*.bicep")
        return any(next(root.rglob(p), None) for p in pats[:2]) or (root / ".github" / "workflows").exists() or \
            any(next(root.rglob(p), None) for p in ("*.bicep", "Chart.yaml", "kustomization.yaml"))

    def run(self, ctx: ScanContext) -> list[Finding]:
        src = ctx.target.path
        docker = self.using_docker()
        args = ["-d", "/src" if docker else src, "-o", "json", "--quiet", "--compact", "--skip-download"]
        proc = self.exec(ctx, args, mounts={src: "/src"}, ok_codes=(0, 1))
        return parse_checkov(load_json(proc.stdout, {}), "/src" if docker else src, self.name)


# ============================================================ Nuclei

NUCLEI_BUNDLED = str(Path(__file__).resolve().parent.parent / "rules" / "nuclei")
NUCLEI_SAFE_EXCLUDE = "dos,fuzz,fuzzing,intrusive,bruteforce,brute-force,sqli,xss,rce,lfi,ssrf,oast,injection,file-upload"
NUCLEI_ACTIVE_EXCLUDE = "dos,bruteforce,brute-force,intrusive"


def parse_nuclei(jsonl: str, engine="nuclei") -> list[Finding]:
    out = []
    for line in (jsonl or "").splitlines():
        r = load_json(line)
        if not isinstance(r, dict):
            continue
        info = r.get("info", {})
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        cves = [cves] if isinstance(cves, str) else cves
        ev = ", ".join(r.get("extracted-results") or [])[:200] or r.get("matcher-name", "")
        out.append(Finding(
            rule_id=f"nuclei.{r.get('template-id')}", title=info.get("name", r.get("template-id", "")), severity=Severity.parse(info.get("severity")),
            engine=engine, location=r.get("matched-at") or r.get("host", ""), description=(info.get("description") or "").strip()[:800],
            evidence=ev, fix=(info.get("remediation") or "").strip() or "See the template references.",
            cwe=_cwes(cls.get("cwe-id") if isinstance(cls.get("cwe-id"), list) else [cls.get("cwe-id")]), confidence="high",
            cve=cves[0].upper() if cves else None, references=(info.get("reference") or [])[:3] if isinstance(info.get("reference"), list) else []))
    return out


def docker_host_url(url: str) -> tuple[str, list[str]]:
    """Make localhost targets reachable from inside a container."""
    p = urlparse(url)
    if p.hostname in ("localhost", "127.0.0.1", "::1"):
        url = url.replace(p.hostname, "host.docker.internal", 1)
        return url, ["--add-host", "host.docker.internal:host-gateway"]
    return url, []


def undocker(findings: list[Finding], original: str, inside: str) -> list[Finding]:
    """Put the real host back into findings from a tool that reached a local target as host.docker.internal."""
    a, b = urlparse(inside).netloc, urlparse(original).netloc
    if a and b and a != b:
        for f in findings:
            f.location = (f.location or "").replace(a, b)
            f.evidence = (f.evidence or "").replace(a, b)
    return findings


class Nuclei(Engine):
    name = "nuclei"
    kinds = ("url",)
    min_level = Level.SAFE
    binary = "nuclei"
    docker_image = "nuclei"
    docker_cache = "/root"
    weight = 3
    description = "ProjectDiscovery Nuclei templates: known CVEs, misconfigurations, exposures (rate-limited)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        url = ctx.target.url
        rate = str(max(1, min(int(ctx.rate * 3), 20)))
        exclude = NUCLEI_ACTIVE_EXCLUDE if ctx.level >= Level.ACTIVE else NUCLEI_SAFE_EXCLUDE
        extra = []
        if self.using_docker():
            url, extra = docker_host_url(url)
        args = ["-u", url, "-jsonl", "-silent", "-nc", "-rl", rate, "-c", "5", "-timeout", "10", "-retries", "1",
                "-etags", exclude, "-no-interactsh", "-disable-update-check", "-follow-host-redirects"]
        if ctx.level < Level.ACTIVE:
            args += ["-type", "http", "-ept", "javascript,code,headless"]
        headers = ctx.options.get("auth_headers") or {}
        if headers:
            # Nuclei's secret file keeps the session out of the command line
            sec_dir = tempfile.mkdtemp(prefix="secagent-nsec-", dir=ctx.workdir)
            sec = os.path.join(sec_dir, "auth.yaml")
            host = urlparse(url).hostname
            lines = ["static:", "  - type: header", "    domains:", f"      - {json.dumps(host)}", "    headers:"]
            for k, v in headers.items():
                lines += [f"      - key: {json.dumps(k)}", f"        value: {json.dumps(v)}"]
            fd = os.open(sec, os.O_WRONLY | os.O_CREAT, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write("\n".join(lines) + "\n")
            if self.using_docker():
                os.chmod(sec_dir, 0o755); os.chmod(sec, 0o644)   # container user must read it; folder is private to this scan
                args += ["-sf", "/secrets/auth.yaml"]
                extra += ["-v", f"{sec_dir}:/secrets:ro"]
            else:
                args += ["-sf", sec]
        community = self._ensure_templates(ctx)
        # secagent's own templates always run; the community set runs too when it is installed
        bundled = "/secagent-templates" if self.using_docker() else NUCLEI_BUNDLED
        if self.using_docker():
            extra += ["-v", f"{NUCLEI_BUNDLED}:/secagent-templates:ro"]
        args += ["-t", bundled] + (["-t", community] if community else [])
        if not community:
            ctx.log("  [nuclei] community templates unavailable; running secagent's bundled templates only")
        proc = self.exec(ctx, args, network=True, docker_args=extra, ok_codes=(0, 1))
        if "no templates provided" in (proc.stderr or "") or "Could not run nuclei" in (proc.stderr or ""):
            raise RuntimeError("nuclei could not run: " + (proc.stderr or "")[-200:])
        return parse_nuclei(proc.stdout, self.name)

    def _ensure_templates(self, ctx: ScanContext) -> str | None:
        """Return the community template folder (as the engine sees it), downloading it on first use."""
        from .base import CACHE_DIR
        docker = self.using_docker()
        where = (CACHE_DIR / self.name / "nuclei-templates") if docker else (Path.home() / "nuclei-templates")
        seen_as = "/root/nuclei-templates" if docker else str(where)
        has = lambda: where.is_dir() and next(where.rglob("*.yaml"), None) is not None
        if has():
            return seen_as
        if not ctx.offline:
            ctx.log("  [nuclei] downloading the community templates (first run only)")
            try:
                self.exec(ctx, ["-update-templates"], network=True, ok_codes=(0, 1), timeout=900)
            except Exception:   # noqa: BLE001
                pass
        return seen_as if has() else None


# ============================================================ OWASP ZAP

def parse_zap(data: dict, engine="zap") -> list[Finding]:
    out = []
    risk = {0: Severity.INFO, 1: Severity.LOW, 2: Severity.MEDIUM, 3: Severity.HIGH}
    for site in (data or {}).get("site", []) or []:
        for a in site.get("alerts", []) or []:
            inst = a.get("instances") or [{}]
            first = inst[0]
            clean = lambda s: re.sub(r"<[^>]+>", " ", s or "").strip()
            out.append(Finding(
                rule_id=f"zap.{a.get('pluginid')}", title=a.get("alert") or a.get("name", ""), severity=risk.get(int(a.get("riskcode", 1)), Severity.LOW),
                engine=engine, location=first.get("uri", site.get("@name", "")), description=clean(a.get("desc"))[:800],
                evidence=(first.get("evidence") or first.get("param") or "")[:200], fix=clean(a.get("solution"))[:600],
                cwe=[f"CWE-{a['cweid']}"] if str(a.get("cweid", "")).isdigit() and a.get("cweid") not in ("0", "-1") else [],
                confidence={"3": "high", "2": "medium", "1": "low"}.get(str(a.get("confidence")), "medium"),
                references=re.findall(r"https?://[^\s<]+", a.get("reference") or "")[:2],
                tags=[f"instances:{len(inst)}"]))
    return out


def zap_auth_env(ctx: ScanContext, url: str) -> dict[str, str]:
    """ZAP's packaged scans add one header to every request when ZAP_AUTH_HEADER(_VALUE) are set."""
    h = ctx.options.get("auth_headers") or {}
    if not h:
        return {}
    name = "Authorization" if "Authorization" in h else ("Cookie" if "Cookie" in h else next(iter(h)))
    return {"ZAP_AUTH_HEADER": name, "ZAP_AUTH_HEADER_VALUE": h[name], "ZAP_AUTH_HEADER_SITE": urlparse(url).netloc}


# Never sent during ZAP's active scan: links that log out, delete, pay or change account state. The session cookie
# could be thrown away, or a staging database filled with junk, which is why Active needs a staging copy anyway.
ZAP_EXCLUDE = (r"(?i).*(log-?out|sign-?out|delete|remove|destroy|drop|unsubscribe|deactivate|disable|reset|revoke|"
               r"close-?account|/pay|checkout|purchase|transfer|approve|reject|archive).*")
# Active-scan rules switched off: they try to crash the server (buffer overflow, format string) rather than find bugs.
ZAP_RULES_OFF = (30001, 30002)


def zap_plan(ctx: ScanContext, url: str, profile: str, minutes: int, rate: float) -> tuple[dict, dict, list[str]]:
    """A ZAP Automation Framework plan for an authenticated active scan, the environment it needs, and the
    `-config` settings that add the login session to every request ZAP sends to the target.

    The session (cookie or token) comes from secagent's own login. It reaches ZAP only as an environment variable
    that the shell inside the container expands, so it is never written into the plan file or shown by
    `docker inspect`. (The plan's own replacer job can't read environment variables, which is why this is
    a startup setting instead.)"""
    import re as _re
    p = urlparse(url)
    origin = f"{p.scheme}://{p.netloc}"
    esc = _re.escape(origin)
    excludes = [ZAP_EXCLUDE] + [f"{esc}{_re.escape(x)}.*" for x in ctx.options.get("auth_exclude", []) if x]
    env, config = {}, []
    h = ctx.options.get("auth_headers") or {}
    if h:
        name = "Authorization" if "Authorization" in h else ("Cookie" if "Cookie" in h else next(iter(h)))
        env["SECAGENT_ZAP_AUTH"] = h[name]
        r = "replacer.full_list(0)."
        config = [f"{r}description=secagent session", f"{r}enabled=true", f"{r}matchtype=REQ_HEADER",
                  f"{r}matchstr={name}", f"{r}regex=false", f"{r}url={esc}.*"]
    jobs = [{"type": "spider", "parameters": {"context": "secagent", "url": url, "maxDuration": minutes,
                                              "maxDepth": 6, "maxChildren": 60}}]
    if profile == "deep":
        jobs.append({"type": "spiderAjax", "parameters": {"context": "secagent", "url": url, "maxDuration": minutes,
                                                          "browserId": "firefox-headless", "maxCrawlDepth": 6}})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": 5}})
    jobs.append({"type": "activeScan", "parameters": {
        "context": "secagent", "maxRuleDurationInMins": 5, "maxScanDurationInMins": int(ctx.options.get("zap_active_minutes", 30)),
        "threadPerHost": 2, "delayInMs": max(0, int(1000 / max(rate, 0.2)) - 50), "handleAntiCSRFTokens": True},
        "policyDefinition": {"defaultStrength": "medium", "defaultThreshold": "medium",
                             "rules": [{"id": r, "strength": "off"} for r in ZAP_RULES_OFF]}})
    jobs.append({"type": "report", "parameters": {"template": "traditional-json", "reportDir": "/zap/wrk", "reportFile": "zap",
                                                  "reportTitle": "secagent"}, "risks": ["info", "low", "medium", "high"]})
    plan = {"env": {"contexts": [{"name": "secagent", "urls": [url], "includePaths": [f"{esc}.*"], "excludePaths": excludes}],
                    "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": True}},
            "jobs": jobs}
    return plan, env, config


def zap_command(zap: str, plan_path: str, config: list[str]) -> str:
    """The shell command that starts ZAP with the session replacer and runs the plan."""
    import shlex
    parts = ["exec", shlex.quote(zap), "-cmd"]
    for c in config:
        parts += ["-config", shlex.quote(c)]
    if config:
        parts += ["-config", '"replacer.full_list(0).replacement=$SECAGENT_ZAP_AUTH"']
    parts += ["-autorun", shlex.quote(plan_path)]
    return " ".join(parts)


class Zap(Engine):
    name = "zap"
    kinds = ("url",)
    min_level = Level.SAFE
    binary = "zap-baseline.py"
    docker_image = "zap"
    weight = 5
    description = "OWASP ZAP: crawl + passive scan at 'safe'; logged-in active DAST at 'active' (Automation Framework)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.level >= Level.ACTIVE:
            return self._active(ctx)
        out_dir = tempfile.mkdtemp(prefix="secagent-zap-", dir=ctx.workdir)
        os.chmod(out_dir, 0o777)
        url = ctx.target.url
        script = "zap-baseline.py"
        minutes = str(ctx.options.get("zap_minutes", 2))
        zopts = "-config scanner.threadPerHost=2 -config scanner.delayInMs=250 -config connection.timeoutInSecs=30"
        extra = []
        env = zap_auth_env(ctx, url)
        if self.using_docker():
            url, extra = docker_host_url(url)
            if env:
                env["ZAP_AUTH_HEADER_SITE"] = urlparse(url).netloc
            args = [script, "-t", url, "-J", "zap.json", "-I", "-m", minutes, "-z", zopts]
            self.exec(ctx, args, mounts={out_dir: "/zap/wrk"}, network=True, docker_args=extra, ok_codes=(0, 1, 2),
                      timeout=max(ctx.timeout, 3600), env=env)
        else:
            import shutil
            local = shutil.which(script)
            if not local:
                raise EngineSkipped(f"{script} not on PATH")
            proc = subprocess.run([local, "-t", url, "-J", os.path.join(out_dir, "zap.json"), "-I", "-m", minutes, "-z", zopts],
                                  capture_output=True, text=True, timeout=max(ctx.timeout, 3600), cwd=out_dir,
                                  env={**os.environ, **env})
            if proc.returncode not in (0, 1, 2):
                raise RuntimeError(proc.stderr[-300:])
        data = load_json(Path(out_dir, "zap.json").read_text() if Path(out_dir, "zap.json").exists() else "{}", {})
        return undocker(parse_zap(data, self.name), ctx.target.url, url)

    def _active(self, ctx: ScanContext) -> list[Finding]:
        """Logged-in active scan through ZAP's Automation Framework: spider (plus AJAX spider on 'deep'), passive scan,
        then the active scan with a time limit, a request delay, crash-type rules off and risky links excluded."""
        import json as _json
        import shutil
        out_dir = tempfile.mkdtemp(prefix="secagent-zap-", dir=ctx.workdir)
        os.chmod(out_dir, 0o777)
        url, extra = ctx.target.url, []
        docker = self.using_docker()
        if docker:
            url, extra = docker_host_url(url)
        plan, env, config = zap_plan(ctx, url, str(ctx.options.get("profile", "standard")),
                                     int(ctx.options.get("zap_minutes", 2)), float(ctx.rate))
        if not docker:
            plan["jobs"][-1]["parameters"]["reportDir"] = out_dir
        plan_path = Path(out_dir, "plan.yaml")
        plan_path.write_text(_json.dumps(plan, indent=1))         # JSON is valid YAML; no secrets in it
        os.chmod(plan_path, 0o644)
        minutes = int(ctx.options.get("zap_active_minutes", 30)) + 3 * int(ctx.options.get("zap_minutes", 2)) + 10
        ctx.log(f"  [zap] active scan of {ctx.target.url} (limit {ctx.options.get('zap_active_minutes', 30)} min, "
                f"{'logged in' if config else 'not logged in'})")
        if docker:
            proc = self.exec(ctx, ["sh", "-c", zap_command("zap.sh", "/zap/wrk/plan.yaml", config)], mounts={out_dir: "/zap/wrk"},
                             network=True, docker_args=extra, ok_codes=(0, 1, 2), timeout=max(ctx.timeout, minutes * 60), env=env)
        else:
            local = shutil.which("zap.sh") or shutil.which("zap")
            if not local:
                raise EngineSkipped("zap.sh not on PATH (or use Docker)")
            proc = subprocess.run(["sh", "-c", zap_command(local, str(plan_path), config)], capture_output=True, text=True,
                                  timeout=max(ctx.timeout, minutes * 60), cwd=out_dir, env={**os.environ, **env})
            if proc.returncode not in (0, 1, 2):
                raise RuntimeError(proc.stderr[-300:])
        report = Path(out_dir, "zap.json")
        if not report.exists():
            tail = (getattr(proc, "stdout", "") or "")[-400:]
            raise RuntimeError(f"ZAP did not write a report: {tail}")
        findings = undocker(parse_zap(load_json(report.read_text(), {}), self.name), ctx.target.url, url)
        self._check_session(ctx)
        return findings

    @staticmethod
    def _check_session(ctx: ScanContext) -> None:
        sess, prof = ctx.options.get("auth_ext_session"), ctx.options.get("auth_ext_profile")
        if not (sess and prof):
            return
        from ..auth import logged_in
        try:
            ok = logged_in(sess.http, prof)
        except Exception:  # noqa: BLE001
            ok = None
        if ok is False:
            ctx.options.setdefault("engine_notes", []).append(
                "ZAP's session ended during the active scan (a link may have logged it out), so pages behind the login "
                "may be only partly tested. Add the link to the login's 'exclude' list and run again.")


# ============================================================ testssl.sh

def parse_testssl(items: list, host: str, engine="testssl") -> list[Finding]:
    out = []
    for it in items or []:
        sev = str(it.get("severity", "")).upper()
        if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            continue
        out.append(Finding(
            rule_id=f"tls.{it.get('id')}", title=f"TLS: {it.get('id')} {it.get('finding', '')}"[:140], severity=Severity.parse(sev.lower()),
            engine=engine, location=f"https://{host}", description=it.get("finding", ""), fix="Update the TLS configuration (Mozilla SSL Configuration Generator 'intermediate' profile is a good baseline).",
            cwe=_cwes([it.get("cwe")]), owasp=[A04], cve=(it.get("cve") or "").split(" ")[0] or None, confidence="high",
            references=["https://ssl-config.mozilla.org/"]))
    return out


class TestSSL(Engine):
    name = "testssl"
    kinds = ("url",)
    min_level = Level.SAFE
    binary = "testssl.sh"
    weight = 3
    description = "testssl.sh deep TLS review (protocols, ciphers, known TLS CVEs)"

    def local_path(self):
        from .base import find_binary
        return find_binary("testssl.sh") or find_binary("testssl")

    def run(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.target.url.startswith("https://"):
            raise EngineSkipped("target is not HTTPS")
        out = os.path.join(tempfile.mkdtemp(prefix="secagent-tls-", dir=ctx.workdir), "tls.json")
        p = urlparse(ctx.target.url)
        self.exec(ctx, ["--jsonfile", out, "--quiet", "--warnings", "off", "--fast", f"{p.hostname}:{p.port or 443}"], ok_codes=tuple(range(0, 256)))
        try:
            items = json.loads(Path(out).read_text())
        except (OSError, ValueError):
            items = []
        return parse_testssl(items, p.hostname, self.name)


# ============================================================ Nmap (active only)

RISKY_PORTS = {21: ("FTP", Severity.MEDIUM), 23: ("Telnet", Severity.HIGH), 445: ("SMB", Severity.HIGH), 3389: ("RDP", Severity.HIGH),
               3306: ("MySQL", Severity.HIGH), 5432: ("PostgreSQL", Severity.HIGH), 6379: ("Redis", Severity.HIGH),
               27017: ("MongoDB", Severity.HIGH), 9200: ("Elasticsearch", Severity.HIGH), 11211: ("Memcached", Severity.HIGH),
               2375: ("Docker API", Severity.CRITICAL), 5900: ("VNC", Severity.HIGH), 1433: ("MS SQL", Severity.HIGH),
               9000: ("PHP-FPM/Portainer", Severity.MEDIUM), 8080: ("HTTP alt", Severity.INFO), 22: ("SSH", Severity.INFO)}


def parse_nmap(xml_text: str, engine="nmap") -> list[Finding]:
    out = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for host in root.iter("host"):
        addr = (host.find("address").get("addr") if host.find("address") is not None else "?")
        for port in host.iter("port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            num = int(port.get("portid", 0))
            svc = port.find("service")
            product = " ".join(filter(None, [svc.get("name"), svc.get("product"), svc.get("version")])) if svc is not None else ""
            label, sev = RISKY_PORTS.get(num, (product or "service", Severity.INFO))
            if num in (80, 443):
                continue
            out.append(Finding(
                rule_id=f"net.open-port-{num}", title=f"Port {num} ({label}) is reachable from the internet", severity=sev, engine=engine,
                location=f"{addr}:{num}", description=f"Detected: {product or 'unknown service'}.",
                fix="Close it at the firewall or restrict it to a VPN / allow-listed IPs if it isn't meant to be public.",
                cwe=["CWE-284"], owasp=[A02], evidence=product, confidence="high"))
    return out


class Nmap(Engine):
    name = "nmap"
    kinds = ("url",)
    min_level = Level.ACTIVE
    binary = "nmap"
    weight = 3
    description = "Nmap service discovery on the 100 most common ports (active level only, slow timing)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        host = ctx.target.host
        ports = ["-p", str(ctx.options["nmap_ports"])] if ctx.options.get("nmap_ports") else ["--top-ports", "100"]
        proc = self.exec(ctx, ["-sV", *ports, "-T3", "-Pn", "--max-rate", "50", "-oX", "-", host])
        return parse_nmap(proc.stdout, self.name)


# ============================================================ MobSF

def parse_mobsf(rep: dict, engine="mobsf") -> list[Finding]:
    out = []
    sevmap = {"high": Severity.HIGH, "warning": Severity.MEDIUM, "medium": Severity.MEDIUM, "info": Severity.INFO,
              "low": Severity.LOW, "secure": None, "good": None, "hotspot": Severity.LOW}

    def add(rule, title, sev_raw, loc, desc, cwe=None, owasp=None, ev=""):
        sev = sevmap.get(str(sev_raw).lower(), Severity.LOW)
        if sev is None:
            return
        out.append(Finding(rule_id=f"mobsf.{rule}", title=str(title)[:150], severity=sev, engine=engine, location=loc,
                           description=re.sub(r"<[^>]+>", " ", str(desc or ""))[:800], cwe=_cwes([cwe]), owasp=[o for o in [owasp] if o],
                           evidence=ev, fix="See MobSF's description and the OWASP MASVS reference.", confidence="medium", tags=["mobile"]))

    man = rep.get("manifest_analysis") or {}
    for f in man.get("manifest_findings", []) if isinstance(man, dict) else []:
        add(f.get("rule", "manifest"), f.get("title", "Manifest issue"), f.get("severity"), "AndroidManifest.xml", f.get("description"))
    code = (rep.get("code_analysis") or {})
    findings = code.get("findings", code) if isinstance(code, dict) else {}
    for rid, f in (findings or {}).items():
        if not isinstance(f, dict) or "metadata" not in f:
            continue
        md = f["metadata"]
        files = list((f.get("files") or {}).items())
        loc = f"{files[0][0]}:{str(files[0][1]).split(',')[0]}" if files else "code"
        add(rid, md.get("description", rid)[:120], md.get("severity"), loc, md.get("description"), md.get("cwe"), md.get("owasp-mobile"),
            ev=f"{len(files)} file(s)")
    net = rep.get("network_security") or {}
    for f in net.get("network_findings", []) if isinstance(net, dict) else []:
        add("network", f.get("description", "Network security")[:120], f.get("severity"), ", ".join(f.get("scope", []))[:100] or "network_security_config", f.get("description"))
    ats = rep.get("ats_analysis") or {}
    for f in ats.get("ats_findings", []) if isinstance(ats, dict) else []:
        add("ats", f.get("issue", "ATS"), f.get("severity"), "Info.plist", f.get("description"))
    binx = rep.get("binary_analysis") or {}
    for f in binx.get("findings", []) if isinstance(binx, dict) else []:
        add("binary", f.get("issue", "Binary protection"), f.get("severity"), "binary", f.get("description"), f.get("cwe"), f.get("owasp-mobile"))
    for s in rep.get("secrets", []) or []:
        out.append(Finding("mobsf.secret", "Possible hardcoded secret", Severity.MEDIUM, engine, "app", "MobSF found a value that looks like a secret.",
                           evidence=str(s)[:120], fix="Remove secrets from the app; anything shipped in an app can be extracted.",
                           cwe=["CWE-798"], owasp=["M1:2024 Improper Credential Usage"], confidence="low", tags=["secret", "mobile"]))
    return out


def _multipart(path: str) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    with open(path, "rb") as fh:
        content = fh.read()
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{os.path.basename(path)}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + content + f"\r\n--{boundary}--\r\n".encode()
    return body, f"multipart/form-data; boundary={boundary}"


class MobSF(Engine):
    name = "mobsf"
    kinds = ("mobile",)
    docker_image = "mobsf"
    weight = 5
    description = "MobSF static analysis (uses MOBSF_URL + MOBSF_API_KEY, or starts the pinned container on 127.0.0.1)"

    def available(self, ctx=None):
        if os.environ.get("MOBSF_URL") and os.environ.get("MOBSF_API_KEY"):
            return True, "MobSF server " + os.environ["MOBSF_URL"]
        return super().available(ctx)

    def _api(self, base, key, ep, data: bytes, ctype="application/x-www-form-urlencoded", timeout=900):
        req = urllib.request.Request(f"{base}/api/v1/{ep}", data=data, headers={"Authorization": key, "Content-Type": ctype})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")

    def run(self, ctx: ScanContext) -> list[Finding]:
        from urllib.parse import urlencode
        base, key, container = os.environ.get("MOBSF_URL"), os.environ.get("MOBSF_API_KEY"), None
        if not (base and key):
            if not self.docker_ok(ctx):
                raise EngineSkipped("set MOBSF_URL and MOBSF_API_KEY, or install Docker")
            key = secrets.token_hex(24)
            port = 18000 + secrets.randbelow(1000)
            argv = docker_argv("mobsf", [], {}, network=True, extra=["-d", "-p", f"127.0.0.1:{port}:8000", "-e", f"MOBSF_API_KEY={key}"])
            argv = [a for a in argv if a not in ("--cap-drop", "ALL")]  # MobSF's entrypoint needs default caps
            container = subprocess.run(argv, capture_output=True, text=True, timeout=600).stdout.strip()
            if not container:
                raise RuntimeError("could not start the MobSF container")
            base = f"http://127.0.0.1:{port}"
            ctx.log("  [mobsf] waiting for MobSF to start...")
            for _ in range(90):
                try:
                    urllib.request.urlopen(base, timeout=3)
                    break
                except Exception:
                    time.sleep(2)
        try:
            body, ctype = _multipart(ctx.target.path)
            up = self._api(base, key, "upload", body, ctype)
            h = up["hash"]
            self._api(base, key, "scan", urlencode({"hash": h}).encode())
            rep = self._api(base, key, "report_json", urlencode({"hash": h}).encode())
            if not os.environ.get("MOBSF_URL"):
                pass
            else:
                try:
                    self._api(base, key, "delete_scan", urlencode({"hash": h}).encode(), timeout=60)
                except Exception:
                    pass
            return parse_mobsf(rep, self.name)
        finally:
            if container:
                subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=120)


# ============================================================ TruffleHog

def parse_trufflehog(jsonl: str, root: str | None, engine="trufflehog") -> list[Finding]:
    out = []
    for line in (jsonl or "").splitlines():
        r = load_json(line)
        if not isinstance(r, dict) or "DetectorName" not in r:
            continue
        data = (r.get("SourceMetadata") or {}).get("Data") or {}
        meta = next(iter(data.values()), {}) if data else {}
        path, ln, commit = meta.get("file", ""), meta.get("line"), meta.get("commit")
        verified = bool(r.get("Verified"))
        out.append(Finding(
            rule_id=f"secret.trufflehog.{str(r.get('DetectorName')).lower()}",
            title=f"{'Live' if verified else 'Possible'} {r.get('DetectorName')} credential" + (" (confirmed working)" if verified else ""),
            severity=Severity.CRITICAL if verified else Severity.HIGH, engine=engine,
            location=f"{rel(path, root)}:{ln}" if ln else rel(path, root),
            description="TruffleHog recognised this as a real credential format" + (" and confirmed with the provider that it works" if verified else "")
                        + (f"; it is in git history (commit {commit[:10]})" if commit else "") + ".",
            evidence=r.get("Redacted") or "", fix="Revoke and rotate it at the provider, then remove it from code and git history.",
            cwe=["CWE-798"], owasp=["A07:2025 Authentication Failures"], confidence="high" if verified else "medium", tags=["secret"]))
    return out


class TruffleHog(Engine):
    name = "trufflehog"
    kinds = ("codebase",)
    binary = "trufflehog"
    docker_image = "trufflehog"
    weight = 2
    description = "TruffleHog: 800+ credential detectors over files and git history (provider verification off unless --verify-secrets)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        src = ctx.target.path
        docker = self.using_docker()
        s = "/src" if docker else src
        git = os.path.isdir(os.path.join(src, ".git"))
        args = (["git", f"file://{s}"] if git else ["filesystem", s]) + ["--json", "--no-update"]
        if not ctx.options.get("verify_secrets"):
            # verification sends each found secret to its provider's API; only do that when the operator asks
            args.append("--no-verification")
        proc = self.exec(ctx, args, mounts={src: "/src"}, ok_codes=(0, 183), network=bool(ctx.options.get("verify_secrets")))
        return parse_trufflehog(proc.stdout, s, self.name)


# ============================================================ Syft (SBOM)

class Syft(Engine):
    name = "syft"
    kinds = ("codebase", "desktop", "container", "mobile")
    binary = "syft"
    docker_image = "syft"
    weight = 2
    description = "Syft: writes a CycloneDX software bill of materials (sbom.cdx.json) next to the report"

    def configured(self, ctx):
        return bool(ctx.options.get("sbom_dir"))

    def run(self, ctx: ScanContext) -> list[Finding]:
        out_dir = ctx.options.get("sbom_dir")
        if not out_dir:
            raise EngineSkipped("add --sbom to write an SBOM")
        t = ctx.target
        docker = self.using_docker()
        if t.kind == "container":
            if docker:
                raise EngineSkipped("install syft locally to read images")
            src, mounts = t.meta["image"], {}
        elif os.path.isdir(t.path):
            src, mounts = ("dir:/src" if docker else f"dir:{t.path}"), {t.path: "/src"}
        else:
            src = f"file:/src/{os.path.basename(t.path)}" if docker else f"file:{t.path}"
            mounts = {os.path.dirname(t.path): "/src"}
        proc = self.exec(ctx, [src, "-o", "cyclonedx-json", "-q"], mounts=mounts)
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, "sbom.cdx.json")
        Path(path).write_text(proc.stdout)
        n = len((load_json(proc.stdout, {}) or {}).get("components", []) or [])
        ctx.log(f"  [syft] SBOM with {n} components written to {path}")
        ctx.options.setdefault("artifacts", {})["sbom"] = path
        return []


# ============================================================ ZAP API scan

class ZapApi(Engine):
    name = "zap-api"
    kinds = ("url",)
    min_level = Level.SAFE
    binary = "zap-api-scan.py"
    docker_image = "zap"
    weight = 5
    description = "OWASP ZAP API scan from an OpenAPI spec: passive at 'safe' (-S), active checks at 'active'"

    def configured(self, ctx):
        return bool(ctx.options.get("api_spec"))

    def run(self, ctx: ScanContext) -> list[Finding]:
        spec = ctx.options.get("api_spec")
        if not spec:
            raise EngineSkipped("no --api-spec given")
        if not self.using_docker():
            raise EngineSkipped("zap-api runs through the ZAP Docker image")
        out_dir = tempfile.mkdtemp(prefix="secagent-zapi-", dir=ctx.workdir)
        os.chmod(out_dir, 0o777)
        extra: list[str] = []
        if re.match(r"^https?://", spec):
            target, extra = docker_host_url(spec)
        else:
            import shutil
            shutil.copy(spec, os.path.join(out_dir, "spec" + (Path(spec).suffix or ".json")))
            os.chmod(os.path.join(out_dir, "spec" + (Path(spec).suffix or ".json")), 0o644)
            target = "/zap/wrk/spec" + (Path(spec).suffix or ".json")
            _, extra = docker_host_url(ctx.target.url)
        env = zap_auth_env(ctx, ctx.target.url)
        args = ["zap-api-scan.py", "-t", target, "-f", "openapi", "-J", "zap.json", "-I",
                "-z", "-config scanner.threadPerHost=2 -config scanner.delayInMs=250"]
        p = urlparse(ctx.target.url)
        if p.hostname in ("localhost", "127.0.0.1"):
            args += ["-O", ctx.target.url.replace(p.hostname, "host.docker.internal", 1).rstrip("/")]
        if ctx.level < Level.ACTIVE:
            args.append("-S")       # safe mode: skip the active scan
        self.exec(ctx, args, mounts={out_dir: "/zap/wrk"}, network=True, docker_args=extra, ok_codes=(0, 1, 2),
                  timeout=max(ctx.timeout, 3600), env=env)
        f = Path(out_dir, "zap.json")
        return parse_zap(load_json(f.read_text() if f.exists() else "{}", {}), self.name)


# ============================================================ Prowler (cloud accounts)

PROWLER_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW,
               "informational": Severity.INFO}
PROWLER_ENV = {
    "aws": ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION",
            "AWS_PROFILE", "AWS_ENDPOINT_URL"),
    "azure": ("AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID"),
    "gcp": ("GOOGLE_CLOUD_PROJECT",),
}


def parse_prowler(items: list, engine: str = "prowler", group_over: int = 10) -> list[Finding]:
    """Failed checks from Prowler's JSON-OCSF output. A check that fails on many resources becomes one finding."""
    import re as _re
    by: dict[str, list[dict]] = {}
    for i in items or []:
        if i.get("status_code") != "FAIL" or (i.get("status") or "").lower() == "muted":
            continue
        by.setdefault((i.get("metadata") or {}).get("event_code") or "?", []).append(i)
    out = []
    for code, rows in by.items():
        groups = [rows] if len(rows) > group_over else [[r] for r in rows]
        for g in groups:
            i = g[0]
            fi = i.get("finding_info") or {}
            res = (i.get("resources") or [{}])[0]
            where = res.get("uid") or res.get("name") or ((i.get("cloud") or {}).get("account") or {}).get("uid", "")
            detail = (i.get("status_detail") or fi.get("title") or code).strip().rstrip(".")
            if len(g) > 1:
                names = [(r.get("resources") or [{}])[0].get("name") or (r.get("resources") or [{}])[0].get("uid", "") for r in g]
                detail = f"{fi.get('title') or code}: fails on {len(g)} resources"
                where = f"{len(g)} resources, e.g. {', '.join(n for n in names[:3] if n)}"
            clean = lambda s: _re.sub(r"[*`]", "", s or "")
            out.append(Finding(
                rule_id=f"prowler.{code}", title=detail[:160], severity=PROWLER_SEV.get(str(i.get("severity", "")).lower(), Severity.MEDIUM),
                engine=engine, location=str(where)[:300], description=clean(" ".join(x for x in (fi.get("desc"), i.get("risk_details")) if x))[:800],
                fix=clean((i.get("remediation") or {}).get("desc"))[:600], confidence="high",
                references=[u for u in (i.get("remediation") or {}).get("references", []) if str(u).startswith("https://")][:2],
                tags=["cloud", (i.get("cloud") or {}).get("provider", ""), f"instances:{len(g)}"]))
    return out


class Prowler(Engine):
    name = "prowler"
    kinds = ("cloud",)
    binary = "prowler"
    docker_image = "prowler"
    weight = 4
    description = "Prowler: hundreds of AWS, Azure and Google Cloud security checks (CIS, PCI, ISO 27001 mappings), read-only"

    def applies(self, target, level) -> bool:          # not for Kubernetes, so no "install it" note there
        return super().applies(target, level) and target.platform in ("aws", "gcp", "azure")

    def available(self, ctx: ScanContext | None = None):
        if ctx is not None and ctx.target.platform not in ("aws", "gcp", "azure"):
            return False, "AWS, Google Cloud and Azure only (Kubernetes uses trivy-k8s)"
        return super().available(ctx)

    def run(self, ctx: ScanContext) -> list[Finding]:
        t = ctx.target
        out_dir = tempfile.mkdtemp(prefix="secagent-prowler-", dir=ctx.workdir)
        os.chmod(out_dir, 0o777)
        docker = self.using_docker()
        o = "/out" if docker else out_dir
        args = [t.platform]
        acct = t.meta.get("account") or ""
        env = {k: os.environ[k] for k in PROWLER_ENV.get(t.platform, ()) if os.environ.get(k)}
        ro: list[str] = []                     # credential files go into the container read-only
        if t.platform == "aws":
            if acct:
                args += ["--profile", acct]
            if ctx.options.get("cloud_region"):
                args += ["--region", ctx.options["cloud_region"]]
            aws_dir = os.path.expanduser("~/.aws")
            if docker and os.path.isdir(aws_dir):
                ro += ["-v", f"{aws_dir}:/home/prowler/.aws:ro"]
        elif t.platform == "gcp":
            args += ["--project-ids", acct] if acct else []
            cred = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
            if cred and os.path.isfile(cred):
                env["GOOGLE_APPLICATION_CREDENTIALS"] = "/creds/gcp.json" if docker else cred
                if docker:
                    ro += ["-v", f"{os.path.abspath(cred)}:/creds/gcp.json:ro"]
            elif docker:
                raise EngineSkipped("set GOOGLE_APPLICATION_CREDENTIALS to a service-account key file for Prowler in Docker")
        elif t.platform == "azure":
            if not all(os.environ.get(k) for k in PROWLER_ENV["azure"]):
                raise EngineSkipped("set AZURE_CLIENT_ID, AZURE_CLIENT_SECRET and AZURE_TENANT_ID (a Reader service principal) for Prowler")
            args += ["--sp-env-auth"] + (["--subscription-ids", acct] if acct else [])
        services = sorted(ctx.options.get("cloud_services") or [])
        if services:
            if not all(re.match(r"^[a-z0-9_-]{1,40}$", x) for x in services):
                raise EngineSkipped("service names are short words like s3, iam or ec2")
            args += ["--services", *services]
        args += ["--output-formats", "json-ocsf", "--output-directory", o, "--output-filename", "prowler", "--no-banner",
                 "--ignore-exit-code-3"]
        if docker:
            local_endpoint = os.environ.get("AWS_ENDPOINT_URL", "").startswith(("http://127.", "http://localhost"))
            self.exec(ctx, args, mounts={out_dir: "/out"}, network=True, env=env, ok_codes=(0, 3),
                      timeout=max(ctx.timeout, 3600), docker_args=ro + (["--network", "host"] if local_endpoint else []))
        else:
            self.exec(ctx, args, env=env, ok_codes=(0, 3), timeout=max(ctx.timeout, 3600))
        f = Path(out_dir, "prowler.ocsf.json")
        if not f.exists():
            raise RuntimeError("Prowler wrote no results (check the cloud credentials)")
        return parse_prowler(load_json(f.read_text(), []), self.name)


# ============================================================ Trivy for Kubernetes clusters

# no update checks or usage data from Trivy (environment variables, so older Trivy versions simply ignore them)
TRIVY_QUIET_ENV = {"TRIVY_SKIP_VERSION_CHECK": "true", "TRIVY_DISABLE_TELEMETRY": "true"}

K8S_SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease", "local-path-storage"}
TRIVY_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW, "UNKNOWN": Severity.INFO}


K8S_BUILTIN_ROLES = {"cluster-admin", "admin", "edit", "view", "local-path-provisioner-role",
                     "cloud-controller-manager", "metrics-server", "coredns", "traefik-kube-system"}
K8S_BUILTIN_PREFIXES = ("system:", "kubeadm:", "k3s-", "eks:", "gce:", "aks-", "gke-", "rke2-", "calico-", "cilium")


def is_k8s_builtin(res):
    """True for objects the cluster or its distribution ships (system namespaces,
    default roles). They are flagged on every cluster and you can't change them."""
    ns, name = res.get("Namespace") or "", str(res.get("Name") or "")
    if ns in K8S_SYSTEM_NS:
        return True
    if not ns and (name in K8S_BUILTIN_ROLES or name.startswith(K8S_BUILTIN_PREFIXES)):
        return True
    return False


# Trivy checks that say the same thing as a built-in check share its rule id, so the report merges them into one
# finding confirmed by both engines (same rule id and location → same fingerprint).
TRIVY_K8S_SAME_AS = {"KSV-0005": "dangerous-caps", "KSV-0022": "dangerous-caps", "KSV-0006": "runtime-socket",
                     "KSV-0008": "host-namespaces", "KSV-0009": "host-namespaces", "KSV-0010": "host-namespaces",
                     "KSV-0017": "privileged", "KSV-0018": "no-limits", "KSV-0013": "mutable-image",
                     "KSV-0044": "wildcard-role", "KSV-0045": "wildcard-role", "KSV-0046": "wildcard-role",
                     "KSV-0112": "wildcard-role", "KSV-0111": "sa-cluster-admin"}


def parse_trivy_k8s(data: dict, engine: str = "trivy-k8s", include_system: bool = False, group_over: int = 10) -> list[Finding]:
    """Failed misconfiguration and RBAC checks from `trivy k8s --format json --report all`."""
    by: dict[str, list[tuple[dict, dict]]] = {}
    for res in (data or {}).get("Resources") or []:
        if not include_system and is_k8s_builtin(res):
            continue                         # Kubernetes' own built-in roles and components, not your workloads
        for r in res.get("Results") or []:
            for m in r.get("Misconfigurations") or []:
                if m.get("Status") == "FAIL":
                    by.setdefault(m.get("ID") or m.get("AVDID") or "?", []).append((res, m))
    out = []
    for check, rows in by.items():
        groups = [rows] if len(rows) > group_over else [[x] for x in rows]
        for g in groups:
            res, m = g[0]
            ns = res.get("Namespace") or ""
            where = f"k8s:{ns + '/' if ns else ''}{str(res.get('Kind', '')).lower()}/{res.get('Name', '')}"
            title = f"{m.get('Title') or check}: {res.get('Kind')} {ns + '/' if ns else ''}{res.get('Name')}"
            if len(g) > 1:
                title = f"{m.get('Title') or check}: {len(g)} resources"
                where = ", ".join(f"{x.get('Kind')}/{x.get('Name')}" for x, _ in g[:3]) + " …"
            same = TRIVY_K8S_SAME_AS.get(check) if len(g) == 1 else None
            out.append(Finding(rule_id=f"cloud.k8s.{same}" if same else f"trivy-k8s.{check}", title=title[:160], severity=TRIVY_SEV.get(str(m.get("Severity")).upper(), Severity.MEDIUM),
                               engine=engine, location=where[:300], description=(m.get("Description") or "")[:600],
                               evidence=(m.get("Message") or "")[:200], fix=(m.get("Resolution") or "")[:400], confidence="high",
                               references=[m["PrimaryURL"]] if str(m.get("PrimaryURL", "")).startswith("https://") else [],
                               tags=["cloud", "k8s", f"instances:{len(g)}"] + ([f"trivy:{check}"] if same else [])))
    return out


class TrivyK8s(Engine):
    name = "trivy-k8s"
    kinds = ("cloud",)
    binary = "trivy"
    docker_image = "trivy"
    docker_cache = "/root/.cache/trivy"
    weight = 3
    description = "Trivy's Kubernetes misconfiguration and RBAC checks (read-only, workloads' images are not pulled)"

    def applies(self, target, level) -> bool:
        return super().applies(target, level) and target.platform == "k8s"

    def available(self, ctx: ScanContext | None = None):
        if ctx is not None and ctx.target.platform != "k8s":
            return False, "Kubernetes clusters only"
        return super().available(ctx)

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.target.platform != "k8s":
            raise EngineSkipped("Kubernetes clusters only")
        kc = (os.environ.get("KUBECONFIG") or os.path.expanduser("~/.kube/config")).split(os.pathsep)[0]
        if not os.path.isfile(kc):
            raise EngineSkipped("no kubeconfig found (set KUBECONFIG or create ~/.kube/config)")
        acct = ctx.target.meta.get("account") or ""
        docker = self.using_docker()
        cfg = "/kube/config" if docker else kc
        args = ["k8s", "--kubeconfig", cfg, "--scanners", "misconfig,rbac", "--disable-node-collector", "--skip-images",
                "--format", "json", "--report", "all", "--timeout", "15m", "-q"]
        if acct:
            args.append(acct)                # Trivy takes the kubeconfig context as its argument (no --context flag)
        extra, env, flat = [], {}, None
        if docker:
            if re.search(r"^\s*(certificate-authority|client-certificate|client-key|tokenFile):", Path(kc).read_text(errors="replace"), re.M) \
                    and shutil.which("kubectl"):
                # the kubeconfig points to files that don't exist inside the container: give Trivy a copy with them embedded
                flat = os.path.join(ctx.workdir, "kubeconfig.flat")
                fd = os.open(flat, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as fh:
                    subprocess.run(["kubectl", "config", "view", "--raw", "--flatten", "--kubeconfig", kc], stdout=fh,
                                   stderr=subprocess.DEVNULL, timeout=30, check=False)
                kc = flat
            extra = ["-v", f"{os.path.abspath(kc)}:/kube/config:ro"]
            server = [x.strip("'\"") for x in re.findall(r"server:\s*([^\s,}]+)", Path(kc).read_text(errors="replace"))]
            if any(re.match(r"^https?://(127\.|localhost|\[::1\])", x) for x in server):
                extra += ["--network", "host"]       # a cluster on this machine is only reachable from the host network
            env = {k: os.environ[k] for k in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY") if os.environ.get(k)}
        env.update(TRIVY_QUIET_ENV)
        try:
            proc = self.exec(ctx, args, network=True, docker_args=extra, env=env, timeout=max(ctx.timeout, 1200), ok_codes=(0,))
        finally:
            if flat:
                os.unlink(flat)          # holds credentials; never left behind
        data = load_json(proc.stdout, None)
        if not isinstance(data, dict):
            raise RuntimeError("Trivy returned no Kubernetes report")
        return parse_trivy_k8s(data, self.name)
