"""Round 22: code and dependency scanners for a local codebase (all read-only, passive).

- Bandit:         Python security linter — hardcoded passwords, shell=True, weak crypto, unsafe YAML, and more.
- detect-secrets: finds secrets committed in code (API keys, tokens, private keys, high-entropy strings).
- pip-audit:      known vulnerabilities (CVEs) in the project's Python dependencies.
- gosec:          the Go security checker — command injection, weak crypto, unhandled errors in Go code.

These only read files; they send no traffic to the target and need no scope confirmation beyond pointing secagent at
the code. Each is skipped (with a note) when its tool is missing or the codebase has no matching files.
"""
from __future__ import annotations

import json
import os

from ..models import Finding, Level, Severity
from .base import Engine, EngineSkipped, ScanContext
from . import recon

A03 = "A03:2025 Software Supply Chain Failures"
A05 = "A05:2025 Injection"
A08 = "A08:2025 Cryptographic Failures"
_BSEV = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def _root(ctx: ScanContext) -> str:
    return getattr(ctx.target, "path", None) or getattr(ctx.target, "url", None) or "."


def _has_ext(root: str, exts: tuple[str, ...], limit: int = 20000) -> bool:
    n = 0
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "venv", ".venv", "__pycache__", "vendor", "dist", "build")]
        for f in files:
            if f.endswith(exts):
                return True
            n += 1
            if n > limit:
                return False
    return False


def _run_local(argv: list[str], ctx: ScanContext, timeout: int, cwd: str | None = None) -> tuple[int, str, str]:
    import subprocess
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=cwd or ctx.workdir,
                           env={**os.environ, "NO_COLOR": "1"})
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"


# ============================================================ Bandit

def parse_bandit(data: dict, root: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        cwe = (r.get("issue_cwe") or {}).get("id")
        out.append(Finding(rule_id=f"bandit.{r.get('test_id', 'B000')}", title=f"Bandit: {r.get('issue_text', '')}"[:160],
                           severity=_BSEV.get(r.get("issue_severity", "LOW"), Severity.LOW), engine="bandit",
                           location=f"{r.get('filename', '?')}:{r.get('line_number', 0)}",
                           description=r.get("issue_text", ""), fix="Review the flagged code; see the Bandit guidance linked in references.",
                           cwe=[f"CWE-{cwe}"] if cwe else [], owasp=[A05 if str(cwe) in ("78", "89", "94") else A08],
                           confidence=(r.get("issue_confidence", "medium") or "medium").lower(),
                           evidence=(r.get("code", "") or "").strip()[:200], references=[r["more_info"]] if r.get("more_info") else [],
                           tags=["code", "python"]))
    return out


class Bandit(Engine):
    name = "bandit"
    kinds = ("codebase",)
    min_level = Level.PASSIVE
    binary = "bandit"
    weight = 3
    description = "Bandit Python security linter: hardcoded secrets, shell=True, weak crypto, unsafe deserialization"

    def run(self, ctx: ScanContext) -> list[Finding]:
        root = _root(ctx)
        if recon.available("bandit", "bandit", False) is None:
            raise EngineSkipped("bandit is not installed; run: pip install bandit")
        if not _has_ext(root, (".py",)):
            raise EngineSkipped("no Python files in the codebase; bandit skipped")
        code, out, err = _run_local(["bandit", "-r", root, "-f", "json", "-q", "-ll", "--exclude",
                                      "*/node_modules/*,*/.venv/*,*/venv/*,*/vendor/*,*/dist/*,*/build/*"], ctx, timeout=600)
        try:
            data = json.loads(out or "{}")
        except ValueError:
            raise RuntimeError("bandit produced no JSON: " + (err or out)[-200:])
        return parse_bandit(data, root)


# ============================================================ detect-secrets

_SECRET_SEV = Severity.HIGH


def parse_detect_secrets(data: dict) -> list[Finding]:
    out = []
    for fname, items in (data.get("results") or {}).items():
        for it in items:
            kind = it.get("type", "Secret")
            out.append(Finding(rule_id="secret.in-code", title=f"Possible secret in code: {kind}", severity=_SECRET_SEV,
                               engine="detect-secrets", location=f"{fname}:{it.get('line_number', 0)}",
                               description=f"detect-secrets flagged a {kind} committed in the codebase. Committed secrets can be read by "
                                           "anyone with repo access and stay in git history even after deletion.",
                               fix="Remove the secret, rotate it, and load it from an environment variable or a secrets manager instead. "
                                   "Purge it from git history (git filter-repo / BFG).",
                               cwe=["CWE-798"], owasp=[A08], confidence="medium", tags=["code", "secret"]))
    return out


class DetectSecrets(Engine):
    name = "detect-secrets"
    kinds = ("codebase",)
    min_level = Level.PASSIVE
    binary = "detect-secrets"
    weight = 2
    description = "detect-secrets: API keys, tokens, private keys and high-entropy strings committed in the code"

    def run(self, ctx: ScanContext) -> list[Finding]:
        root = _root(ctx)
        if recon.available("detect-secrets", "detect-secrets", False) is None:
            raise EngineSkipped("detect-secrets is not installed; run: pip install detect-secrets")
        code, out, err = _run_local(["detect-secrets", "scan", "--all-files", "."], ctx, timeout=600, cwd=root)
        try:
            data = json.loads(out or "{}")
        except ValueError:
            raise RuntimeError("detect-secrets produced no JSON: " + (err or out)[-200:])
        return parse_detect_secrets(data)


# ============================================================ pip-audit

def parse_pip_audit(data, root: str) -> list[Finding]:
    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    out = []
    for dep in (deps or []):
        name, ver = dep.get("name", "?"), dep.get("version", "?")
        for v in dep.get("vulns", []) or []:
            fixes = ", ".join(v.get("fix_versions", []) or []) or "no fixed version listed"
            vid = v.get("id", "VULN")
            sev = Severity.CRITICAL if vid.startswith("GHSA") and "critical" in (v.get("description", "").lower()) else Severity.HIGH
            out.append(Finding(rule_id=f"pip-audit.{vid}", title=f"Vulnerable dependency: {name} {ver} ({vid})", severity=sev,
                               engine="pip-audit", location=f"{name}=={ver}",
                               description=(v.get("description") or f"{name} {ver} is affected by {vid}.")[:600],
                               fix=f"Upgrade {name} to a fixed version: {fixes}.", cwe=["CWE-1395"], owasp=[A03],
                               confidence="high", references=[a for a in (v.get("aliases") or []) if str(a).startswith("CVE")][:3],
                               tags=["deps", "python"]))
    return out


class PipAudit(Engine):
    name = "pip-audit"
    kinds = ("codebase",)
    min_level = Level.PASSIVE
    binary = "pip-audit"
    weight = 3
    description = "pip-audit: known CVEs in the project's Python dependencies (requirements, pyproject, lockfiles)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        root = _root(ctx)
        if recon.available("pip-audit", "pip-audit", False) is None:
            raise EngineSkipped("pip-audit is not installed; run: pip install pip-audit")
        reqs = []
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "venv", "vendor")]
            for f in files:
                if f == "requirements.txt" or (f.startswith("requirements") and f.endswith(".txt")):
                    reqs.append(os.path.join(dirpath, f))
        has_proj = os.path.exists(os.path.join(root, "pyproject.toml")) or os.path.exists(os.path.join(root, "poetry.lock"))
        if not reqs and not has_proj:
            raise EngineSkipped("no Python dependency files (requirements*.txt / pyproject.toml) found; pip-audit skipped")
        argv = ["pip-audit", "-f", "json", "--progress-spinner", "off"]
        for r in reqs[:20]:
            argv += ["-r", r]
        if not reqs and has_proj:
            argv += ["-p", root] if False else []  # audit the project dir
            argv = ["pip-audit", "-f", "json", "--progress-spinner", "off", str(root)]
        code, out, err = _run_local(argv, ctx, timeout=600)
        try:
            data = json.loads(out or "{}")
        except ValueError:
            if ctx.offline or "network" in (err or "").lower() or "connect" in (err or "").lower():
                raise EngineSkipped("pip-audit needs network to fetch the vulnerability database; skipped (offline)")
            raise RuntimeError("pip-audit produced no JSON: " + (err or out)[-200:])
        return parse_pip_audit(data, root)


# ============================================================ gosec

def parse_gosec(data: dict, root: str) -> list[Finding]:
    out = []
    for i in data.get("Issues", []) or []:
        cwe = (i.get("cwe") or {}).get("id")
        out.append(Finding(rule_id=f"gosec.{i.get('rule_id', 'G000')}", title=f"gosec: {i.get('details', '')}"[:160],
                           severity=_BSEV.get(i.get("severity", "LOW"), Severity.LOW), engine="gosec",
                           location=f"{i.get('file', '?')}:{i.get('line', '0')}", description=i.get("details", ""),
                           fix="Review the flagged Go code; handle the error or remove the unsafe call.",
                           cwe=[f"CWE-{cwe}"] if cwe else [], owasp=[A05 if str(cwe) in ("78", "89") else A08],
                           confidence=(i.get("confidence", "medium") or "medium").lower(),
                           evidence=(i.get("code", "") or "").strip()[:200], tags=["code", "go"]))
    return out


class Gosec(Engine):
    name = "gosec"
    kinds = ("codebase",)
    min_level = Level.PASSIVE
    binary = "gosec"
    docker_image = "gosec"
    weight = 3
    description = "gosec Go security checker: command injection, weak crypto, unhandled errors, hardcoded credentials in Go"

    def run(self, ctx: ScanContext) -> list[Finding]:
        root = _root(ctx)
        if not _has_ext(root, (".go",)):
            raise EngineSkipped("no Go files in the codebase; gosec skipped")
        how = recon.available("gosec", "gosec", ctx.use_docker)
        if how is None:
            raise EngineSkipped("gosec is not installed (binary or the securego/gosec Docker image); skipped")
        import subprocess
        if how == "local":
            argv = ["gosec", "-fmt=json", "-quiet", "./..."]
            cwd = root
        else:
            argv = ["docker", "run", "--rm", "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--network", "none",
                    "-v", f"{os.path.abspath(root)}:/src:ro", recon._docker_ref("gosec"), "-fmt=json", "-quiet", "/src/..."]
            cwd = ctx.workdir
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=600, cwd=cwd)
            out = p.stdout or ""
        except subprocess.TimeoutExpired:
            raise RuntimeError("gosec timed out")
        try:
            data = json.loads(out or "{}")
        except ValueError:
            raise RuntimeError("gosec produced no JSON: " + (out or p.stderr)[-200:])
        return parse_gosec(data, root)
