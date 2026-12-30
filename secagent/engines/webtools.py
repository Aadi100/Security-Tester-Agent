"""Well-known web-testing tools, run against a website at `safe` level and above.

- wafw00f: is there a web application firewall in front, and whose? (one request, read-only)
- Nikto:   the classic web-server scanner: dangerous files, exposed backups, missing headers, old software.
- Wapiti:  a full web-application scanner that probes forms and links for SQL injection, XSS, command injection,
           file inclusion, exposed backups and more, with harmless test values.

All three only run at `safe` or `active` level, which already needs the target in your scope and a "this is mine"
confirmation. They send ordinary web requests and test inputs; none of them exploits, floods or logs in by force.
Each is used when its tool is installed (a local binary, a pip install, or the pinned Docker image); otherwise it is
skipped and the note says so.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from urllib.parse import urlparse

from ..models import Finding, Level, Severity
from .base import Engine, EngineSkipped, ScanContext
from . import recon

A01, A02, A03, A05, A06 = ("A01:2025 Broken Access Control", "A02:2025 Security Misconfiguration",
                           "A03:2025 Software Supply Chain Failures", "A05:2025 Injection", "A06:2025 Vulnerable and Outdated Components")


def _run(key: str, binary: str, args: list[str], ctx: ScanContext, timeout: int, mounts: dict | None = None) -> tuple[int, str, str]:
    """Local binary, or the pinned image with the host network and a read-only mount for its output folder."""
    how = recon.available(key, binary, ctx.use_docker)
    if how is None:
        raise EngineSkipped(f"{binary} is not installed (a local binary or the {key} Docker image); install it for this check")
    import subprocess
    if how == "local":
        argv = [binary, *args]
    else:
        m = []
        for host, cont in (mounts or {}).items():
            m += ["-v", f"{os.path.abspath(host)}:{cont}"]
        argv = ["docker", "run", "--rm", "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--network", "host", *m,
                recon._docker_ref(key), *args]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=ctx.workdir, env={**os.environ, "NO_COLOR": "1"})
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"


# ============================================================ wafw00f

class Wafw00f(Engine):
    name = "wafw00f"
    kinds = ("url",)
    min_level = Level.SAFE
    binary = "wafw00f"
    weight = 1
    description = "wafw00f: detects whether a web application firewall (WAF) protects the site, and which one"

    def run(self, ctx: ScanContext) -> list[Finding]:
        out_dir = tempfile.mkdtemp(dir=ctx.workdir)
        rel = os.path.join(out_dir, "waf.json")
        code, _, _ = _run("wafw00f", "wafw00f", [ctx.target.url, "-f", "json", "-o", rel, "-a"], ctx, timeout=120)
        try:
            rows = json.loads(open(rel).read() or "[]")
        except (OSError, ValueError):
            rows = []
        detected = [r for r in rows if r.get("detected")]
        if detected:
            names = ", ".join(sorted({r.get("firewall", "a WAF") for r in detected}))
            return [Finding(rule_id="web.waf-present", title=f"A web application firewall is in front of the site: {names}",
                            severity=Severity.INFO, engine=self.name, location=ctx.target.url,
                            description="Good to know for your own records: a WAF is filtering traffic. It helps, but it isn't a fix for the "
                                        "problems behind it; attackers look for ways around WAFs.",
                            fix="Keep fixing the underlying issues; don't rely on the WAF alone.", cwe=[], owasp=[], confidence="high",
                            evidence=names, tags=["web"])]
        return [Finding(rule_id="web.no-waf", title="No web application firewall was detected in front of the site", severity=Severity.INFO,
                        engine=self.name, location=ctx.target.url,
                        description="A WAF blocks many common attacks before they reach the app. secagent couldn't detect one.",
                        fix="Consider a WAF such as Cloudflare, AWS WAF, or ModSecurity with the OWASP Core Rule Set.",
                        cwe=["CWE-693"], owasp=[A02], confidence="medium", tags=["web"])]


# ============================================================ Nikto

NIKTO_HIGH = re.compile(r"(?i)(\.env|\.git|wp-config|backup|\.sql|\.bak|password|credential|phpmyadmin|shell|/admin|default (account|password)|"
                        r"directory indexing|remote file|sql inject|traversal|disclos)")
NIKTO_MED = re.compile(r"(?i)(outdated|out of date|older|vulnerab|cve-|x-frame|clickjack|cookie .* without|cross-domain|cross-site)")


def parse_nikto(data: list | dict, target: str) -> list[Finding]:
    hosts = data if isinstance(data, list) else [data]
    out = []
    for h in hosts:
        banner = h.get("banner", "")
        for v in h.get("vulnerabilities", []):
            msg = v.get("msg", "")
            path = v.get("url", "/")
            sev = Severity.HIGH if NIKTO_HIGH.search(msg + path) else Severity.MEDIUM if NIKTO_MED.search(msg) else Severity.INFO
            out.append(Finding(rule_id=f"nikto.{v.get('id', 'item')}", title=("Nikto: " + msg)[:160], severity=sev, engine="nikto",
                               location=f"{target.rstrip('/')}{path}", description=msg or "Reported by Nikto.",
                               fix="Review the file or setting Nikto flagged; remove exposed files and add the missing protections.",
                               cwe=["CWE-200"], owasp=[A02], evidence=(f"{banner}; " if banner else "") + f"{v.get('method', 'GET')} {path}",
                               confidence="medium", references=[v["references"]] if v.get("references") else [], tags=["web"]))
    return out


class Nikto(Engine):
    name = "nikto"
    kinds = ("url",)
    min_level = Level.SAFE
    binary = "nikto"
    docker_image = "nikto"
    weight = 3
    description = "Nikto web-server scanner: dangerous and exposed files, missing headers, outdated server software"

    def run(self, ctx: ScanContext) -> list[Finding]:
        out_dir = tempfile.mkdtemp(dir=ctx.workdir)
        docker = recon.available("nikto", "nikto", ctx.use_docker) == "docker"
        rel = "/out/n.json" if docker else os.path.join(out_dir, "n.json")
        minutes = str(max(60, min(int(ctx.options.get("nikto_seconds") or 240), 1200)))
        args = ["-h", ctx.target.url, "-Format", "json", "-o", rel, "-maxtime", minutes, "-ask", "no", "-nointeractive"]
        code, out, err = _run("nikto", "nikto", args, ctx, timeout=int(minutes) + 120, mounts={out_dir: "/out"} if docker else None)
        try:
            data = json.loads(open(os.path.join(out_dir, "n.json")).read() or "[]")
        except (OSError, ValueError):
            raise RuntimeError("nikto produced no report: " + (err or out)[-200:])
        return parse_nikto(data, ctx.target.url)


# ============================================================ Wapiti

WAPITI_SEV = {
    "SQL Injection": Severity.CRITICAL, "Blind SQL Injection": Severity.CRITICAL, "Command execution": Severity.CRITICAL,
    "Path Traversal": Severity.HIGH, "Cross Site Scripting": Severity.HIGH, "Stored Cross Site Scripting": Severity.CRITICAL,
    "Server Side Request Forgery": Severity.HIGH, "XML External Entity": Severity.HIGH, "CRLF Injection": Severity.MEDIUM,
    "Htaccess Bypass": Severity.MEDIUM, "Backup file": Severity.HIGH, "Potentially dangerous file": Severity.HIGH,
    "Open Redirect": Severity.MEDIUM, "Secure Flag cookie": Severity.LOW, "HttpOnly Flag cookie": Severity.LOW,
    "Content Security Policy Configuration": Severity.LOW, "HTTP Secure Headers": Severity.LOW, "Fingerprint web technology": Severity.INFO,
    "Weak credentials": Severity.HIGH, "Unrestricted File Upload": Severity.CRITICAL, "Spring4Shell": Severity.CRITICAL,
    "Log4Shell": Severity.CRITICAL, "Subdomain takeover": Severity.HIGH,
}
WAPITI_OWASP = {"SQL Injection": A05, "Blind SQL Injection": A05, "Command execution": A05, "Cross Site Scripting": A05,
                "Stored Cross Site Scripting": A05, "Path Traversal": A01, "Server Side Request Forgery": A05, "Log4Shell": A06}


def parse_wapiti(report: dict, target: str) -> list[Finding]:
    out = []
    for category, items in (report.get("vulnerabilities") or {}).items():
        for v in items or []:
            sev = WAPITI_SEV.get(category, {"4": Severity.CRITICAL, "3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW}.get(
                str(v.get("level", "")), Severity.MEDIUM))
            path = v.get("path") or v.get("url") or "/"
            param = f" (parameter {v['parameter']})" if v.get("parameter") else ""
            out.append(Finding(rule_id=f"wapiti.{re.sub(r'[^a-z0-9]+', '-', category.lower()).strip('-')}", title=f"{category}{param}"[:160],
                               severity=sev, engine="wapiti", location=f"{target.rstrip('/')}{path}" if path.startswith('/') else path,
                               description=(v.get("info") or category)[:800],
                               fix=(report.get("classifications", {}).get(category, {}) or {}).get("sol") or
                                   "Fix the input handling Wapiti flagged; see the OWASP guidance for this category.",
                               cwe=[f"CWE-{c}" for c in (report.get("classifications", {}).get(category, {}) or {}).get("wstg", [])
                                    if str(c).isdigit()][:3],
                               owasp=[WAPITI_OWASP.get(category, A05 if "Inject" in category or "XSS" in category else A02)],
                               evidence=(v.get("http_request") or "")[:300], confidence="medium", tags=["web"]))
    return out


class Wapiti(Engine):
    name = "wapiti"
    kinds = ("url",)
    min_level = Level.SAFE
    binary = "wapiti"
    weight = 4
    description = "Wapiti web-app scanner: SQL injection, XSS, command injection, file inclusion, exposed backups and more"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if recon.available("wapiti", "wapiti", False) is None:   # pip tool only, no docker image
            raise EngineSkipped("wapiti is not installed; run: pip install wapiti3")
        out_dir = tempfile.mkdtemp(dir=ctx.workdir)
        rep = os.path.join(out_dir, "wapiti.json")
        active = ctx.level >= Level.ACTIVE
        mods = ctx.options.get("wapiti_modules") or ("xss,sql,exec,file,backup,htaccess,redirect,ssrf,crlf,xxe" if active else
                                                     "sql,xss,backup,htaccess,ssrf,redirect,http_headers,cookieflags")
        secs = str(max(60, min(int(ctx.options.get("wapiti_seconds") or 300), 1800)))
        args = ["-u", ctx.target.url, "-m", mods, "--flush-session", "--scope", "folder", "-f", "json", "-o", rep,
                "--max-scan-time", secs, "-v", "0", "--no-bugreport", "--timeout", "10", "-l", "1"]
        hdrs = ctx.options.get("auth_headers") or {}
        for k, v in hdrs.items():
            args += ["-H", f"{k}: {v}"]
        code, out, err = _run("wapiti", "wapiti", args, ctx, timeout=int(secs) + 180)
        try:
            report = json.loads(open(rep).read())
        except (OSError, ValueError):
            raise RuntimeError("wapiti produced no report: " + (err or out)[-200:])
        return parse_wapiti(report, ctx.target.url)
