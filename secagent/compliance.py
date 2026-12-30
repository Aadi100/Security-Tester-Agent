"""Compliance evidence: findings mapped to PCI DSS v4.0, ISO/IEC 27001:2022 Annex A and CIS Controls v8.

For each control, a scan says one of four things:
  issues       - findings that work against this control (listed),
  checked      - this kind of scan checks part of this control and found nothing,
  manual       - a person has to show this (a policy, a process, a review); secagent can't,
  not-checked  - this scan doesn't look at it (another target type would, or nothing can).

This is evidence to bring to an audit and a list of what to fix before one. It is not a certification, and passing
every automated check doesn't make a system compliant: the frameworks also cover people, processes and documents.
"""
from __future__ import annotations

import html
import re

from .models import ScanResult

DISCLAIMER = ("Evidence from an automated scan, to support an audit and show what to fix first. It is not a certification: "
              "each framework also covers policies, processes and people that no scanner can check.")

# matchers: rule-id patterns (regex, full match), CWE numbers, finding tags
INJECTION_CWES = {"79", "89", "78", "77", "22", "23", "94", "95", "502", "611", "918", "917", "943", "1336", "90", "91", "643", "113"}
M = {
    "firewall": {"rules": [r"host\.no-firewall", r"host\.open-service", r"host\.public-ports", r"surface\.open-port", r"cloud\..*(open|ingress|0\.0\.0\.0|security-group|firewall).*",
                           r"k8s\..*network-polic.*"]},
    "config": {"rules": [r"host\.(ssh-x11|ssh-max-tries|world-writable|unusual-suid|host-key-readable|reboot-required)", r"iac\..*", r"k8s\..*", r"cloud\..*",
                         r"web\.(dir-listing|clickjacking|nosniff-missing|csp-.*|referrer-policy-missing|security-txt-missing)", r"code\.py-debug",
                         r"checkov\..*", r"surface\.internal-name-exposed", r"mobile\..*(debug|backup|exported|cleartext).*"]},
    "services": {"rules": [r"host\.open-service", r"surface\.open-port", r"surface\.internal-name-exposed"]},
    "transport": {"rules": [r"web\.(no-https|tls-.*|hsts-.*|mixed-content|password-over-http|form-http-action)", r"surface\.cert-.*", r"code\..*tls.*",
                            r"code\.py-verify-false", r"mobile\..*(cleartext|ats|network-security).*", r"api\.http-server"],
                  "cwes": {"319", "295", "297", "326", "523", "757"}},
    "crypto": {"cwes": {"327", "328", "326", "916", "759", "760", "330", "338", "321"}},
    "malware": {"rules": [r"malware\..*"]},
    "secure-code": {"cwes": INJECTION_CWES | {"352", "601", "434", "915", "1321", "384"}, "rules": [r"zap\..*", r"logs\.web-(sqli|xss|traversal|cmdi|log4shell|ssrf|php)"]},
    "patches": {"rules": [r"dep\..*", r"host\.(security-updates|updates|no-auto-updates|reboot-required)", r"web\.(outdated|vulnerable)-.*", r"grype\..*", r"trivy\..*"]},
    "web-protect": {"rules": [r"web\..*", r"zap\..*", r"nuclei\..*", r"logs\.web-.*", r"api\..*"]},
    "scripts": {"rules": [r"web\.(sri-missing|csp-.*)", r"malware\.js-packed-eval"]},
    "access": {"rules": [r"auth\.(idor|no-login-required|cacheable-private-pages)", r"api\.(auth-not-enforced|unauthenticated-writes|no-security-schemes|graphql-sensitive-field)",
                         r"host\.(sudo-nopasswd|extra-root|shadow-readable|env-readable)", r"k8s\..*(rbac|cluster-admin|privileged).*", r"cloud\..*(public|iam|admin|policy).*",
                         r"web\.cors-.*", r"web\.exposed-.*", r"logs\.secret-file-served"], "cwes": {"284", "285", "639", "862", "863", "732", "276", "200", "538"}},
    "privileged": {"rules": [r"host\.(sudo-nopasswd|extra-root|ssh-root-password)", r"k8s\..*(privileged|cluster-admin|root).*", r"cloud\..*(root|admin).*"],
                   "cwes": {"250", "269"}},
    "authn": {"rules": [r"host\.(ssh-passwords|ssh-root-password|ssh-empty-passwords|empty-password)", r"auth\.(session-.*|logout-not-invalidated|csrf-missing)",
                        r"code\.js-jwt-none", r"api\.(basic-auth|oauth-implicit|key-in-query)", r"cloud\..*mfa.*", r"web\.cookie-flags", r"logs\.ssh-breakin"],
              "cwes": {"287", "306", "307", "384", "521", "613", "620", "640", "1390", "347"}},
    "lockout": {"rules": [r"host\.no-brute-force-protection", r"host\.ssh-max-tries", r"logs\.(ssh-brute-force|web-login-brute-force)"], "cwes": {"307"}},
    "mfa": {"rules": [r"cloud\..*mfa.*"], "cwes": {"308"}},
    "secrets": {"rules": [r"secret\..*", r"gitleaks\..*", r"trufflehog\..*", r"host\.env-readable", r"logs\.secret-file-served"], "tags": {"secret"},
                "cwes": {"798", "259", "321", "522", "312"}},
    "logging": {"rules": [r"logs\.logs-unreadable", r"cloud\..*(log|trail|audit).*", r"k8s\..*audit.*"], "cwes": {"778", "223"}},
    "monitoring": {"rules": [r"logs\..*"]},
    "intrusion": {"rules": [r"logs\.(ssh-breakin|secret-file-served)", r"malware\.(miner-running|cron-persistence|ld-preload|webshell-.*|tmp-executable)"]},
    "incident": {"rules": [r"logs\.ssh-breakin", r"malware\.(miner-running|webshell-.*|cron-persistence|ld-preload|clamav)"]},
    "inventory": {"rules": [r"surface\.subdomain"]},
    "software-inventory": {"rules": [r"syft\..*"]},
    "supply-chain": {"rules": [r"dep\..*", r"malware\.install-hook-download", r"iac\.gha-.*"], "cwes": {"829", "494", "1104", "1357"}},
    "email": {"rules": [r"web\.dns-(spf|dmarc).*"]},
    "data-at-rest": {"rules": [r"cloud\..*(encrypt|kms|unencrypted).*"], "cwes": {"311", "312", "313"}},
    "data-leak": {"rules": [r"web\.exposed-.*", r"logs\.secret-file-served", r"web\.cors-.*", r"surface\.(takeover|dangling-cname)", r"cloud\..*public.*"],
                  "cwes": {"200", "538", "532", "359", "201"}},
    "cloud": {"rules": [r"cloud\..*", r"k8s\..*", r"prowler\..*"]},
}

# what each target kind actually examines, per matcher (so "checked" is honest)
CHECKS = {
    "url": {"transport", "web-protect", "scripts", "access", "authn", "config", "secure-code", "data-leak", "email", "patches"},
    "domain": {"inventory", "transport", "services", "firewall", "data-leak"},
    "codebase": {"secure-code", "secrets", "patches", "supply-chain", "crypto", "config", "malware", "software-inventory"},
    "desktop": {"patches", "secrets", "malware", "config", "crypto"},
    "mobile": {"transport", "secrets", "config", "malware", "crypto", "patches", "access"},
    "container": {"patches", "config", "secrets"},
    "cloud": {"cloud", "access", "privileged", "mfa", "logging", "data-at-rest", "firewall", "config", "data-leak"},
    "host": {"firewall", "services", "config", "authn", "lockout", "privileged", "patches", "malware", "logging", "monitoring", "intrusion",
             "incident", "secrets", "access"},
}

C = lambda cid, name, what, *keys, manual=None: {"id": cid, "name": name, "what": what, "keys": keys, "manual": manual}  # noqa: E731

FRAMEWORKS = {
    "pci": ("PCI DSS v4.0", [
        C("1.3", "Network access to and from the cardholder data environment is restricted", "Only the traffic you need gets in.", "firewall"),
        C("2.2", "System components are configured and managed securely", "Hardened settings, no unneeded services, no defaults.", "config", "services"),
        C("3.5", "Stored account data is protected", "Card data at rest is encrypted or not kept.", "data-at-rest",
          manual="Show where card data is stored (ideally nowhere) and how it's encrypted or tokenized."),
        C("4.2", "Card data is protected with strong cryptography in transit", "TLS everywhere, valid certificates, no plain HTTP.", "transport", "crypto"),
        C("5.2", "Malware is prevented, or detected and addressed", "Anti-malware runs and finds nothing.", "malware"),
        C("6.2.4", "Software engineering techniques prevent common attacks", "No injection, XSS, CSRF and similar flaws.", "secure-code"),
        C("6.3.3", "Known vulnerabilities are fixed with patches", "Critical and high patches installed within a month.", "patches"),
        C("6.4.1", "Public-facing web applications are protected against attacks", "Assessed regularly, or behind an automated attack blocker (WAF).",
          "web-protect", manual="If a WAF protects the site, show its configuration and that it blocks (not just logs)."),
        C("6.4.3", "Scripts on payment pages are authorized and checked", "Every script on the payment page is known and its integrity checked.", "scripts"),
        C("7.2", "Access to system components and data is appropriately defined and assigned", "Least privilege; no data reachable without the right login.",
          "access", "privileged"),
        C("8.3", "Strong authentication is established and managed", "No shared or empty passwords, sessions handled safely.", "authn"),
        C("8.3.4", "Invalid authentication attempts are limited", "Lock out or slow down after at most 10 wrong tries.", "lockout"),
        C("8.4", "Multi-factor authentication secures access", "MFA for admin access and all access into the card data environment.", "mfa",
          manual="Show MFA settings for admin consoles, VPN and cloud accounts."),
        C("8.6.2", "Passwords for application and system accounts aren't hard-coded", "No passwords or keys in code, scripts or config files.", "secrets"),
        C("10.2", "Audit logs record user activity and security events", "Logging is on and readable by the security team.", "logging"),
        C("10.4", "Audit logs are reviewed to find anomalies", "Someone (or something) reviews logs daily.", "monitoring",
          manual="Show who reviews logs and how often; a scheduled secagent server check counts as automated review."),
        C("11.3", "Vulnerabilities are identified, prioritized and addressed by scans", "Internal scans every three months; external by an Approved Scanning Vendor.",
          "patches", "web-protect", manual="External PCI scans must be done by an Approved Scanning Vendor (ASV); secagent's reports are internal evidence."),
        C("11.5", "Intrusions and unexpected file changes are detected and responded to", "Intrusion detection and change detection are in place.", "intrusion"),
        C("12.10", "Suspected and confirmed incidents are responded to immediately", "An incident response plan exists and is used.", "incident",
          manual="Show the incident response plan and when it was last tested."),
    ]),
    "iso27001": ("ISO/IEC 27001:2022 Annex A", [
        C("A.5.15", "Access control", "Rules for who can reach what, enforced.", "access"),
        C("A.5.17", "Authentication information", "Passwords and keys are handled safely, never in code.", "secrets"),
        C("A.5.23", "Information security for use of cloud services", "Cloud accounts are configured securely.", "cloud"),
        C("A.5.26", "Response to information security incidents", "Incidents are handled by a documented process.", "incident",
          manual="Show the incident procedure and records of past incidents."),
        C("A.8.2", "Privileged access rights", "Admin and root rights are limited and controlled.", "privileged"),
        C("A.8.3", "Information access restriction", "Data is reachable only by those who should see it.", "access", "data-leak"),
        C("A.8.5", "Secure authentication", "Strong sign-in, MFA where it matters, limits on guessing.", "authn", "lockout", "mfa"),
        C("A.8.7", "Protection against malware", "Malware is prevented and detected.", "malware"),
        C("A.8.8", "Management of technical vulnerabilities", "Vulnerabilities are found and fixed in time.", "patches"),
        C("A.8.9", "Configuration management", "Secure configurations are defined and kept.", "config"),
        C("A.8.12", "Data leakage prevention", "Data doesn't leak through exposed files, CORS or abandoned subdomains.", "data-leak"),
        C("A.8.15", "Logging", "Activity and security events are logged and kept.", "logging"),
        C("A.8.16", "Monitoring activities", "Networks and systems are watched for unusual behaviour.", "monitoring", "intrusion"),
        C("A.8.20", "Networks security", "Networks are protected; only needed ports are open.", "firewall", "services"),
        C("A.8.24", "Use of cryptography", "Strong encryption in transit and at rest.", "transport", "crypto", "data-at-rest"),
        C("A.8.25", "Secure development life cycle", "Security is part of how software is built.", "secure-code", "supply-chain",
          manual="Show the development process: reviews, scans in CI (secagent's pull request scans count), release checks."),
        C("A.8.26", "Application security requirements", "Apps are built and configured to resist attacks.", "web-protect", "scripts"),
        C("A.8.28", "Secure coding", "Code avoids injection and other common flaws.", "secure-code"),
        C("A.8.30", "Outsourced development", "Third-party code and packages are checked.", "supply-chain"),
    ]),
    "cis": ("CIS Controls v8", [
        C("1.1", "Detailed enterprise asset inventory", "Know every system you run, including forgotten subdomains.", "inventory"),
        C("2.1", "Software inventory", "Know every piece of software and library in use.", "software-inventory", "supply-chain",
          manual="Keep the software bill of materials (secagent scan --sbom) with your asset list."),
        C("3.10", "Encrypt sensitive data in transit", "TLS with valid certificates everywhere.", "transport"),
        C("3.11", "Encrypt sensitive data at rest", "Storage and databases are encrypted.", "data-at-rest"),
        C("4.1", "Secure configuration process", "Hardened settings for every system.", "config"),
        C("4.4", "Firewall on servers", "Each server runs a firewall that only allows needed traffic.", "firewall"),
        C("4.8", "Uninstall or disable unnecessary services", "Nothing listens that doesn't need to.", "services"),
        C("5.2", "Use unique passwords", "No empty, shared or hard-coded passwords.", "secrets", "authn"),
        C("5.4", "Restrict administrator privileges", "Only dedicated admin accounts have root rights.", "privileged"),
        C("6.3", "Require MFA for externally-exposed applications", "Internet-facing logins use a second factor.", "mfa",
          manual="Show MFA settings for internet-facing apps and remote access."),
        C("6.5", "Require MFA for administrative access", "Admin consoles need a second factor.", "mfa"),
        C("7.3", "Automated operating system patch management", "OS updates install automatically.", "patches"),
        C("7.4", "Automated application patch management", "Libraries and apps are kept up to date.", "patches", "supply-chain"),
        C("7.6", "Automated vulnerability scans of externally-exposed assets", "Internet-facing systems are scanned regularly.", "web-protect", "inventory",
          manual="Show the schedule: secagent schedules running at least monthly count."),
        C("8.2", "Collect audit logs", "Logging is on across systems.", "logging"),
        C("8.11", "Conduct audit log reviews", "Logs are reviewed for threats regularly.", "monitoring"),
        C("9.5", "Implement DMARC", "Email from your domain can't easily be forged.", "email"),
        C("10.1", "Deploy and maintain anti-malware software", "Malware protection runs on every system.", "malware"),
        C("13.3", "Network intrusion detection", "Attacks against your systems are detected.", "intrusion"),
        C("16.1", "Secure application development process", "Security is built into development.", "secure-code"),
        C("16.4", "Inventory of third-party software components", "Third-party code is tracked and checked.", "supply-chain"),
        C("16.12", "Implement code-level security checks", "Code is scanned for security flaws.", "secure-code", "secrets"),
    ]),
}
ORDER = ("pci", "iso27001", "cis")


def _matches(f, key: str) -> bool:
    m = M[key]
    if any(re.fullmatch(rx, f.rule_id) for rx in m.get("rules", [])):
        return True
    if m.get("cwes") and {c.replace("CWE-", "") for c in (f.cwe or [])} & m["cwes"]:
        return True
    return bool(m.get("tags") and set(f.tags or []) & m["tags"])


def coverage(r: ScanResult, only: tuple[str, ...] = ORDER) -> list[dict]:
    """Same shape as owasp.coverage, one list per framework."""
    kind = r.target.kind
    checks = CHECKS.get(kind, set())
    ran = {x.engine for x in r.runs if x.status == "ok"}
    real = [f for f in r.findings if f.verdict != "likely_false_positive"]
    out = []
    for key in only:
        title, controls = FRAMEWORKS[key]
        cats = []
        for c in controls:
            hits = [f for f in real if any(_matches(f, k) for k in c["keys"])]
            if hits:
                status = "issues"
            elif ran and set(c["keys"]) & checks:
                status = "checked"
            elif c["manual"]:
                status = "manual"
            else:
                status = "not-checked"
            worst = max((f.severity for f in hits), default=None)
            cats.append({"id": c["id"], "label": c["id"], "name": c["name"], "what": c["what"], "status": status, "findings": len(hits),
                         "worst": worst.label if worst is not None else None, "engines": sorted({e for f in hits for e in f.engines}),
                         "advice": c["manual"] if status in ("manual", "checked") and c["manual"] else
                         (_how(c["keys"]) if status == "not-checked" else None),
                         "finding_ids": [f.fingerprint() for f in hits][:50]})
        out.append({"key": key, "title": title, "categories": cats, "checked": sum(x["status"] in ("issues", "checked") for x in cats),
                    "total": len(cats), "with_issues": sum(x["status"] == "issues" for x in cats)})
    return out


WHO_CHECKS = {k: [kind for kind, keys in CHECKS.items() if k in keys] for k in M}
KIND_WORDS = {"url": "a website scan", "domain": "a domain scan", "codebase": "a code scan", "desktop": "a desktop app scan",
              "mobile": "a mobile app scan", "container": "a container scan", "cloud": "a cloud account scan", "host": "a server check"}


def _how(keys) -> str:
    kinds = []
    for k in keys:
        for kind in WHO_CHECKS.get(k, []):
            if KIND_WORDS[kind] not in kinds:
                kinds.append(KIND_WORDS[kind])
    return ("Run " + " or ".join(kinds[:3]) + " to check this.") if kinds else "Show this to the auditor yourself."


def markdown(r: ScanResult) -> list[str]:
    lines = ["", "### Compliance evidence", "", f"_{DISCLAIMER}_"]
    for lst in coverage(r):
        lines += ["", f"#### {lst['title']}: {lst['checked']} of {lst['total']} controls checked, {lst['with_issues']} with issues", "",
                  "| Control | Result |", "|---|---|"]
        for c in lst["categories"]:
            res = {"issues": f"{c['findings']} issue(s), worst {c['worst']}", "checked": "checked, nothing found",
                   "manual": "show the auditor yourself", "not-checked": "not checked by this scan"}[c["status"]]
            lines.append(f"| {c['id']} {c['name']} | {res} |")
    return lines


STATUS_WORDS = {"issues": "Issues found", "checked": "Checked, nothing found", "manual": "Show this yourself", "not-checked": "Not checked by this scan"}


def to_html(r: ScanResult, key: str) -> str:
    """A printable evidence report for one framework."""
    from .report.writers import CSS
    e = html.escape
    lst = coverage(r, (key,))[0]
    by_fp = {f.fingerprint(): f for f in r.findings}
    rows = []
    for c in lst["categories"]:
        found = [by_fp[x] for x in c["finding_ids"] if x in by_fp]
        items = "".join(f"<li><span class='s-{f.severity.label}'>{f.severity.label}</span> {e(f.title)} <span class=loc>{e(f.location)}</span>"
                        f"<div class=sub>Fix: {e(f.fix or '')}</div></li>" for f in found[:12])
        more = f"<li class=sub>and {len(found) - 12} more in the full report</li>" if len(found) > 12 else ""
        note = f"<p class=sub>{e(c['advice'])}</p>" if c["advice"] else ""
        rows.append(f"<div class='card f {c['worst'] or ''}' style='margin:10px 0'><b>{e(c['id'])}</b> {e(c['name'])}"
                    f" <span class='pill {('s-' + c['worst']) if c['worst'] else ('s-ok' if c['status'] == 'checked' else '')}'>{STATUS_WORDS[c['status']]}</span>"
                    f"<p class=sub>{e(c['what'])}</p>{note}{('<ul>' + items + more + '</ul>') if items else ''}</div>")
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{e(lst['title'])} evidence: {e(r.target.raw)}</title><style>{CSS}@media print{{.card{{break-inside:avoid}}}}</style></head>"
            f"<body><div class=wrap><h1>{e(lst['title'])}: evidence from secagent</h1>"
            f"<div class=sub>{e(r.target.describe())} · scanned {e(r.finished)} · grade {r.grade()} ({r.score()}/100)</div>"
            f"<div class=card style='margin:18px 0'><b>{lst['checked']} of {lst['total']} controls checked, {lst['with_issues']} with issues.</b>"
            f"<p class=sub>{e(DISCLAIMER)}</p></div>{''.join(rows)}</div></body></html>")
