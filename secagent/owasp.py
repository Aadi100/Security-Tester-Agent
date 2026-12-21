"""OWASP Top 10 lists: which category each finding belongs to, and which categories a scan really checked.

Three lists, chosen by what was scanned:
- OWASP Top 10:2025 (web apps and code)
- OWASP API Security Top 10:2023 (APIs, when API checks ran)
- OWASP Mobile Top 10:2024 (Android and iOS apps)

A finding gets its categories from the CWE it carries (based on OWASP's published CWE lists for each category, trimmed
to the CWEs secagent's engines report) and, for API and mobile checks, from the check that raised it. The coverage
view then shows, for each category, whether the scan found problems, checked it and found nothing, could not check
it (and what would), or whether it needs a person to review (design and logging can't be judged from outside).
"""
from __future__ import annotations

import re

from .models import Finding, ScanResult, Severity

WEB = {
    "A01": ("Broken Access Control", "Users reaching data or actions that aren't theirs, open redirects and server-side request forgery."),
    "A02": ("Security Misconfiguration", "Unsafe defaults, debug modes, missing security headers, exposed admin and config files."),
    "A03": ("Software Supply Chain Failures", "Outdated or vulnerable libraries, unpinned build steps and untrusted packages."),
    "A04": ("Cryptographic Failures", "Weak or missing encryption, plain HTTP, weak TLS and hard-coded keys."),
    "A05": ("Injection", "SQL, command, template and cross-site scripting injection."),
    "A06": ("Insecure Design", "Missing protections in how the app is designed, such as business rules that can be abused."),
    "A07": ("Authentication Failures", "Weak logins, user enumeration, session mistakes, hard-coded passwords."),
    "A08": ("Software or Data Integrity Failures", "Unsafe deserialization, scripts without integrity checks, unsigned updates."),
    "A09": ("Security Logging & Alerting Failures", "Attacks that nobody logs or gets alerted about; secrets written to logs."),
    "A10": ("Mishandling of Exceptional Conditions", "Errors that leak details, crash the app or fail open."),
}
API = {
    "API1": ("Broken Object Level Authorization", "One user reading another user's records by changing an id."),
    "API2": ("Broken Authentication", "Weak tokens, endpoints without login, tampered tokens accepted."),
    "API3": ("Broken Object Property Level Authorization", "Responses with fields the user shouldn't see, or fields they shouldn't set."),
    "API4": ("Unrestricted Resource Consumption", "No rate limits, batching or query costs that let one client exhaust the API."),
    "API5": ("Broken Function Level Authorization", "Normal users reaching admin functions."),
    "API6": ("Unrestricted Access to Sensitive Business Flows", "Automated abuse of flows like sign-up, checkout or booking."),
    "API7": ("Server Side Request Forgery", "The API fetching an address the caller chose."),
    "API8": ("Security Misconfiguration", "CORS, error details, introspection and other unsafe settings."),
    "API9": ("Improper Inventory Management", "Old API versions, debug endpoints and docs that are still reachable."),
    "API10": ("Unsafe Consumption of APIs", "Trusting data from third-party APIs without checking it."),
}
MOBILE = {
    "M1": ("Improper Credential Usage", "Passwords, keys and tokens inside the app."),
    "M2": ("Inadequate Supply Chain Security", "Vulnerable or untrusted libraries and SDKs."),
    "M3": ("Insecure Authentication/Authorization", "Screens and actions reachable without the right login or permission."),
    "M4": ("Insufficient Input/Output Validation", "Deep links, web views and inputs that other apps can abuse."),
    "M5": ("Insecure Communication", "Plain HTTP, weak TLS and missing certificate pinning."),
    "M6": ("Inadequate Privacy Controls", "Personal data collected, logged or shared more than needed."),
    "M7": ("Insufficient Binary Protections", "Debuggable builds and missing hardening that make the app easy to tamper with."),
    "M8": ("Security Misconfiguration", "Backups, old SDK targets, open cloud databases and other unsafe settings."),
    "M9": ("Insecure Data Storage", "Secrets and personal data saved in plain files, preferences, caches or the keychain."),
    "M10": ("Insufficient Cryptography", "Weak algorithms, fixed keys and bad random numbers."),
}
LISTS = {"web": ("OWASP Top 10:2025", "2025", WEB), "api": ("OWASP API Security Top 10:2023", "2023", API),
         "mobile": ("OWASP Mobile Top 10:2024", "2024", MOBILE)}


def label(list_key: str, cid: str) -> str:
    _, year, items = LISTS[list_key]
    return f"{cid}:{year} {items[cid][0]}"


def _cwes(spec: str) -> set[int]:
    return {int(x) for x in spec.split()}


# CWE -> web category (a trimmed copy of OWASP's mapping, keeping the CWEs secagent's engines report)
CWE_WEB: dict[int, str] = {}
for _cat, _spec in {
    "A01": "22 23 35 59 200 201 219 264 275 276 284 285 352 359 377 402 425 441 497 538 540 548 552 566 601 639 651 668 706 862 863 "
           "913 918 922 1275",
    "A02": "2 11 13 15 16 260 315 489 520 526 537 541 547 611 614 693 756 776 942 1004 1021 1032 1174",
    "A03": "477 937 1035 1104 1329 1357 1395",
    "A04": "261 296 310 319 321 322 323 324 325 326 327 328 329 330 331 335 336 337 338 340 347 523 720 757 759 760 780 818 916",
    "A05": "20 74 75 77 78 79 80 83 87 88 89 90 91 93 94 95 96 97 98 99 113 116 138 184 470 471 564 610 643 644 652 917 1336",
    "A06": "73 183 213 235 256 257 266 269 311 312 313 316 419 430 434 444 451 472 501 522 525 539 579 598 602 642 646 650 653 656 "
           "657 770 799 807 840 841 927 1173",
    "A07": "204 255 259 287 288 290 294 295 297 300 302 304 306 307 346 384 521 613 620 640 798 940 1216 1391 1392",
    "A08": "345 353 426 494 502 565 784 829 830 915",
    "A09": "117 221 223 532 778",
    "A10": "209 215 234 248 252 274 280 369 390 391 394 396 397 460 476 478 484 550 636 703 754 755",
}.items():
    for _c in _cwes(_spec):
        CWE_WEB[_c] = _cat

# check -> API category (API lists are about behaviour, so they come from the check, not the CWE)
API_RULES = [
    (r"^api\.bola$|^auth\.idor$", "API1"),
    (r"^api\.(auth-not-enforced|basic-auth|oauth-implicit|key-in-query|graphql-no-auth|no-login-rate-limit|jwt-)|"
     r"^auth\.(alg-none|no-expiry|long-lived|jwt)|^api\.user-enumeration", "API2"),
    (r"^api\.(sensitive-field|graphql-sensitive)", "API3"),
    (r"^api\.(no-api-rate-limit|graphql-batching)", "API4"),
    (r"^api\.(bfla|unauthenticated-writes)", "API5"),
    (r"^api\.ssrf|^web\.ssrf", "API7"),
    (r"^api\.(http-server|graphql-introspection|graphql-get|graphql-suggestions|cors|error-details|debug)", "API8"),
    (r"^api\.(old-version|docs-exposed|no-security-schemes|debug-endpoint)", "API9"),
]
MOBILE_RULES = [
    (r"^secret\.|plaintext-credential|keychain-always", "M1"),
    (r"url-scheme|webview|exported-activity", "M4"),
    (r"cleartext|ats-|nsc-|no-pinning|tls-misconfigured|bad-domain", "M5"),
    (r"dangerous-permissions|secret-in-log", "M6"),
    (r"debuggable|debug-signed|get-task-allow|^bin\.", "M7"),
    (r"allow-backup|old-min-sdk|old-target-sdk|firebase-db", "M8"),
    (r"world-readable|userdefaults-secrets|secret-in-storage|http-cache-sensitive", "M9"),
]
MOBILE_CWE = {327: "M10", 328: "M10", 330: "M10", 338: "M10", 321: "M10", 326: "M10", 798: "M1", 312: "M9", 922: "M9",
              319: "M5", 295: "M5", 532: "M6", 359: "M6"}
_CANON = re.compile(r"^(A\d{2}|API\d{1,2}|M\d{1,2}):(\d{4})")


def classify(f: Finding, kind: str) -> list[str]:
    """Canonical OWASP labels for a finding on a target of this kind."""
    out: list[str] = []
    cwes = [int(m) for c in f.cwe for m in re.findall(r"\d+", str(c))[:1]]
    if kind == "mobile":
        for pat, cid in MOBILE_RULES:
            if re.search(pat, f.rule_id):
                out.append(label("mobile", cid))
        if f.cve:
            out.append(label("mobile", "M2"))
        out += [label("mobile", MOBILE_CWE[c]) for c in cwes if c in MOBILE_CWE]
        return list(dict.fromkeys(out))
    if kind not in ("url", "codebase"):
        return [o for o in f.owasp]                   # cloud, containers, desktop: keep what the engine said
    for o in f.owasp:                                 # what the engine said, written the standard way
        m = re.match(r"^(A\d{2}):2025", str(o))
        if m and m.group(1) in WEB:
            out.append(label("web", m.group(1)))
    out += [label("web", CWE_WEB[c]) for c in cwes if c in CWE_WEB]
    if f.cve:
        out.append(label("web", "A03"))
    if kind == "url":
        for pat, cid in API_RULES:
            if re.search(pat, f.rule_id):
                out.append(label("api", cid))
    return list(dict.fromkeys(out))


def normalize(findings: list[Finding], kind: str) -> None:
    for f in findings:
        keep = [o for o in f.owasp if not _CANON.match(str(o)) and not re.match(r"^(A\d{2}|M\d{1,2})\b", str(o))]
        f.owasp = classify(f, kind) + keep


# What each engine really checks, per list. Level-dependent entries are tuples (category, minimum level name).
COVERS = {
    "web": {
        "builtin-web": ["A02", "A03", "A04", "A08"], "builtin-auth": ["A01", "A07"], "builtin-owasp": ["A01", "A02", "A07", "A08", "A10"],
        "nuclei": ["A01", "A02", "A03", "A05", "A07"], "zap": ["A01", "A02", "A04", "A07", "A08", ("A05", "active"), ("A10", "active")],
        "zap-api": ["A02", ("A05", "active")], "testssl": ["A04"], "nmap": ["A02"],
        "semgrep": ["A01", "A02", "A04", "A05", "A07", "A08", "A10"], "builtin-code": ["A02", "A03", "A04", "A05", "A07", "A08"],
        "builtin-deps": ["A03"], "osv-scanner": ["A03"], "trivy": ["A03"], "grype": ["A03"], "gitleaks": ["A07"],
        "trufflehog": ["A07"], "checkov": ["A02"],
    },
    "api": {
        "builtin-api": ["API2", "API8", "API9"], "builtin-apitest": ["API1", "API2", "API3", "API8", ("API4", "active")],
        "builtin-owasp": ["API5", "API9"], "zap-api": ["API8", ("API2", "active")], "nuclei": ["API8", "API9"],
    },
    "mobile": {
        "builtin-mobile": ["M1", "M5", "M7", "M8", "M9"], "mobsf": ["M1", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"],
        "android-dynamic": ["M4", "M5", "M6", "M9"], "ios-dynamic": ["M1", "M4", "M5", "M6", "M9"], "grype": ["M2"], "trivy": ["M2"],
        "gitleaks": ["M1"], "trufflehog": ["M1"],
    },
}
# Categories no scanner can judge alone, with what a person should look at.
MANUAL = {
    "A06": "Walk through the riskiest flows (sign-up, password reset, checkout, refunds) and ask how each could be abused: "
           "repeated, skipped steps, negative amounts, other users' ids.",
    "A09": "Check that failed logins, access-denied errors and admin actions are logged with who and when, that logs reach a "
           "place attackers can't edit, and that someone gets alerted on bursts of failures.",
    "API6": "List the flows a bot would abuse (buying limited stock, creating accounts, posting) and check for limits, "
            "device checks or CAPTCHAs on each.",
    "API10": "Check that data from third-party APIs is validated like user input, over TLS, and that redirects from them aren't followed blindly.",
    "M6": "Compare the personal data the app collects and sends with what its privacy policy says, and check logs and analytics events.",
}
HOW_TO_CHECK = {
    "A05": "Run at the Active level (ZAP attack scan) or scan the code.", "A10": "Run at Safe level or higher, or scan the code.",
    "A01": "Run at Safe level with two test logins.", "A07": "Run at Safe level with a test login.",
    "API1": "Add an API spec and two test logins.", "API3": "Add an API spec and two test logins.",
    "API4": "Run at the Active level.", "API5": "Add an API spec and a test login.", "API7": "Run ZAP or Nuclei at Active level.",
    "M3": "Install MobSF.", "M4": "Run the app on an emulator or simulator.", "M10": "Install MobSF.", "M2": "Install Grype or Trivy.",
}


def lists_for(r: ScanResult) -> list[str]:
    kind = r.target.kind
    if kind == "mobile":
        return ["mobile"]
    if kind == "codebase":
        return ["web"]
    if kind == "url":
        ran = {x.engine for x in r.runs if x.status == "ok"}
        api = bool(ran & {"builtin-api", "builtin-apitest", "zap-api"}) or any(
            str(o).startswith("API") for f in r.findings for o in f.owasp)
        return ["web", "api"] if api else ["web"]
    return []


def coverage(r: ScanResult) -> list[dict]:
    """Per list, per category: issues / checked / manual / not-checked, with counts and the engines behind it."""
    ran = {x.engine for x in r.runs if x.status == "ok"}
    level = r.level.name.lower()
    order = ["passive", "safe", "active"]
    out = []
    for key in lists_for(r):
        title, year, items = LISTS[key]
        cats = []
        for cid, (name, what) in items.items():
            lab = f"{cid}:{year}"
            hits = [f for f in r.findings if any(str(o).startswith(lab + " ") for o in f.owasp)]
            engines = sorted(e for e, covers in COVERS[key].items() if e in ran and any(
                (c == cid) if isinstance(c, str) else (c[0] == cid and order.index(level) >= order.index(c[1])) for c in covers))
            if hits:
                status = "issues"
            elif engines:
                status = "checked"
            elif cid in MANUAL:
                status = "manual"
            else:
                status = "not-checked"
            worst = max((f.severity for f in hits), default=None)
            cats.append({"id": cid, "label": f"{cid}:{year}", "name": name, "what": what, "status": status,
                         "findings": len(hits), "worst": worst.label if worst is not None else None,
                         "engines": sorted(set(engines) | {e for f in hits for e in f.engines}),
                         "advice": MANUAL.get(cid) if status in ("manual", "checked") and cid in MANUAL
                         else HOW_TO_CHECK.get(cid) if status == "not-checked" else None})
        checked = sum(c["status"] in ("issues", "checked") for c in cats)
        out.append({"key": key, "title": title, "categories": cats, "checked": checked, "total": len(cats),
                    "with_issues": sum(c["status"] == "issues" for c in cats)})
    return out


def markdown(r: ScanResult) -> list[str]:
    lines = []
    for lst in coverage(r):
        lines += ["", f"### {lst['title']}: {lst['checked']} of {lst['total']} checked, {lst['with_issues']} with issues", "",
                  "| Category | Result |", "|---|---|"]
        for c in lst["categories"]:
            res = {"issues": f"{c['findings']} issue(s), worst {c['worst']}", "checked": "checked, nothing found",
                   "manual": "needs a person to review", "not-checked": "not checked in this scan"}[c["status"]]
            lines.append(f"| {c['label']} {c['name']} | {res} |")
    return lines


