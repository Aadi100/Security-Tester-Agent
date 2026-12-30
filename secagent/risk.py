"""Risk ranking and attack paths.

Severity says how bad an issue is in general. Risk says how urgent it is *here*:

- known exploited: the CVE is on CISA's Known Exploited Vulnerabilities list (attackers use it today),
- likely to be exploited: its EPSS score (FIRST.org's daily estimate of exploitation in the next 30 days),
- reachable: the target faces the internet (a site, a domain, a public port) rather than being code on disk,
- evidence of an attack in progress (logs, malware),
- less urgent when it sits in tests, examples or docs, or when confidence is low,
- part of an attack path below.

Attack paths ("chains") are combinations of findings that together let an attacker go further than any one of them,
like a database open to the internet on a server with no firewall. Each path names its steps and one fix that breaks it.

KEV and EPSS lists are downloaded at most once a day into ~/.secagent/cache (or SECAGENT_KEV_FILE / SECAGENT_EPSS_FILE
for offline use). With --offline, or when they can't be reached, ranking uses everything else and says so.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from pathlib import Path
from typing import Callable

from . import __version__
from .models import Finding, Severity

KEV_URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
BASE = {Severity.CRITICAL: 85, Severity.HIGH: 65, Severity.MEDIUM: 40, Severity.LOW: 15, Severity.INFO: 2}
INTERNET = {"url", "domain"}
QUIET_PATH = re.compile(r"(?i)(^|[/\\])(tests?|spec|__tests__|examples?|samples?|docs?|fixtures?|demo|benchmark)([/\\]|$)|\.(md|rst|txt)$")


def _cache_dir() -> Path:
    d = Path(os.environ.get("SECAGENT_HOME") or Path.home() / ".secagent") / "cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _get(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"secagent/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(60_000_000)


def load_kev(offline: bool = False) -> tuple[dict[str, dict], str | None]:
    """{CVE: {"name", "ransomware", "added"}} from CISA's KEV list, and a note when it couldn't be read."""
    if os.environ.get("SECAGENT_KEV_FILE"):
        raw = Path(os.environ["SECAGENT_KEV_FILE"]).read_bytes()
    else:
        cache = _cache_dir() / "kev.json"
        fresh = cache.exists() and time.time() - cache.stat().st_mtime < 86400
        raw = cache.read_bytes() if cache.exists() else None
        if not fresh and not offline:
            for url in KEV_URLS:
                try:
                    raw = _get(url)
                    json.loads(raw)
                    cache.write_bytes(raw)
                    break
                except Exception:  # noqa: BLE001 - try the next source
                    continue
        if raw is None:
            return {}, "CISA's list of exploited vulnerabilities couldn't be downloaded, so it wasn't used in the ranking."
    try:
        data = json.loads(raw)
    except ValueError:
        return {}, "CISA's list of exploited vulnerabilities was unreadable."
    out = {}
    for v in data.get("vulnerabilities", []):
        out[v.get("cveID", "").upper()] = {"name": v.get("vulnerabilityName", ""), "added": v.get("dateAdded", ""),
                                           "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known"}
    return out, None


def load_epss(cves: list[str], offline: bool = False) -> tuple[dict[str, float], str | None]:
    """{CVE: probability 0-1} from FIRST.org EPSS, cached per CVE for a day."""
    cves = sorted({c.upper() for c in cves if c and c.upper().startswith("CVE-")})
    if not cves:
        return {}, None
    if os.environ.get("SECAGENT_EPSS_FILE"):
        data = json.loads(Path(os.environ["SECAGENT_EPSS_FILE"]).read_text())
        return {d["cve"].upper(): float(d["epss"]) for d in data.get("data", []) if d.get("cve", "").upper() in cves}, None
    cache_f = _cache_dir() / "epss.json"
    try:
        cache = json.loads(cache_f.read_text()) if cache_f.exists() else {}
    except ValueError:
        cache = {}
    now = time.time()
    out = {c: v["p"] for c, v in cache.items() if c in cves and now - v["t"] < 86400}
    todo = [c for c in cves if c not in out]
    err = None
    if todo and not offline:
        for i in range(0, len(todo), 80):
            try:
                data = json.loads(_get(EPSS_URL + ",".join(todo[i:i + 80])))
                for d in data.get("data", []):
                    out[d["cve"].upper()] = float(d["epss"])
                    cache[d["cve"].upper()] = {"p": float(d["epss"]), "t": now}
            except Exception:  # noqa: BLE001
                err = "EPSS scores (FIRST.org) couldn't be downloaded, so they weren't used in the ranking."
                break
        try:
            cache_f.write_text(json.dumps(cache))
        except OSError:
            pass
    elif todo:
        err = None
    return out, err


# ------------------------------------------------------------------ attack paths

Pred = Callable[[Finding], bool]


def rule(*patterns: str) -> Pred:
    rx = re.compile("|".join(f"(?:{p})" for p in patterns))
    return lambda f: bool(rx.fullmatch(f.rule_id))


def cwe(*ids: str) -> Pred:
    want = {f"CWE-{i}" for i in ids}
    return lambda f: bool(want & set(f.cwe or []))


def any_of(*preds: Pred) -> Pred:
    return lambda f: any(p(f) for p in preds)


def text(pattern: str) -> Pred:
    rx = re.compile(pattern, re.I)
    return lambda f: bool(rx.search(f"{f.title} {f.evidence}"))


def both(a: Pred, b: Pred) -> Pred:
    return lambda f: a(f) and b(f)


DB_PORTS = text(r"MongoDB|Redis|PostgreSQL|MySQL|MariaDB|Elasticsearch|Memcached|CouchDB|Cassandra|etcd|SQL Server|Docker API|kubelet")
XSS = any_of(cwe("79"), rule(r"logs\.web-xss"))
COOKIE_WEAK = any_of(rule(r"web\.cookie-flags", r"auth\.session-cookie-flags"))
COMPROMISE = any_of(rule(r"logs\.ssh-breakin", r"malware\.miner-running", r"malware\.webshell-.*", r"malware\.cron-persistence",
                         r"malware\.ld-preload", r"malware\.clamav", r"logs\.secret-file-served", r"malware\.reverse-shell"))


CHAINS = [
    {"id": "server-compromised", "severity": Severity.CRITICAL, "min_steps": 2,
     "title": "This server shows several signs of a break-in",
     "steps": [("A sign of a break-in", COMPROMISE)],
     "why": "One sign can have an innocent explanation; several together usually mean someone is inside the server.",
     "fix": "Treat it as hacked: take it off the internet, keep copies of the logs and the suspicious files, change every "
            "password and key it held, and rebuild it from a clean image rather than cleaning it."},
    {"id": "open-database", "severity": Severity.CRITICAL,
     "title": "A database is open to the internet and no firewall stands in front of it",
     "steps": [("Database or admin service listening on every address", both(rule(r"host\.open-service", r"surface\.open-port"), DB_PORTS)),
               ("No firewall", rule(r"host\.no-firewall"))],
     "why": "Bots find open databases within hours. Redis, MongoDB and Elasticsearch often answer without a password, and an "
            "open Redis or Docker API gives a shell on the server.",
     "fix": "Bind the database to 127.0.0.1 (or a private network) and turn on a firewall that only allows 22, 80 and 443."},
    {"id": "ssh-guessing", "severity": Severity.HIGH, "escalate_with": rule(r"logs\.ssh-brute-force"),
     "title": "Bots can keep guessing SSH passwords and nothing stops them",
     "steps": [("SSH accepts passwords", rule(r"host\.ssh-passwords", r"host\.ssh-root-password", r"host\.ssh-empty-passwords")),
               ("No brute-force blocking", rule(r"host\.no-brute-force-protection"))],
     "why": "With password logins on and no Fail2ban or CrowdSec, guessing never gets slowed down; one weak password is enough.",
     "fix": "Turn off password logins (PasswordAuthentication no) once your SSH key works. That breaks this path on its own."},
    {"id": "session-theft", "severity": Severity.HIGH,
     "title": "Logins can be stolen: script injection plus a session cookie scripts can read",
     "steps": [("Script injection (XSS)", XSS), ("Session cookie without HttpOnly", COOKIE_WEAK)],
     "why": "An injected script can read the session cookie and send it away; the attacker is then logged in as the victim, "
            "including admins.",
     "fix": "Set HttpOnly (and Secure, SameSite) on session cookies; that breaks the path even before the XSS is fixed."},
    {"id": "cross-site-requests", "severity": Severity.MEDIUM,
     "title": "Other websites can make logged-in users submit forms",
     "steps": [("Forms without CSRF protection", rule(r"auth\.csrf-missing")), ("Session cookie without SameSite", COOKIE_WEAK)],
     "why": "A page on any site can quietly submit your forms with the visitor's session: change an email, move money, add an admin.",
     "fix": "Set SameSite=Lax on the session cookie and add CSRF tokens to forms that change things."},
    {"id": "cors-data-theft", "severity": Severity.HIGH,
     "title": "Any website can read logged-in users' data through CORS",
     "steps": [("CORS trusts any origin with credentials", rule(r"web\.cors-reflect", r"web\.cors-wildcard-credentials")),
               ("Pages or APIs that return private data", rule(r"auth\..*", r"api\..*"))],
     "why": "A visitor's browser will fetch their private data for a malicious page and hand it over.",
     "fix": "Only allow your own origins in Access-Control-Allow-Origin, never echo the request's Origin back with credentials."},
    {"id": "password-sniffing", "severity": Severity.HIGH,
     "title": "Passwords can be read on public Wi-Fi",
     "steps": [("Login or form over plain HTTP", rule(r"web\.no-https", r"web\.password-over-http", r"web\.form-http-action")),
               ("No HSTS to force HTTPS", rule(r"web\.hsts-missing"))],
     "why": "Anyone on the same network (a cafe, an airport) can read what's sent without encryption, or strip HTTPS away.",
     "fix": "Redirect all HTTP to HTTPS and send Strict-Transport-Security."},
    {"id": "test-site-open", "severity": Severity.HIGH, "same_host": True,
     "title": "A test or admin subdomain exposes a database or admin port",
     "steps": [("Internal-sounding name reachable from the internet", rule(r"surface\.internal-name-exposed")),
               ("Risky port open on it", both(rule(r"surface\.open-port"), lambda f: f.severity >= Severity.MEDIUM))],
     "why": "Test servers usually hold copies of real data with weaker passwords and fewer updates.",
     "fix": "Close the port, and put the test server behind a VPN or an IP allow-list."},
    {"id": "takeover-phishing", "severity": Severity.HIGH, "min_steps": 1,
     "title": "Someone can put their own site on your subdomain",
     "steps": [("Subdomain points to something deleted", rule(r"surface\.takeover", r"surface\.dangling-cname"))],
     "escalate_with": rule(r"web\.cookie-flags", r"auth\.session-cookie-flags"),
     "why": "A page served from your own domain is trusted by users and browsers: perfect for phishing, and it can read "
            "cookies set for the whole domain.",
     "fix": "Delete the DNS record, or claim the resource again."},
    {"id": "leaked-code-and-keys", "severity": Severity.CRITICAL,
     "title": "Source code or settings files can be downloaded, and secrets are in them",
     "steps": [("Downloadable .git, .env or backup", rule(r"web\.exposed-.*", r"logs\.secret-file-served")),
               ("Secrets in the code or settings", any_of(lambda f: "secret" in (f.tags or []), rule(r"secret\..*")))],
     "why": "Anyone can download the files and use the keys inside them.",
     "fix": "Block the files in the web server, then change every key and password they contain."},
    {"id": "known-exploited", "severity": Severity.CRITICAL, "min_steps": 1, "internet_only": True,
     "title": "An internet-facing target uses software attackers are exploiting right now",
     "steps": [("Vulnerability on CISA's known-exploited list", lambda f: any("known exploited" in w for w in f.risk_why))],
     "why": "Vulnerabilities on this list are being used in real attacks today; CISA gives US agencies weeks, not months, to fix them.",
     "fix": "Upgrade the listed packages first, before anything else in this report."},
]


def _host(f: Finding) -> str:
    return re.split(r"[:\s]", f.location, maxsplit=1)[0]


def chains(findings: list[Finding], target_kind: str) -> list[dict]:
    live = [f for f in findings if f.verdict != "likely_false_positive"]
    out = []
    for c in CHAINS:
        if c.get("internet_only") and target_kind not in INTERNET:
            continue
        groups = {"": live}
        if c.get("same_host"):
            groups = {}
            for f in live:
                groups.setdefault(_host(f), []).append(f)
        for gkey, pool in groups.items():
            if c.get("min_steps"):           # one kind of step, needed at least min_steps times (distinct rules)
                label, pred = c["steps"][0]
                hits = [f for f in pool if pred(f)]
                distinct = {f.rule_id for f in hits}
                if len(distinct) < c["min_steps"]:
                    continue
                steps = [{"label": label, **_brief(f)} for f in hits[:6]]
            else:
                steps = []
                for label, pred in c["steps"]:
                    f = next((x for x in sorted(pool, key=lambda x: -int(x.severity)) if pred(x)), None)
                    if not f:
                        break
                    steps.append({"label": label, **_brief(f)})
                if len(steps) < len(c["steps"]):
                    continue
            sev = c["severity"]
            extra = [f for f in pool if c.get("escalate_with") and c["escalate_with"](f)]
            if extra:
                sev = Severity.CRITICAL
                steps.append({"label": "Already happening", **_brief(extra[0])})
            out.append({"id": c["id"] + (f":{gkey}" if gkey else ""), "title": c["title"] + (f" ({gkey})" if gkey else ""),
                        "severity": sev.label, "why": c["why"], "fix": c["fix"], "steps": steps})
    out.sort(key=lambda x: -Severity.parse(x["severity"]))
    return out


def _brief(f: Finding) -> dict:
    return {"fingerprint": f.fingerprint(), "title": f.title, "location": f.location, "severity": f.severity.label, "rule_id": f.rule_id}


# ------------------------------------------------------------------ ranking

def rank(findings: list[Finding], target_kind: str, offline: bool = False) -> tuple[list[dict], list[str]]:
    """Fill each finding's risk and risk_why, find attack paths, and return (chains, notes)."""
    notes = []
    cves = [f.cve for f in findings if f.cve]
    kev, kev_err = load_kev(offline) if cves else ({}, None)
    epss, epss_err = load_epss(cves, offline) if cves else ({}, None)
    for err in (kev_err, epss_err):
        if err:
            notes.append(err)
    for f in findings:
        score = BASE[f.severity]
        why = []
        c = (f.cve or "").upper()
        if c and c in kev:
            score += 30
            why.append("known exploited (CISA)" + (", used by ransomware" if kev[c]["ransomware"] else ""))
        if c and c in epss:
            p = epss[c]
            if p >= 0.1:
                score += 15 if p >= 0.5 else 8
                why.append(f"{p:.0%} chance of being exploited in the next 30 days (EPSS)")
            elif p < 0.01 and f.severity >= Severity.HIGH:
                score -= 10
                why.append(f"rarely exploited (EPSS {p:.1%})")
        if target_kind in INTERNET or any(t in (f.tags or []) for t in ("surface",)) or f.rule_id.startswith(("host.open-service", "surface.open-port")):
            if f.severity >= Severity.MEDIUM:
                score += 8
                why.append("reachable from the internet")
        if any(t in (f.tags or []) for t in ("malware",)) or f.rule_id.startswith(("logs.ssh-breakin", "logs.secret-file-served")):
            score += 15
            why.append("sign of an attack that already happened")
        loc = f.file or f.location
        if QUIET_PATH.search(loc or ""):
            score -= 20
            why.append("in tests, examples or docs")
        if f.confidence == "low":
            score -= 15
            why.append("low confidence")
        elif f.confidence == "medium":
            score -= 5
        if f.verdict == "likely_false_positive":
            score = min(score, 5)
            why.append("likely a false positive")
        f.risk = max(0, min(100, score))
        f.risk_why = why
    found = chains(findings, target_kind)
    by_fp = {f.fingerprint(): f for f in findings}
    for ch in found:
        for st in ch["steps"]:
            f = by_fp.get(st["fingerprint"])
            if f and f"part of an attack path: {ch['title']}" not in f.risk_why:
                f.risk = min(100, (f.risk or 0) + 12)
                f.risk_why.append(f"part of an attack path: {ch['title']}")
    return found, notes


def fix_first(findings: list[Finding], n: int = 5) -> list[Finding]:
    return sorted([f for f in findings if f.severity > Severity.INFO], key=lambda f: (-(f.risk or 0), -int(f.severity)))[:n]
