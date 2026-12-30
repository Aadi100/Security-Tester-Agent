"""Attacks seen in a server's logs: SSH password guessing and break-ins, web scanners, injection attempts,
probing for secret files, login guessing on the site, and 404 floods.

Runs as part of the server self-check (host://local or ssh://user@host) and reads, never changes:
  /var/log/auth.log* or /var/log/secure* (or journalctl for the SSH service),
  nginx, Apache and Caddy-style access logs in the common "combined" format (rotated .gz files too).

Only the last `log_days` days (default 7) and at most the newest 200,000 lines per file are read. Example requests in
the report are cut short and their token/password/key values are hidden.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import shlex
from collections import Counter, defaultdict
from urllib.parse import unquote_plus

from ..models import Finding, Severity
from .base import Engine, EngineSkipped, ScanContext
from .builtin_host import Shell

A01, A02, A05, A07, A09 = ("A01:2025 Broken Access Control", "A02:2025 Security Misconfiguration", "A05:2025 Injection",
                           "A07:2025 Authentication Failures", "A09:2025 Security Logging and Alerting Failures")
AUTH_LOGS = ("/var/log/auth.log", "/var/log/secure")
WEB_LOGS = ("/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log", "/var/log/caddy/access.log")
MAX_LINES = 200_000
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

SSH_FAIL = re.compile(r"(?:sshd(?:-session)?\[\d+\]: |^)(?:Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<u1>\S*) from (?P<ip1>[\d.:a-fA-F]+) port (?P<p1>\d+)"
                      r"|Invalid user (?P<u2>\S*) from (?P<ip2>[\d.:a-fA-F]+) port (?P<p2>\d+)"
                      r"|Connection closed by (?:invalid|authenticating) user (?P<u3>\S*) (?P<ip3>[\d.:a-fA-F]+) port (?P<p3>\d+) \[preauth\]"
                      r"|Disconnected from (?:invalid|authenticating) user (?P<u4>\S*) (?P<ip4>[\d.:a-fA-F]+) port (?P<p4>\d+) \[preauth\])")
SSH_OK = re.compile(r"(?:sshd(?:-session)?\[\d+\]: |^)Accepted (?P<how>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SYSLOG_TIME = re.compile(r"^(?:(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\S*|(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<hms>\d\d:\d\d:\d\d))")
COMBINED = re.compile(r'^(?P<ip>[\d.:a-fA-F]+) \S+ \S+ \[(?P<t>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\d+|-)'
                      r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')

SCANNERS = {"sqlmap": "sqlmap", "nikto": "Nikto", "nmap": "Nmap", "masscan": "masscan", "zgrab": "ZGrab", "nuclei": "Nuclei",
            "wpscan": "WPScan", "dirbuster": "DirBuster", "gobuster": "Gobuster", "ffuf": "ffuf", "feroxbuster": "feroxbuster",
            "acunetix": "Acunetix", "nessus": "Nessus", "openvas": "OpenVAS", "netsparker": "Netsparker", "wfuzz": "Wfuzz",
            "jorgee": "Jorgee", "zmeu": "ZmEu", "censysinspect": "Censys", "l9explore": "LeakIX", "httpx - open source": "httpx",
            "fuzz faster u fool": "ffuf", "go-http-client": None, "python-requests": None}
ATTACKS = [
    ("sqli", "SQL injection", re.compile(r"(?i)(union(\s|\+|/\*.*\*/)+(all(\s|\+)+)?select|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d|"
                                         r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor(\s|\+)+delay|information_schema|"
                                         r"\bselect\b.+\bfrom\b|;\s*drop(\s|\+)+table|extractvalue\(|updatexml\()")),
    ("xss", "cross-site scripting", re.compile(r"(?i)(<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*svg[^>]*on\w+\s*=|"
                                               r"<\s*img[^>]*on\w+|alert\s*\(|document\.cookie)")),
    ("traversal", "path traversal", re.compile(r"(?i)(\.\./|\.\.\\|/etc/(passwd|shadow|hosts)|c:\\windows|boot\.ini|/proc/self/)")),
    ("cmdi", "command injection", re.compile(r"(?i)([;|`]\s*(wget|curl|bash|sh|nc|ncat|python|perl|id|whoami|cat)\b|\$\((wget|curl|id|whoami)|"
                                             r"/bin/(ba)?sh\b|cmd\.exe|powershell)")),
    ("log4shell", "Log4Shell (JNDI)", re.compile(r"(?i)\$\{\s*(jndi|lower|upper|env|::-)")),
    ("ssrf", "server-side request forgery", re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|=\s*(file|gopher|dict)://)")),
    ("php", "PHP code injection", re.compile(r"(?i)(php://(input|filter)|base64_decode\(|allow_url_include|eval\(|"
                                             r"auto_prepend_file|/vendor/phpunit/.*eval-stdin)")),
]
SECRET_PATHS = re.compile(r"(?i)^/(\.env(\.[a-z]+)?|\.git/(config|HEAD)|\.svn/|\.aws/credentials|\.ssh/|wp-config\.php(\.bak|~|\.old|\.save)|"
                          r"config\.(php|json|ya?ml)\.(bak|old)|.*\.(sql|sqlite|bak|backup|tar\.gz|zip)$|phpinfo\.php|server-status|"
                          r"actuator/(env|heapdump)|\.DS_Store|backup/|db\.sql|dump\.sql|id_rsa)")
LOGIN_PATHS = re.compile(r"(?i)/(wp-login\.php|xmlrpc\.php|login|signin|sign-in|auth|session|api/(auth|login|token|session)s?|admin/login|user/login)\b")
HIDE = re.compile(r"(?i)((?:token|password|passwd|pwd|secret|key|apikey|api_key|access_token|auth|session|sig)=)[^&\s]+")


def _shorten(req: str, n: int = 140) -> str:
    req = HIDE.sub(r"\1•••", req)
    return req if len(req) <= n else req[:n] + "…"


def _is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback
    except ValueError:
        return False


def _syslog_time(line: str, now: dt.datetime) -> dt.datetime | None:
    m = SYSLOG_TIME.match(line)
    if not m:
        return None
    try:
        if m.group("iso"):
            return dt.datetime.fromisoformat(m.group("iso"))
        t = dt.datetime(now.year, MONTHS[m.group("mon")], int(m.group("day")), *map(int, m.group("hms").split(":")))
        return t.replace(year=now.year - 1) if t > now + dt.timedelta(days=1) else t
    except (ValueError, KeyError):
        return None


def _web_time(s: str) -> dt.datetime | None:
    try:   # 29/Dec/2026:10:00:01 +0500 -> naive local clock time of the server
        return dt.datetime.strptime(s.split()[0], "%d/%b/%Y:%H:%M:%S")
    except (ValueError, IndexError):
        return None


def parse_auth(lines: list[str], since: dt.datetime, now: dt.datetime) -> dict:
    """SSH failures and successful logins per address (syslog, journal or sshd -E files). One connection writes several lines ("Invalid user", "Failed
    password", "Connection closed"), so each "Failed" line counts as one try and a connection with none counts once."""
    fails: Counter = Counter()
    users: Counter = Counter()
    ok = []
    tried: dict[str, int] = Counter()          # connection -> "Failed" lines
    other: dict[str, tuple[str, str]] = {}     # connection -> (ip, user) from the other kinds of line
    for line in lines:
        if "sshd" not in line and not line.startswith(("Invalid user", "Failed ", "Connection closed", "Disconnected from", "Accepted ")):
            continue
        t = _syslog_time(line, now)
        if t and t < since:
            continue
        m = SSH_FAIL.search(line)
        if m:
            ip = next(m.group(f"ip{i}") for i in range(1, 5) if m.group(f"ip{i}"))
            pid = ip + ":" + next(m.group(f"p{i}") for i in range(1, 5) if m.group(f"p{i}"))   # one connection = address + port
            user = next((m.group(f"u{i}") for i in range(1, 5) if m.group(f"u{i}") is not None), "")
            if m.group("ip1"):
                tried[pid] += 1
                fails[ip] += 1
                if user:
                    users[user] += 1
            else:
                other.setdefault(pid, (ip, user))
            continue
        m = SSH_OK.search(line)
        if m:
            ok.append({"ip": m["ip"], "user": m["user"], "how": m["how"], "time": t,
                       "fails_before": fails.get(m["ip"], 0) + sum(1 for p, (i, _) in other.items() if i == m["ip"] and not tried[p])})
    for pid, (ip, user) in other.items():
        if not tried[pid]:
            fails[ip] += 1
            if user:
                users[user] += 1
    return {"fails": fails, "users": users, "ok": ok}


def parse_web(lines: list[str], since: dt.datetime) -> dict:
    """Per-address counts of attacks, scanners, secret-file probes, login posts and 404s."""
    r = {"lines": 0, "attacks": defaultdict(list), "scanners": defaultdict(Counter), "secrets": [], "logins": defaultdict(Counter),
         "notfound": Counter(), "ips": Counter()}
    for line in lines:
        m = COMBINED.match(line)
        if not m:
            continue
        t = _web_time(m["t"])
        if t and t < since:
            continue
        r["lines"] += 1
        ip, status, req, ua = m["ip"], int(m["status"]), m["req"], (m["ua"] or "")
        r["ips"][ip] += 1
        parts = req.split(" ")
        method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("", req)
        size = int(m["size"]) if m["size"].isdigit() else 0
        raw = path + " " + ua + " " + (m["ref"] or "")
        try:
            dec = unquote_plus(unquote_plus(raw))
        except Exception:  # noqa: BLE001
            dec = raw
        for key, _label, rx in ATTACKS:
            if rx.search(dec):
                r["attacks"][key].append({"ip": ip, "req": f"{method} {path}", "status": status, "size": size, "t": t})
        low = ua.lower()
        for sig, name in SCANNERS.items():
            if sig in low and name:
                r["scanners"][name][ip] += 1
                break
        p = path.split("?")[0]
        if SECRET_PATHS.match(p):
            r["secrets"].append({"ip": ip, "path": p, "status": status, "size": size})
        if method == "POST" and LOGIN_PATHS.search(p):
            r["logins"][p][ip] += 1
        if status == 404:
            r["notfound"][ip] += 1
    return r


def _top(counter: Counter, n: int = 5) -> str:
    return ", ".join(f"{ip} ({c:,})" for ip, c in counter.most_common(n))


class BuiltinLogs(Engine):
    name = "builtin-logs"
    kinds = ("host",)
    builtin = True
    weight = 1
    description = "Attacks seen in the server's logs: SSH password guessing and break-ins, web scanners, injection attempts, secret-file probes"

    def gather(self, sh: Shell, paths: tuple[str, ...]) -> tuple[list[str], list[str]]:
        """Lines from each log and its rotated copies (newest three), plus which files were read."""
        lines, used = [], []
        for base in paths:
            if sh.root and not sh.ssh:                 # practice file tree
                for suffix in ("", ".1"):
                    txt = sh.read(base + suffix)
                    if txt:
                        lines += txt.splitlines()[-MAX_LINES:]
                        used.append(base + suffix)
                continue
            q = shlex.quote(base)
            code, out = sh.run(f"for f in $(ls -1t {q} {q}.1 {q}.2.gz {q}.3.gz 2>/dev/null); do [ -r \"$f\" ] && echo \"##FILE $f\" && "
                               f"zcat -f \"$f\" | tail -n {MAX_LINES}; done")
            if code != 0 and not out:
                continue
            for ln in out.splitlines():
                if ln.startswith("##FILE "):
                    used.append(ln[7:])
                else:
                    lines.append(ln)
        return lines, used

    def run(self, ctx: ScanContext) -> list[Finding]:
        t = ctx.target
        sh = Shell(t.meta.get("ssh"), timeout=120, key=ctx.options.get("ssh_key"))
        code, _ = sh.run("true")
        if code != 0 and not sh.root:
            raise EngineSkipped("couldn't run commands on the server")
        self.where = t.meta.get("label") or "this server"
        days = int(ctx.options.get("log_days") or 7)
        notes = ctx.options.setdefault("engine_notes", [])
        _, clock = sh.run("date '+%Y-%m-%dT%H:%M:%S'")
        try:
            now = dt.datetime.fromisoformat(clock.strip()) if clock.strip() else dt.datetime.now()
        except ValueError:
            now = dt.datetime.now()
        if ctx.options.get("log_now"):
            now = dt.datetime.fromisoformat(ctx.options["log_now"])
        since = now - dt.timedelta(days=days)

        auth_lines, auth_files = self.gather(sh, AUTH_LOGS)
        if not auth_files and not (sh.root and not sh.ssh) and sh.has("journalctl"):
            c, out = sh.run(f"journalctl -u ssh -u sshd --since '-{days} days' -o short-iso --no-pager 2>/dev/null | tail -n {MAX_LINES}")
            if c == 0 and "sshd[" in out:
                auth_lines, auth_files = out.splitlines(), ["the system journal (SSH service)"]
        web_lines, web_files = self.gather(sh, WEB_LOGS)
        out: list[Finding] = []
        if auth_files:
            out += self.ssh_findings(parse_auth(auth_lines, since, now), days)
        if web_files:
            out += self.web_findings(parse_web(web_lines, since), days)
        if not auth_files and not web_files:
            notes.append("No SSH or web access logs could be read (they usually need root, or membership of the adm group).")
            out.append(self.F("logs-unreadable", "Server logs couldn't be read, so attacks can't be checked", Severity.INFO, "logs",
                              "Without logs nobody can tell whether the server is being attacked or was broken into.",
                              "Run the check as root, or add the audit user to the adm group (sudo usermod -aG adm USER).", "CWE-778", A09))
        else:
            notes.append(f"Read the last {days} day(s) of " + ", ".join(auth_files + web_files) + "; nothing was changed.")
        return out

    def F(self, rule, title, sev, loc, why, fix, cwe, owasp, ev="", conf="high", tags=()) -> Finding:
        return Finding(rule_id=f"logs.{rule}", title=title, severity=sev, engine=self.name, location=f"{self.where}: {loc}",
                       description=why, fix=fix, cwe=[cwe], owasp=[owasp], evidence=str(ev)[:600], confidence=conf, tags=["logs", *tags])

    def ssh_findings(self, a: dict, days: int) -> list[Finding]:
        out = []
        total = sum(a["fails"].values())
        public = Counter({ip: c for ip, c in a["fails"].items() if not _is_private(ip)})
        for o in a["ok"]:
            if o["fails_before"] >= 5:
                out.append(self.F("ssh-breakin", f"Possible SSH break-in: {o['user']} logged in from {o['ip']} after {o['fails_before']} failed tries",
                                  Severity.CRITICAL, f"SSH login {o['user']}@{o['ip']}",
                                  "The same address that kept guessing passwords then got in. If that wasn't you, someone may have the "
                                  "password and a shell on the server.",
                                  "If it wasn't you: disconnect the server from the network, change every password and key, look for new "
                                  "users, cron jobs and ~/.ssh/authorized_keys entries, and rebuild from a clean backup. Then turn off "
                                  "password logins (PasswordAuthentication no).", "CWE-307", A07,
                                  ev=f"Accepted {o['how']} for {o['user']} from {o['ip']}" + (f" at {o['time']:%Y-%m-%d %H:%M}" if o["time"] else "")))
        if total >= 20:
            sev = Severity.MEDIUM if total < 1000 else Severity.HIGH
            out.append(self.F("ssh-brute-force", f"SSH password guessing: {total:,} failed logins from {len(a['fails']):,} address(es) "
                              f"in the last {days} day(s)", sev, "SSH",
                              "Bots are trying to guess SSH passwords. With password logins on and no blocking, a weak password will "
                              "eventually be found.",
                              "Turn off password logins (PasswordAuthentication no) and use keys; install Fail2ban (apt install fail2ban; "
                              "its sshd jail is on by default) or CrowdSec to block repeat offenders.", "CWE-307", A07,
                              ev=f"Top addresses: {_top(public or a['fails'])}. Names tried: "
                                 + ", ".join(u for u, _ in a["users"].most_common(8))))
        return out

    def web_findings(self, w: dict, days: int) -> list[Finding]:
        out = []
        label = dict((k, lb) for k, lb, _ in ATTACKS)
        for key, hits in w["attacks"].items():
            ips = Counter(h["ip"] for h in hits)
            errors = [h for h in hits if h["status"] >= 500]
            worked = [h for h in hits if 200 <= h["status"] < 300 and key in ("traversal", "sqli", "cmdi", "php") and h["size"] > 0]
            sev = Severity.HIGH if errors else Severity.MEDIUM if len(hits) >= 5 or worked else Severity.LOW
            title = f"{label[key][0].upper() + label[key][1:]} attempts: {len(hits):,} request(s) from {len(ips)} address(es)"
            why = f"Requests carrying {label[key]} payloads reached the site."
            if errors:
                why += f" {len(errors)} of them made the server answer with an error (5xx), a common sign the input reached code that " \
                       "didn't expect it: check those requests first."
            elif worked:
                why += f" {len(worked)} got a normal 200 answer; that's often harmless (the payload was ignored), but worth a look."
            ex = (errors or worked or hits)[:3]
            out.append(self.F(f"web-{key}", title, sev, f"web {label[key]}", why,
                              "Make sure the site uses parameterized queries and escapes output (a scan of the site at Safe level checks "
                              "this), and block the worst addresses at the firewall or with a WAF (Cloudflare, ModSecurity with the OWASP "
                              "Core Rule Set, or CrowdSec's nginx bouncer).", "CWE-20", A05,
                              ev="; ".join(f"{h['ip']} {_shorten(h['req'])} -> {h['status']}" for h in ex) + f". Top addresses: {_top(ips)}"))
        if w["scanners"]:
            all_ips = Counter()
            for c in w["scanners"].values():
                all_ips.update(c)
            out.append(self.F("web-scanners", f"Attack tools scanned the site: {', '.join(sorted(w['scanners']))}", Severity.MEDIUM,
                              "web scanners", "Someone pointed attack scanners at the site. If it wasn't you or a tester you hired, "
                              "they're looking for a way in.",
                              "Block the addresses below, and consider a WAF or CrowdSec, which blocks known scanners automatically.",
                              "CWE-200", A02, ev=f"Top addresses: {_top(all_ips)}"))
        served = [s for s in w["secrets"] if 200 <= s["status"] < 300 and s["size"] > 0]
        if served:
            paths = sorted({s["path"] for s in served})
            out.append(self.F("secret-file-served", f"Secret or backup files were downloaded: {', '.join(paths[:4])}", Severity.HIGH,
                              "web secret files", "The site answered 200 to requests for files that usually hold passwords, keys or "
                              "the whole database. Whoever asked may now have them.",
                              "Delete or move those files out of the web root, block dotfiles and backups in the web server "
                              "(nginx: location ~ /\\. { deny all; }), and change every password and key they held.", "CWE-538", A01,
                              ev="; ".join(f"{s['ip']} {s['path']} -> {s['status']} ({s['size']:,} bytes)" for s in served[:5])))
        probes = [s for s in w["secrets"] if s not in served]
        if len(probes) >= 10:
            ips = Counter(s["ip"] for s in probes)
            out.append(self.F("secret-file-probes", f"Bots looked for secret files {len(probes):,} times (none were served)", Severity.INFO,
                              "web secret file probes", "Requests for .env, .git, backups and similar files. They all failed, which is "
                              "what you want.", "Nothing to fix; keep dotfiles and backups out of the web root.", "CWE-538", A01,
                              ev=f"Top addresses: {_top(ips)}"))
        for path, ips in w["logins"].items():
            big = Counter({ip: c for ip, c in ips.items() if c >= 30})
            if big:
                out.append(self.F("web-login-brute-force", f"Password guessing on {path}: {sum(big.values()):,} login attempts from "
                                  f"{len(big)} address(es)", Severity.MEDIUM, f"web login {path}",
                                  "One address sending dozens of login attempts is guessing passwords.",
                                  "Limit login attempts per address (nginx limit_req, or the app's own lockout), add 2-step sign-in, and "
                                  "block the addresses below.", "CWE-307", A07, ev=f"Top addresses: {_top(big)}"))
        flood = Counter({ip: c for ip, c in w["notfound"].items() if c >= 200})
        if flood:
            out.append(self.F("web-404-flood", f"{len(flood)} address(es) requested hundreds of missing pages", Severity.LOW, "web 404 flood",
                              "Typical of tools that guess folder and file names to find hidden admin pages and backups.",
                              "Rate-limit or block these addresses (Fail2ban's nginx-botsearch jail does this).", "CWE-200", A02,
                              ev=f"Top addresses: {_top(flood)}"))
        return out
