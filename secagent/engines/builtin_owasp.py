"""OWASP probes: checks that fill gaps in the OWASP Top 10 coverage of a website or API.

All of them run at 'safe' and only read: GET requests, plus two login attempts with a wrong password (one for your own
test account, one for an address that can't exist) to compare the answers.

- A10 / API8: odd input (quotes, brackets, a broken encoding) on pages that take parameters, looking for stack traces,
  framework debug pages and database errors in the answer.
- A01: open redirects (a redirect parameter sent to an address that can't exist; the redirect is never followed).
- A07 / API2: user enumeration (does the login say "no such user" differently from "wrong password").
- A08: serialized objects (Java, PHP, Python pickle, .NET) in cookies.
- API5: a normal test login reaching admin endpoints from the API spec (GET only).
- API9: older API versions that still answer, and API docs or debug endpoints left public.
- A01 / API7: parameters that take web addresses are listed for a server-side request forgery review.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse, urlunparse

from ..auth import parse_forms
from ..models import Finding, Level, Severity
from ..net import SafeHttp
from .base import Engine, ScanContext
from .builtin_auth import RISKY, crawl

A01, A02, A07, A08, A10 = ("A01:2025 Broken Access Control", "A02:2025 Security Misconfiguration", "A07:2025 Authentication Failures",
                           "A08:2025 Software or Data Integrity Failures", "A10:2025 Mishandling of Exceptional Conditions")
REDIRECT_PARAMS = re.compile(r"(?i)^(next|url|redirect(_?ur[il])?|redirect_?to|return(_?to|_?url)?|returnurl|continue|dest(ination)?|"
                             r"goto|go|target|r|u|forward|callback_?url|success_?url|back(_?url)?)$")
URL_PARAMS = re.compile(r"(?i)^(url|uri|src|source|feed|webhook|callback|image_?url|img|link|fetch|proxy|load|remote|endpoint|site)$")
CANARY_HOST = "secagent-redirect-check.invalid"
ODD_INPUT = "'\"<x>{{7*7}}%"
DEBUG_PAGES = [
    (r"Werkzeug Debugger|The debugger caught an exception", "Flask/Werkzeug debugger"),
    (r"You're seeing this error because you have <code>DEBUG = True</code>|DEBUG = True", "Django debug page"),
    (r"Whoops! There was an error|Illuminate\\\\", "Laravel debug page"),
    (r"Server Error in '/' Application|YSOD|Stack Trace:</b>", "ASP.NET error page"),
    (r"<title>Action Controller: Exception caught</title>", "Rails debug page"),
    (r"Error: [^\n<]{0,200}\n\s+at [\w.<>]+ \(/", "Node.js stack trace"),
]
STACK_TRACES = [
    (r"Traceback \(most recent call last\)", "Python traceback"),
    (r"(?m)^\s*at (java|javax|org\.springframework|com\.sun)\.[\w.$]+\(", "Java stack trace"),
    (r"(Fatal error|Warning|Parse error)</b>: .{0,200} on line <b>\d+</b>|PHP (Fatal error|Warning): .{0,200} on line \d+", "PHP error"),
    (r"System\.[A-Za-z.]+Exception:|   at System\.", ".NET exception"),
    (r"panic: .{0,100}\n\ngoroutine \d+", "Go panic"),
]
DB_ERRORS = [
    (r"You have an error in your SQL syntax|mysql_fetch|MySqlException", "MySQL"),
    (r"PG::SyntaxError|psycopg2\.errors|ERROR:\s+syntax error at or near", "PostgreSQL"),
    (r"ORA-\d{5}", "Oracle"), (r"SQLite3::|sqlite3\.OperationalError|SQLITE_ERROR", "SQLite"),
    (r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server", "SQL Server"),
]
SERIALIZED = [
    (re.compile(r"^rO0AB|^aced0005", re.I), "a Java serialized object"),
    (re.compile(r"^(O|a):\d+:[{\"]"), "a PHP serialized object"),
    (re.compile(r"^gASV|^gAN|^KGRw"), "a Python pickle"),
    (re.compile(r"^/wEP|^/wEy"), "a .NET serialized object"),
]
ADMINISH = re.compile(r"(?i)/(admin|internal|manage(ment)?|staff|superuser|backoffice|ops|debug|console)(/|$)")
DOC_PATHS = [("/swagger-ui.html", r"swagger-ui"), ("/swagger-ui/", r"swagger-ui"), ("/api-docs", r"\"(swagger|openapi)\""),
             ("/v2/api-docs", r"\"swagger\""), ("/v3/api-docs", r"\"openapi\""), ("/graphiql", r"graphiql"),
             ("/debug/pprof/", r"Types of profiles available|goroutine"), ("/debug/vars", r"\"memstats\""),
             ("/actuator", r"\"_links\"\s*:"), ("/elmah.axd", r"Error Log for"), ("/trace.axd", r"Application Trace")]


def _F(rule, title, sev, loc, why, fix, cwe, owasp, ev="", conf="high", prefix="web") -> Finding:
    return Finding(rule_id=f"{prefix}.{rule}", title=title, severity=sev, engine="builtin-owasp", location=loc, description=why,
                   fix=fix, cwe=[cwe], owasp=owasp if isinstance(owasp, list) else [owasp], evidence=str(ev)[:200],
                   confidence=conf, tags=["owasp"])


def with_param(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    q = [(k, value if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return urlunparse(p._replace(query=urlencode(q)))


def error_kind(text: str) -> tuple[str, str] | None:
    """('debug'|'trace'|'db', what) for a page that shows internals."""
    for pat, what in DEBUG_PAGES:
        if re.search(pat, text):
            return "debug", what
    for pat, what in STACK_TRACES:
        if re.search(pat, text):
            return "trace", what
    for pat, what in DB_ERRORS:
        if re.search(pat, text):
            return "db", what
    return None


def serialized_kind(value: str) -> str | None:
    v = unquote(value.strip().strip('"'))
    for pat, what in SERIALIZED:
        if pat.search(v):
            return what
    try:
        raw = base64.b64decode(v + "=" * (-len(v) % 4), validate=False)[:8]
    except (ValueError, TypeError):
        return None
    if raw.startswith(b"\xac\xed\x00\x05"):
        return "a Java serialized object"
    if raw[:1] == b"\x80" and raw[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05"):
        return "a Python pickle"
    return None


class BuiltinOwasp(Engine):
    name = "builtin-owasp"
    kinds = ("url",)
    builtin = True
    min_level = Level.SAFE
    weight = 2
    description = ("OWASP gap checks: error handling and debug pages, open redirects, user enumeration, serialized cookies, "
                   "admin endpoints for normal users, old API versions and public API docs")

    def run(self, ctx: ScanContext) -> list[Finding]:
        t = ctx.target
        hosts = ctx.allowed_hosts or {t.host}
        self.anon = SafeHttp(hosts, rate=ctx.rate, max_requests=int(ctx.options.get("owasp_budget", 150)))
        self.sessions = ctx.options.get("auth_sessions") or []
        self.notes = ctx.options.setdefault("engine_notes", [])
        self.base = f"{urlparse(t.url).scheme}://{urlparse(t.url).netloc}"
        host = (urlparse(t.url).hostname or "").lower()
        pages: dict[str, tuple[int, str, dict]] = crawl(self.anon, [t.url], host, [], int(ctx.options.get("max_pages", 25)))
        clients = [("anonymous", self.anon)]
        for s in self.sessions[:1]:
            c = s.http.clone()
            c.max_requests = 120
            excl = s.profile.exclude + ([s.profile.logout_url] if s.profile.logout_url else [])
            more = crawl(c, [t.url, s.profile.check_url or t.url], host, excl, int(ctx.options.get("max_pages", 25)))
            for u, v in more.items():
                pages.setdefault(u, v)
            clients.append((s.profile.name, c))
        out: list[Finding] = []
        out += self.error_handling(pages, clients)
        out += self.open_redirects(pages, clients)
        out += self.serialized_cookies(clients)
        out += self.url_params(pages)
        out += self.user_enumeration(hosts, ctx)
        spec = self._spec(ctx)
        out += self.api_inventory(spec, ctx)
        out += self.admin_functions(spec, pages)
        return out

    # ------------------------------------------------------------ A10 / API8
    def error_handling(self, pages, clients) -> list[Finding]:
        out, seen = [], set()

        def report(url, kind, what, status, text):
            if (kind, what) in seen:
                return
            seen.add((kind, what))
            if kind == "debug":
                out.append(_F("debug-page", f"{what} is shown to visitors", Severity.HIGH, url,
                              "The framework's debug mode is on in this environment. Debug pages show code, settings and sometimes "
                              "secrets, and some (like the Werkzeug console) let anyone run code on the server.",
                              "Turn debug mode off outside development and show a plain error page instead.", "CWE-489", [A02, A10],
                              ev=f"HTTP {status}"))
            elif kind == "trace":
                out.append(_F("error-details", f"Errors show a {what}", Severity.MEDIUM, url,
                              "Unexpected input makes the app print internal details (file paths, code, library versions). "
                              "Attackers use them to plan the next step, and the crash itself means the input isn't handled.",
                              "Catch errors centrally, log the details on the server, and show users a generic message.",
                              "CWE-209", A10, ev=f"HTTP {status}"))
            else:
                out.append(_F("db-error", f"Odd input causes a {what} database error", Severity.HIGH, url,
                              "A quote in the input reached the database query and broke it. That usually means the value is "
                              "pasted into SQL without parameters, which is SQL injection; the error text also leaks internals.",
                              "Use parameterized queries (or the ORM's) for every value, and show a generic error page.",
                              "CWE-89", ["A05:2025 Injection", A10], ev=f"HTTP {status}", conf="medium"))

        for url, (status, body, _) in pages.items():          # pages the crawl already read
            k = error_kind(body[:200_000])
            if k:
                report(url, k[0], k[1], status, body)
        targets = [u for u in pages if urlparse(u).query and not RISKY.search(u)][:8]
        targets.append(self.base + "/" + secrets.token_hex(4) + "%ff%fe%")
        for url in targets:
            variants = [url] if "%ff" in url else [with_param(url, k, ODD_INPUT) for k, _ in parse_qsl(urlparse(url).query)][:3]
            for v in variants:
                for _, c in clients:
                    try:
                        r = c.get(v, follow=2)
                    except Exception:  # noqa: BLE001
                        continue
                    k = error_kind(r.text[:200_000])
                    if k:
                        report(v.split("?")[0] + ("?" + urlparse(v).query[:80] if urlparse(v).query else ""), k[0], k[1], r.status, r.text)
                    if c is not self.anon:
                        break
        return out

    # ------------------------------------------------------------ A01: open redirect
    def open_redirects(self, pages, clients) -> list[Finding]:
        out = []
        cands = []
        for u in pages:
            for k, _ in parse_qsl(urlparse(u).query):
                if REDIRECT_PARAMS.match(k) and not RISKY.search(u):
                    cands.append((u, k))
        for u, k in cands[:6]:
            for value in (f"https://{CANARY_HOST}/x", f"//{CANARY_HOST}/x"):
                probe = with_param(u, k, value)
                for who, c in clients:
                    try:
                        r = c.request(probe, follow=0)
                    except Exception:  # noqa: BLE001
                        continue
                    loc = r.header("location") or ""
                    meta = re.search(r"(?i)http-equiv=[\"']?refresh[^>]*url=([^\"'>]+)", r.text[:20000])
                    dest = loc or (meta.group(1) if meta else "")
                    if (urlparse(urljoin(probe, dest)).hostname or "") == CANARY_HOST:
                        out.append(_F("open-redirect", f"Open redirect through the '{k}' parameter", Severity.MEDIUM, u.split("?")[0],
                                      "The site sends visitors to any address put in this parameter. Attackers use links on your "
                                      "trusted domain to send people to phishing pages, and it can leak login tokens to them.",
                                      "Only redirect to paths on your own site (or an allow-list of hosts); reject full URLs.",
                                      "CWE-601", A01, ev=f"{k}={value} -> Location: {dest[:80]}"))
                        return out
                    if c is not self.anon:
                        break
        return out

    # ------------------------------------------------------------ A08: serialized cookies
    def serialized_cookies(self, clients) -> list[Finding]:
        out, seen = [], set()
        for who, c in clients:
            for raw in c.set_cookie_log:
                name, _, value = raw.split(";", 1)[0].partition("=")
                what = serialized_kind(value) if len(value) > 8 else None
                if what and name.strip() not in seen:
                    seen.add(name.strip())
                    out.append(_F("serialized-cookie", f"Cookie {name.strip()} holds {what}", Severity.MEDIUM, self.base,
                                  "The browser sends this object back and the server turns it into objects again. If the server "
                                  "doesn't check a signature first, a changed cookie can run code on it (insecure deserialization).",
                                  "Store a session id or a signed token (JWT, signed JSON) instead, or sign and verify the cookie "
                                  "before reading it.", "CWE-502", A08, ev=f"{name.strip()}={value[:24]}…", conf="medium"))
        return out

    # ------------------------------------------------------------ A01 / API7 review list
    def url_params(self, pages) -> list[Finding]:
        names = sorted({k for u in pages for k, v in parse_qsl(urlparse(u).query)
                        if URL_PARAMS.match(k) and not REDIRECT_PARAMS.match(k)})
        if not names:
            return []
        return [_F("ssrf-candidates", "Parameters that take web addresses (review for server-side request forgery)", Severity.INFO,
                   self.base, "If the server fetches the address in these parameters, attackers can make it reach internal "
                   "services or cloud metadata. secagent doesn't send such requests on its own; ZAP and Nuclei at 'active' do.",
                   "Fetch only allow-listed hosts, block private and link-local addresses after DNS resolution, and turn off redirects.",
                   "CWE-918", A01, ev=", ".join(names[:8]), conf="low")]

    # ------------------------------------------------------------ A07 / API2: user enumeration
    def user_enumeration(self, hosts, ctx) -> list[Finding]:
        prof = next((s.profile for s in self.sessions if s.profile.type in ("form", "json") and s.profile.login_url), None)
        if not prof:
            return []

        def attempt(user):
            h = SafeHttp(hosts | {prof.host}, rate=ctx.rate, max_requests=4)
            data = {prof.username_field: user, prof.password_field: "Wrong-" + secrets.token_hex(6), **prof.extra_fields}
            if prof.type == "json":
                r = h.post(prof.login_url, json_body=data)
            else:
                page = h.get(prof.login_url)
                form = next((f for f in parse_forms(page.text) if any(i["type"] == "password" for i in f["inputs"])), None)
                if not form:
                    return None
                fields = {i["name"]: i["value"] for i in form["inputs"] if i["type"] not in ("submit", "button", "checkbox", "password")}
                r = h.post(urljoin(page.url, form["action"] or page.url), data={**fields, **data})
            text = re.sub(r"(?i)(csrf|token|nonce)[^<>\"']{0,80}", "", r.text)
            text = text.replace(user, "USER")
            return r.status, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text)).strip()[:400]

        try:
            real = attempt(prof.username or "")
            fake1 = attempt(f"nobody-{secrets.token_hex(4)}@secagent-check.invalid")
            fake2 = attempt(f"nobody-{secrets.token_hex(4)}@secagent-check.invalid")
        except Exception as e:  # noqa: BLE001
            self.notes.append(f"The user-enumeration check couldn't log in to compare answers: {e}")
            return []
        if not (real and fake1 and fake2) or fake1 != fake2 or real == fake1:
            return []
        return [_F("user-enumeration", "Login tells real accounts apart from unknown ones", Severity.MEDIUM, prof.login_url,
                   "A wrong password for a real account gets a different answer than an address that has no account. Attackers "
                   "use this to build a list of valid users, then guess passwords or phish only those.",
                   "Answer every failed login the same way (same message, status and timing), for example 'Email or password is wrong'.",
                   "CWE-204", [A07, "API2:2023 Broken Authentication"],
                   ev=f"real account: HTTP {real[0]} '{real[1][:60]}' / unknown: HTTP {fake1[0]} '{fake1[1][:60]}'", prefix="api")]

    # ------------------------------------------------------------ API9: inventory
    def _spec(self, ctx):
        src = ctx.options.get("api_spec")
        if not src:
            return None
        from .builtin_api import load_spec
        try:
            return load_spec(src, self.anon)
        except Exception:  # noqa: BLE001
            return None

    def api_inventory(self, spec, ctx) -> list[Finding]:
        out = []
        for path, sig in DOC_PATHS:
            try:
                r = self.anon.get(self.base + path, follow=1)
            except Exception:  # noqa: BLE001
                continue
            if r.status == 200 and re.search(sig, r.text[:50_000], re.I):
                debug = path.startswith(("/debug", "/actuator", "/elmah", "/trace"))
                out.append(_F("debug-endpoint" if debug else "docs-exposed",
                              f"{'Debug endpoint' if debug else 'API documentation'} {path} is public",
                              Severity.MEDIUM if debug else Severity.LOW, self.base + path,
                              "It shows internals (memory, settings, errors) to anyone." if debug else
                              "Public API docs list every endpoint, including ones the app's screens never use.",
                              "Remove it from production or put it behind a login." if debug else
                              "Publish docs only where they're meant to be public; hide internal endpoints.",
                              "CWE-215" if debug else "CWE-1059", "API9:2023 Improper Inventory Management", prefix="api"))
        if not spec:
            return out
        from .builtin_api import base_urls, operations
        bases = [b for b in base_urls(spec, ctx.target.url) if (urlparse(b).hostname or "").lower() in self.anon.allowed]
        if not bases:
            return out
        base = bases[0].rstrip("/")
        documented = {p for p, *_ in operations(spec)}
        tried = 0
        for path, method, op, params in operations(spec):
            m = re.search(r"/v(\d+)(/|$)", path)
            if method != "get" or not m or int(m.group(1)) < 2 or "{" in path or tried >= 6:
                continue
            for older in range(int(m.group(1)) - 1, 0, -1):
                old = path[:m.start()] + f"/v{older}" + path[m.end() - len(m.group(2)):]
                if old in documented:
                    continue
                tried += 1
                clients = [self.anon] + [s.http.clone() for s in self.sessions[:1]]
                for c in clients:
                    try:
                        r = c.get(base + old, follow=1)
                    except Exception:  # noqa: BLE001
                        continue
                    if r.status == 200 and "json" in (r.header("content-type") or ""):
                        out.append(_F("old-version", f"Old API version still answers ({old})", Severity.MEDIUM, base + old,
                                      f"The spec documents {path}, but {old} answers too. Old versions often miss fixes and checks "
                                      "the current one has, and nobody watches them.",
                                      "Retire old versions (return 410 Gone) or keep them patched and listed in your inventory.",
                                      "CWE-1059", "API9:2023 Improper Inventory Management", prefix="api"))
                        return out
                    if c is not self.anon:
                        break
        return out

    # ------------------------------------------------------------ API5: admin functions for normal users
    def admin_functions(self, spec, pages) -> list[Finding]:
        if not self.sessions:
            return []
        s = self.sessions[0]
        c = s.http.clone()
        c.max_requests = 30
        cands = []
        if spec:
            from .builtin_api import base_urls, operations
            base = next((b.rstrip("/") for b in base_urls(spec, self.base) if (urlparse(b).hostname or "").lower() in self.anon.allowed), None)
            if base:
                for path, method, op, params in operations(spec):
                    if method == "get" and "{" not in path and ADMINISH.search(path):
                        cands.append(base + path)
        cands += [u for u in pages if ADMINISH.search(urlparse(u).path) and not RISKY.search(u)]
        out = []
        for url in list(dict.fromkeys(cands))[:10]:
            try:
                r = c.get(url, follow=0)
                anon = self.anon.get(url, follow=0)
            except Exception:  # noqa: BLE001
                continue
            body = r.text.strip()
            if r.status == 200 and body and body not in ("{}", "[]", "null") and not re.search(r"(?i)forbidden|not allowed|access denied", body[:500]):
                anon_open = anon.status == 200 and anon.text.strip() == body
                out.append(_F("bfla", f"Test login '{s.profile.name}' can open admin endpoint {urlparse(url).path}", Severity.HIGH, url,
                              ("Anyone, even without logging in, gets the same answer. " if anon_open else "")
                              + f"The test account '{s.profile.name}' isn't meant to be an admin, but this admin endpoint answered "
                              "with data. Normal users can reach admin functions (broken function level authorization).",
                              "Check the caller's role on the server for every admin route, not only in the menu.", "CWE-285",
                              [A01, "API5:2023 Broken Function Level Authorization"], ev=body[:120], conf="medium", prefix="api"))
        if out:
            self.notes.append("Admin-endpoint findings assume the first test login is a normal user. If it is an admin, ignore them.")
        return out
