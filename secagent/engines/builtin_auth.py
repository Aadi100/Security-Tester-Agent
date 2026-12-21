"""Logged-in checks: session handling, access control between users, CSRF and token hygiene.

Runs only at level 'safe' or higher with auth profiles. Every request after login is a GET to pages the
crawler found on the scoped host, skipping anything that looks like it changes data (logout, delete, ...).
"""
from __future__ import annotations

import datetime as dt
import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urldefrag, urlparse

from ..auth import AuthError, Session, decode_jwt, login, parse_forms
from ..models import Finding, Level, Severity
from ..net import SafeHttp
from .base import Engine, ScanContext

A01, A04, A07 = "A01:2025 Broken Access Control", "A04:2025 Cryptographic Failures", "A07:2025 Authentication Failures"
RISKY = re.compile(r"(?i)(log-?out|sign-?out|delete|remove|destroy|drop|cancel|unsubscribe|deactivate|disable|reset|revoke|"
                   r"/pay|checkout|purchase|transfer|approve|reject|archive|/admin/.*(edit|update)|\?.*(action|do)=)")
CSRF_NAMES = re.compile(r"(?i)(csrf|xsrf|authenticity_token|__requestverificationtoken|_token|nonce|anti.?forgery)")
SESSIONISH = re.compile(r"(?i)(sess|sid|auth|token|jwt|login|remember|connect\.sid|phpsessid|jsessionid|asp\.net)")
SENSITIVE_CLAIMS = re.compile(r"(?i)^(password|passwd|pwd|secret|ssn|credit_?card|card_?number|cvv|private_?key)$")


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])


def crawl(http: SafeHttp, start: list[str], host: str, exclude: list[str], max_pages: int) -> dict[str, tuple[int, str, dict]]:
    """Breadth-first GET crawl of one host. Returns {url: (status, body, headers)}."""
    seen: dict[str, tuple[int, str, dict]] = {}
    queue = deque(dict.fromkeys(u for u in start if u))
    queued = set(queue)
    while queue and len(seen) < max_pages:
        url = queue.popleft()
        try:
            r = http.get(url, follow=3)
        except Exception:
            continue
        seen[url] = (r.status, r.text, r.headers)
        if "html" not in (r.header("content-type") or "html").lower():
            continue
        p = _Links()
        try:
            p.feed(r.text[:400_000])
        except Exception:
            pass
        for href in p.links:
            nxt, _ = urldefrag(urljoin(r.url, href))
            pu = urlparse(nxt)
            if pu.scheme not in ("http", "https") or (pu.hostname or "").lower() != host:
                continue
            if RISKY.search(nxt) or any(x and x in pu.path for x in exclude):
                continue
            if re.search(r"\.(png|jpe?g|gif|svg|ico|css|js|woff2?|ttf|pdf|zip|mp4|webp)$", pu.path, re.I):
                continue
            if nxt not in queued:
                queued.add(nxt)
                queue.append(nxt)
    return seen


def cookie_flag_findings(sess: Session, https: bool, engine: str, loc: str) -> list[Finding]:
    out = []
    for raw in sess.login_set_cookies:
        name = raw.split("=", 1)[0].strip()
        if not SESSIONISH.search(name):
            continue
        low = raw.lower()
        missing = [x for x, ok in (("Secure", not https or "secure" in low), ("HttpOnly", "httponly" in low),
                                   ("SameSite", "samesite" in low)) if not ok]
        if "samesite=none" in low and "Secure" not in missing and not https:
            missing.append("Secure (required with SameSite=None)")
        if missing:
            out.append(Finding("auth.session-cookie-flags", f"Login cookie '{name}' is missing {', '.join(missing)}",
                               Severity.MEDIUM if "HttpOnly" in missing or "Secure" in missing else Severity.LOW, engine, loc,
                               "The cookie that keeps users logged in can be stolen by injected scripts, sent over plain HTTP, "
                               "or attached to requests from other sites.",
                               fix=f"Set the session cookie with {'; '.join(m.split()[0] for m in missing)} (SameSite=Lax is a good default).",
                               cwe=["CWE-1004" if "HttpOnly" in missing else "CWE-614"], owasp=[A07], evidence=name, confidence="high",
                               tags=["auth"]))
    return out


def fixation_findings(sess: Session, engine: str, loc: str) -> list[Finding]:
    out = []
    for name, before in sess.pre_login_cookies.items():
        if SESSIONISH.search(name) and sess.http.cookies.get(name) == before:
            out.append(Finding("auth.session-fixation", f"Session ID '{name}' is not changed at login (session fixation)",
                               Severity.HIGH, engine, loc,
                               "The same session ID is used before and after login, so an attacker who plants an ID in a "
                               "victim's browser is logged in as the victim once they sign in.",
                               fix="Issue a brand-new session ID right after a successful login (e.g. session.regenerate(), "
                                   "request.session.cycle_key(), session_regenerate_id(true)).",
                               cwe=["CWE-384"], owasp=[A07], evidence=name, confidence="high", tags=["auth"]))
    return out


def jwt_findings(token: str, engine: str, loc: str, where: str) -> list[Finding]:
    dec = decode_jwt(token)
    if not dec:
        return []
    hdr, claims = dec
    out = []

    def F(rule, title, sev, why, fix, cwe):
        out.append(Finding(f"auth.jwt-{rule}", title, sev, engine, loc, why, fix=fix, cwe=[cwe], owasp=[A07 if cwe != "CWE-312" else A04],
                           evidence=f"{where}: alg={hdr.get('alg')}", confidence="high", tags=["auth", "jwt"]))
    if str(hdr.get("alg", "")).lower() == "none":
        F("alg-none", "Session token is an unsigned JWT (alg=none)", Severity.CRITICAL,
          "Anyone can write their own token and become any user.", "Sign tokens (RS256/ES256/HS256 with a strong key) and reject alg=none.", "CWE-347")
    if "exp" not in claims:
        F("no-expiry", "Session token never expires", Severity.MEDIUM,
          "A stolen token works forever.", "Add an exp claim (minutes to hours) and refresh tokens for longer sessions.", "CWE-613")
    elif isinstance(claims.get("exp"), (int, float)):
        start = claims.get("iat") or dt.datetime.now(dt.timezone.utc).timestamp()
        days = (claims["exp"] - start) / 86400
        if days > 7:
            F("long-lived", f"Session token lives {int(days)} days", Severity.LOW,
              "Long-lived tokens give a thief a long window.", "Shorten the lifetime and use refresh tokens.", "CWE-613")
    leaked = sorted(k for k in claims if SENSITIVE_CLAIMS.match(str(k)))
    if leaked:
        F("sensitive-claims", f"Token contains sensitive data ({', '.join(leaked)})", Severity.HIGH,
          "JWT payloads are only base64-encoded; anyone holding the token can read them.", "Keep only IDs and roles in the token.", "CWE-312")
    return out


def _contains(body: str, marker: str | None) -> bool:
    return bool(marker) and marker.lower() in body.lower()


def _bounced_to_login(final_url: str, login_url: str | None) -> bool:
    return bool(login_url) and urlparse(final_url).path.rstrip("/") == urlparse(login_url).path.rstrip("/")


class BuiltinAuth(Engine):
    name = "builtin-auth"
    kinds = ("url",)
    min_level = Level.SAFE
    builtin = True
    weight = 2
    description = "Logged-in checks: session cookies, fixation, JWTs, CSRF, cache, logout, pages open without login, user-to-user access (IDOR)"

    def configured(self, ctx):
        return bool(ctx.options.get("auth_profiles"))

    def run(self, ctx: ScanContext) -> list[Finding]:
        profiles = ctx.options.get("auth_profiles") or []
        sessions: list[Session] = ctx.options.get("auth_sessions") or []
        if not profiles:
            from .base import EngineSkipped
            raise EngineSkipped("no auth profiles (add secagent-auth.toml to scan logged-in pages)")
        if not sessions:
            sessions = [login(p, ctx.allowed_hosts, ctx.rate) for p in profiles]
        out: list[Finding] = []
        target = ctx.target
        https = (target.url or "").startswith("https://")
        max_pages = int(ctx.options.get("auth_max_pages", 40))
        pages: dict[str, dict] = {}
        for s in sessions:
            p = s.profile
            loc = p.login_url or p.check_url or target.url
            out += cookie_flag_findings(s, https, self.name, loc)
            out += fixation_findings(s, self.name, loc)
            if s.token:
                out += jwt_findings(s.token, self.name, loc, "bearer token")
            for name, val in s.http.cookies.items():
                out += jwt_findings(val, self.name, loc, f"cookie {name}")
            start = [target.url, p.check_url]
            pages[p.name] = crawl(s.http.clone(), start, p.host, p.exclude + ([p.logout_url] if p.logout_url else []), max_pages)
            ctx.log(f"  [builtin-auth] {p.name}: crawled {len(pages[p.name])} logged-in page(s)")

        out += self._page_checks(sessions, pages, ctx)
        out += self._access_control(sessions, pages, ctx)
        for s in sessions:
            if s.profile.logout_url:
                out += self._logout_check(s.profile, ctx)
        return out

    def _page_checks(self, sessions, pages, ctx) -> list[Finding]:
        out = []
        s0 = sessions[0]
        samesite_ok = any(re.search(r"samesite=(lax|strict)", c, re.I) for c in s0.login_set_cookies) or bool(s0.token)
        no_store, csrf_seen = [], set()
        for url, (status, body, headers) in pages[s0.profile.name].items():
            if status != 200:
                continue
            private = _contains(body, s0.profile.identity) or _contains(body, s0.profile.success_text)
            cc = ",".join(headers.get("cache-control", [])).lower()
            if private and "no-store" not in cc and "private" not in cc:
                no_store.append(url)
            for form in parse_forms(body):
                if form["method"] != "post":
                    continue
                action = urljoin(url, form["action"] or url)
                if action in csrf_seen:
                    continue
                if not any(CSRF_NAMES.search(i["name"]) for i in form["inputs"]) and not samesite_ok:
                    csrf_seen.add(action)
                    out.append(Finding("auth.csrf-missing", "Form has no CSRF protection", Severity.MEDIUM, self.name, action,
                                       "Another website can make a logged-in user's browser submit this form without them knowing.",
                                       fix="Add a per-session anti-CSRF token to the form and check it on the server, and set the session "
                                           "cookie to SameSite=Lax.", cwe=["CWE-352"], owasp=[A01], evidence=f"form on {url}",
                                       confidence="medium", tags=["auth"]))
        if no_store:
            out.append(Finding("auth.cacheable-private-pages", f"{len(no_store)} logged-in page(s) can be cached", Severity.LOW, self.name,
                               no_store[0], "Personal pages without Cache-Control: no-store can be kept by browsers, proxies or "
                               "CDNs and shown to the next person.", fix="Send Cache-Control: no-store on authenticated responses.",
                               cwe=["CWE-525"], owasp=[A04], evidence=", ".join(no_store[:3]), confidence="high", tags=["auth"]))
        return out

    def _access_control(self, sessions, pages, ctx) -> list[Finding]:
        out = []
        anon = SafeHttp(ctx.allowed_hosts | {s.profile.host for s in sessions}, rate=ctx.rate, max_requests=200)
        for s in sessions:
            p = s.profile
            owned = [u for u, (st, body, _) in pages[p.name].items()
                     if st == 200 and (_contains(body, p.identity) or _contains(body, p.success_text))]
            for url in owned[:40]:
                try:
                    r = anon.get(url, follow=3)
                except Exception:
                    continue
                if r.status == 200 and not _bounced_to_login(r.url, p.login_url) and \
                        (_contains(r.text, p.identity) or _contains(r.text, p.success_text)):
                    out.append(Finding("auth.no-login-required", "Logged-in page opens without logging in", Severity.HIGH, self.name, url,
                                       f"This page shows {p.name}'s logged-in content to a visitor who never signed in.",
                                       fix="Require an authenticated session on this route (server-side), not just a hidden link.",
                                       cwe=["CWE-306"], owasp=[A01], evidence="anonymous request returned the user's content",
                                       confidence="high", tags=["auth", "access-control"]))
            for other in sessions:
                if other is s or not p.identity:
                    continue
                for url in owned[:40]:
                    if not _contains(pages[p.name][url][1], p.identity):
                        continue
                    try:
                        r = other.http.clone().get(url, follow=3)
                    except Exception:
                        continue
                    if r.status == 200 and not _bounced_to_login(r.url, other.profile.login_url) and _contains(r.text, p.identity):
                        shared = _contains(r.text, other.profile.identity)   # e.g. a team page listing both users
                        out.append(Finding("auth.idor", f"{other.profile.name} can see {p.name}'s data (broken object-level access)",
                                           Severity.HIGH, self.name, url,
                                           f"While logged in as {other.profile.name}, this URL returns a page belonging to {p.name}. "
                                           "Changing an ID in the URL is enough to read other users' data (IDOR / BOLA, OWASP A01).",
                                           fix="On every request, check that the object belongs to the logged-in user (or that their role "
                                               "allows it) before returning it; don't rely on IDs being hard to guess.",
                                           cwe=["CWE-639"], owasp=[A01], evidence=f"{p.name}'s identifier shown to {other.profile.name}",
                                           confidence="medium" if shared else "high", tags=["auth", "access-control"]))
        return out

    def _logout_check(self, p, ctx) -> list[Finding]:
        """Log in with a fresh session (so other engines keep theirs), log out, then reuse the old cookies."""
        try:
            s = login(p, ctx.allowed_hosts, ctx.rate)
        except AuthError:
            return []
        saved_cookies, saved_headers = dict(s.http.cookies), dict(s.http.headers)
        try:
            if p.logout_method.upper() == "POST":
                s.http.post(p.logout_url, data={})
            else:
                s.http.get(p.logout_url)
        except Exception:
            return []
        replay = SafeHttp(s.http.allowed, rate=ctx.rate, cookies=saved_cookies, headers=saved_headers)
        from ..auth import logged_in
        try:
            still = logged_in(replay, p) and bool(p.success_text)
        except Exception:
            return []
        if still and not s.token:
            return [Finding("auth.logout-not-invalidated", "Session still works after logout", Severity.MEDIUM, self.name, p.logout_url,
                            "Logging out only removes the cookie from the browser; the server keeps the session alive, so a copied "
                            "cookie keeps working.", fix="Destroy the session on the server at logout (and expire it after inactivity).",
                            cwe=["CWE-613"], owasp=[A07], confidence="high", tags=["auth"])]
        return []
