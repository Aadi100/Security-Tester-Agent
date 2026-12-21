"""Built-in web checks. Passive by default; a few non-destructive probes at the 'safe' level.

Nothing here sends attack payloads. Passive checks fetch only the page the operator gave plus
robots.txt and security.txt, do one TLS handshake and read public DNS records.
"""
from __future__ import annotations

import re
import secrets
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from ..models import Finding, Level, Severity
from ..net import HostNotAllowed, SafeHttp, tls_probe
from ..models import redact


def mask_values(text: str) -> str:
    """Exposed config files hold real secrets: show which keys leaked, not their values."""
    def one(m):
        v = m.group(3)
        return f"{m.group(1)}{m.group(2)}{v[:2]}{'*' * min(8, max(3, len(v) - 2))}" if v.strip() else m.group(0)
    return redact(re.sub(r"(?m)^(\s*[\w.\-\[\]\"']+\s*)([=:]\s*)(\S.*)$", one, text))
from .base import Engine, ScanContext

A01, A02, A03, A04, A07 = ("A01:2025 Broken Access Control", "A02:2025 Security Misconfiguration",
                           "A03:2025 Software Supply Chain Failures", "A04:2025 Cryptographic Failures",
                           "A07:2025 Authentication Failures")


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts: list[dict] = []
        self.links: list[dict] = []
        self.iframes: list[str] = []
        self.forms: list[dict] = []
        self.password_inputs = 0
        self.imgs: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append(a)
        elif tag == "link" and a.get("href"):
            self.links.append(a)
        elif tag == "iframe" and a.get("src"):
            self.iframes.append(a["src"])
        elif tag == "img" and a.get("src"):
            self.imgs.append(a["src"])
        elif tag == "form":
            self.forms.append(a)
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_inputs += 1


# (library, regex capturing version from a URL or banner, first safe version, CVE, note)
VULN_LIBS = [
    ("jquery", r"jquery[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js", "3.5.0", "CVE-2020-11022", "XSS in htmlPrefilter"),
    ("jquery", r"/jquery@(\d+\.\d+\.\d+)", "3.5.0", "CVE-2020-11022", "XSS in htmlPrefilter"),
    ("jquery", r"ajax/libs/jquery/(\d+\.\d+\.\d+)/", "3.5.0", "CVE-2020-11022", "XSS in htmlPrefilter"),
    ("bootstrap", r"bootstrap[@/-](\d+\.\d+\.\d+)", "4.3.1", "CVE-2019-8331", "XSS in tooltip/popover"),
    ("angularjs", r"angular(?:js)?[@/.-]?(1\.\d+\.\d+)(?:/|\.min\.js|\.js)", "99.0.0", "EOL",
     "AngularJS 1.x reached end of life in 2022 and gets no security fixes"),
    ("lodash", r"lodash[@/.-](\d+\.\d+\.\d+)", "4.17.21", "CVE-2021-23337", "command injection in template"),
    ("moment", r"moment[@/.-](\d+\.\d+\.\d+)", "2.29.4", "CVE-2022-31129", "ReDoS in RFC2822 parsing"),
    ("handlebars", r"handlebars[@/.-](\d+\.\d+\.\d+)", "4.7.7", "CVE-2021-23369", "remote code execution in templates"),
    ("dompurify", r"dompurify[@/.-](\d+\.\d+\.\d+)", "3.1.3", "CVE-2024-45801", "sanitizer bypass"),
]

EXPOSURE_PATHS = [
    # path, signature regex the body must match, severity, title, cwe
    ("/.git/HEAD", r"^ref: refs/|^[0-9a-f]{40}\s*$", Severity.HIGH, "Git repository is downloadable", "CWE-527"),
    ("/.git/config", r"\[core\]", Severity.HIGH, "Git config is downloadable", "CWE-527"),
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}=", Severity.CRITICAL, ".env file with configuration is public", "CWE-538"),
    ("/.svn/entries", r"^\d+\s*$|svn", Severity.MEDIUM, "Subversion metadata is public", "CWE-527"),
    ("/.DS_Store", r"Bud1", Severity.LOW, ".DS_Store file lists folder contents", "CWE-538"),
    ("/server-status", r"Apache Server Status", Severity.MEDIUM, "Apache server-status page is public", "CWE-200"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", Severity.MEDIUM, "phpinfo() page is public", "CWE-200"),
    ("/actuator/env", r"\"(activeProfiles|propertySources)\"", Severity.HIGH, "Spring Boot actuator /env is public", "CWE-215"),
    ("/actuator/heapdump", r"JAVA PROFILE", Severity.CRITICAL, "Spring Boot heap dump is downloadable", "CWE-215"),
    ("/docker-compose.yml", r"(?m)^services:", Severity.MEDIUM, "docker-compose.yml is public", "CWE-538"),
    ("/.aws/credentials", r"aws_access_key_id", Severity.CRITICAL, "AWS credentials file is public", "CWE-522"),
    ("/.htpasswd", r"^[^:\s]+:\$(apr1|2y|2a)\$", Severity.HIGH, ".htpasswd file is public", "CWE-522"),
    ("/wp-config.php.bak", r"DB_PASSWORD", Severity.CRITICAL, "WordPress config backup is public", "CWE-530"),
    ("/config.json", r"\"(password|secret|apiKey|api_key)\"\s*:", Severity.HIGH, "config.json with secrets is public", "CWE-538"),
    ("/.npmrc", r"_authToken", Severity.HIGH, ".npmrc with an auth token is public", "CWE-522"),
]


def _ver(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


class BuiltinWeb(Engine):
    name = "builtin-web"
    kinds = ("url",)
    builtin = True
    weight = 1
    description = "TLS, security headers, cookies, CORS, mixed content, outdated JS libraries, DNS email security; exposed-file probes at 'safe'"

    def run(self, ctx: ScanContext) -> list[Finding]:
        t = ctx.target
        http = SafeHttp(ctx.allowed_hosts or {t.host}, rate=ctx.rate, max_requests=40 if ctx.level >= Level.SAFE else 8)
        out: list[Finding] = []
        add = out.append

        def F(rule, title, sev, loc, desc, fix, cwe=None, owasp=None, ev="", conf="high", refs=None):
            add(Finding(rule_id=f"web.{rule}", title=title, severity=sev, engine=self.name, location=loc,
                        description=desc, fix=fix, cwe=[cwe] if cwe else [], owasp=[owasp] if owasp else [],
                        evidence=ev, confidence=conf, references=refs or []))

        url = t.url
        try:
            resp = http.get(url)
        except HostNotAllowed as e:
            raise RuntimeError(f"host {e} is outside the allowed scope")
        page_url = resp.url
        if resp.redirect_chain and (urlparse(resp.redirect_chain[-1]).hostname or "") not in http.allowed:
            F("redirect-out-of-scope", "Site redirects to another host", Severity.INFO, url,
              f"The page redirects to {resp.redirect_chain[-1]}, which is outside the scan scope, so it was not followed.",
              "Add that host to the scan if you own it.", conf="high")

        is_https = page_url.startswith("https://")

        # ---- transport ----
        if not is_https:
            F("no-https", "Site is served over plain HTTP", Severity.HIGH, page_url,
              "Traffic can be read and changed by anyone on the network path.",
              "Serve the site only over HTTPS and redirect all HTTP requests to HTTPS.", "CWE-319", A04)
        elif t.host:
            port = urlparse(page_url).port or 443
            tls = tls_probe(t.host, port)
            if tls.verify_error:
                F("tls-cert-invalid", "TLS certificate is not trusted", Severity.HIGH, f"https://{t.host}",
                  "Browsers will warn visitors and attackers can impersonate the site.",
                  "Install a valid certificate for this hostname from a trusted CA (Let's Encrypt is free).",
                  "CWE-295", A04, ev=tls.verify_error)
            if tls.days_left is not None and tls.days_left < 30:
                sev = Severity.HIGH if tls.days_left < 7 else Severity.MEDIUM
                F("tls-cert-expiring", f"TLS certificate expires in {tls.days_left} days", sev, f"https://{t.host}",
                  "When it expires visitors get a security error.", "Renew it, and automate renewal.", "CWE-298", A04,
                  ev=str(tls.cert_not_after))
            if tls.version in ("TLSv1", "TLSv1.1"):
                F("tls-old-negotiated", f"Server negotiated outdated {tls.version}", Severity.HIGH, f"https://{t.host}",
                  "TLS 1.0 and 1.1 are deprecated (RFC 8996).", "Allow only TLS 1.2 and 1.3.", "CWE-326", A04)
            for proto in tls.legacy_protocols:
                F(f"tls-legacy-{proto.lower()}", f"Server still accepts {proto}", Severity.MEDIUM, f"https://{t.host}",
                  f"{proto} is deprecated and has known weaknesses.", "Disable TLS 1.0 and 1.1 in the server or CDN settings.",
                  "CWE-326", A04)

        h = resp.header
        # ---- headers ----
        if is_https:
            hsts = h("strict-transport-security")
            if not hsts:
                F("hsts-missing", "Strict-Transport-Security header is missing", Severity.MEDIUM, page_url,
                  "Without HSTS a visitor's first request can be downgraded to HTTP.",
                  "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.", "CWE-319", A02)
            else:
                m = re.search(r"max-age=(\d+)", hsts)
                if not m or int(m.group(1)) < 15552000:
                    F("hsts-short", "HSTS max-age is shorter than 6 months", Severity.LOW, page_url,
                      "A short max-age leaves gaps when browsers forget the policy.", "Use max-age=31536000 or more.",
                      "CWE-319", A02, ev=hsts)

        csp = h("content-security-policy")
        ctype = (h("content-type") or "").lower()
        is_html = "html" in ctype or resp.text.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
        if is_html:
            if not csp:
                F("csp-missing", "Content-Security-Policy header is missing", Severity.MEDIUM, page_url,
                  "A CSP is the main browser-side defence that limits the damage of cross-site scripting.",
                  "Start with `Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'` "
                  "in report-only mode, then tighten.", "CWE-1021", A02)
            else:
                script_src = re.search(r"(?:script-src|default-src)\s+([^;]+)", csp)
                if script_src and "'unsafe-inline'" in script_src.group(1) and "nonce-" not in script_src.group(1) \
                        and "'strict-dynamic'" not in script_src.group(1):
                    F("csp-unsafe-inline", "CSP allows inline scripts", Severity.MEDIUM, page_url,
                      "'unsafe-inline' lets injected <script> tags run, which defeats most of the CSP's XSS protection.",
                      "Use nonces or hashes for inline scripts and remove 'unsafe-inline'.", "CWE-79", A02, ev=csp[:200])
                if script_src and "'unsafe-eval'" in script_src.group(1):
                    F("csp-unsafe-eval", "CSP allows eval()", Severity.LOW, page_url,
                      "'unsafe-eval' lets strings be run as code.", "Remove 'unsafe-eval' and refactor eval/new Function uses.",
                      "CWE-95", A02, ev=csp[:200])
                if script_src and re.search(r"(^|\s)(\*|https?:|data:)(\s|$)", script_src.group(1)):
                    F("csp-wildcard", "CSP lets scripts load from any site", Severity.MEDIUM, page_url,
                      "A wildcard or scheme-only source in script-src allows attacker-hosted scripts.",
                      "List exact origins instead of *, https: or data:.", "CWE-1021", A02, ev=csp[:200])
            if not (h("x-frame-options") or (csp and "frame-ancestors" in csp)):
                F("clickjacking", "Page can be framed by other sites (clickjacking)", Severity.MEDIUM, page_url,
                  "Another site can load this page invisibly and trick users into clicking.",
                  "Send `Content-Security-Policy: frame-ancestors 'self'` (or X-Frame-Options: DENY).", "CWE-1021", A02)
            if (h("x-content-type-options") or "").lower() != "nosniff":
                F("nosniff-missing", "X-Content-Type-Options: nosniff is missing", Severity.LOW, page_url,
                  "Browsers may guess content types and run uploaded files as scripts.", "Send `X-Content-Type-Options: nosniff`.",
                  "CWE-693", A02)
            if not h("referrer-policy"):
                F("referrer-policy-missing", "Referrer-Policy header is missing", Severity.INFO, page_url,
                  "Full URLs (which can hold tokens) may leak to other sites.", "Send `Referrer-Policy: strict-origin-when-cross-origin`.",
                  "CWE-200", A02, conf="medium")

        # ---- information disclosure ----
        for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            v = h(hdr)
            if v and re.search(r"\d", v):
                F(f"banner-{hdr}", f"{hdr} header reveals software version", Severity.LOW, page_url,
                  "Version numbers help attackers pick matching exploits.", f"Remove or genericise the {hdr} header.",
                  "CWE-200", A02, ev=f"{hdr}: {v}")
        if "<title>Index of /" in resp.text:
            F("dir-listing", "Directory listing is enabled", Severity.MEDIUM, page_url,
              "Anyone can browse every file in the folder.", "Turn off autoindex / directory browsing.", "CWE-548", A01)

        # ---- cookies ----
        for raw in resp.header_all("set-cookie"):
            name = raw.split("=", 1)[0].strip()
            low = raw.lower()
            sessionish = bool(re.search(r"sess|auth|token|jwt|sid|login|remember", name, re.I))
            missing = []
            if is_https and "; secure" not in low and not low.endswith("secure"):
                missing.append("Secure")
            if sessionish and "httponly" not in low:
                missing.append("HttpOnly")
            if "samesite" not in low:
                missing.append("SameSite")
            if missing:
                sev = Severity.MEDIUM if sessionish and ("HttpOnly" in missing or "Secure" in missing) else Severity.LOW
                F("cookie-flags", f"Cookie '{name}' is missing {', '.join(missing)}", sev, page_url,
                  "Session cookies without these flags can be stolen by scripts, sent over HTTP or used in CSRF.",
                  f"Set the cookie with {'; '.join(missing)} (SameSite=Lax is a good default).", "CWE-614", A07,
                  ev=raw.split(";")[0][:20] + "...")

        # ---- CORS (passive read) ----
        acao = h("access-control-allow-origin")
        if acao == "*" and (h("access-control-allow-credentials") or "").lower() == "true":
            F("cors-wildcard-credentials", "CORS allows any origin with credentials", Severity.HIGH, page_url,
              "Browsers block this combination, but it shows the CORS policy is not thought through.",
              "Return a specific allow-listed origin, never * with credentials.", "CWE-942", A01)

        # ---- page content ----
        if is_html:
            p = _PageParser()
            try:
                p.feed(resp.text[:MAX_PARSE])
            except Exception:
                pass
            origin = f"{urlparse(page_url).scheme}://{urlparse(page_url).netloc}"
            srcs = [s["src"] for s in p.scripts] + [l["href"] for l in p.links if "stylesheet" in l.get("rel", "")] + p.iframes
            if is_https:
                mixed = [s for s in srcs if s.startswith("http://")]
                if mixed:
                    F("mixed-content", "HTTPS page loads scripts or styles over HTTP", Severity.MEDIUM, page_url,
                      "An attacker on the network can swap those files and take over the page.", "Load every resource over HTTPS.",
                      "CWE-319", A04, ev=", ".join(mixed[:3]))
            for f_ in p.forms:
                act = f_.get("action", "")
                if is_https and act.startswith("http://"):
                    F("form-http-action", "Form submits to plain HTTP", Severity.HIGH, page_url,
                      "Whatever the user types is sent unencrypted.", "Point the form action at an https:// URL.", "CWE-319", A04, ev=act)
            if not is_https and p.password_inputs:
                F("password-over-http", "Password field on a page served over HTTP", Severity.HIGH, page_url,
                  "Passwords are sent in clear text.", "Serve the login page and its form target over HTTPS.", "CWE-523", A04)
            third_party = [s for s in p.scripts if urlparse(urljoin(page_url, s["src"])).netloc not in ("", urlparse(page_url).netloc)]
            no_sri = [s["src"] for s in third_party if not s.get("integrity")]
            if no_sri:
                F("sri-missing", f"{len(no_sri)} third-party script(s) loaded without integrity checks", Severity.LOW, page_url,
                  "If that CDN is compromised, its script runs with full access to your page (a supply-chain risk).",
                  "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to each <script>, or self-host them.",
                  "CWE-829", A03, ev=", ".join(no_sri[:3]), conf="medium")
            blob = " ".join(srcs) + " " + resp.text[:200000]
            seen = set()
            for lib, rx, safe, cve, note in VULN_LIBS:
                for m in re.finditer(rx, blob, re.I):
                    v = m.group(1)
                    if (lib, v) in seen:
                        continue
                    seen.add((lib, v))
                    if _ver(v) < _ver(safe):
                        F(f"vuln-lib-{lib}", f"Outdated {lib} {v} with known vulnerabilities", Severity.MEDIUM, page_url,
                          f"{note} ({cve}).", f"Upgrade {lib} to {safe} or later." if safe != "99.0.0" else f"Migrate off {lib}.",
                          "CWE-1104", A03, ev=m.group(0)[:120], refs=[f"https://osv.dev/list?q={lib}"])

        # ---- security.txt ----
        try:
            st = http.get(f"{origin_of(page_url)}/.well-known/security.txt")
            if st.status != 200 or "contact:" not in st.text.lower():
                F("security-txt-missing", "No security.txt", Severity.INFO, page_url,
                  "Researchers who find a problem have no clear way to tell you.",
                  "Publish /.well-known/security.txt with a Contact and Expires line (RFC 9116).", None, None, conf="high")
        except Exception:
            pass

        # ---- DNS email security (public records) ----
        if t.host and not re.match(r"^[\d.]+$|^localhost$", t.host) and not ctx.offline:
            out.extend(self._dns_checks(t.host, page_url))

        # ---- safe-level probes ----
        if ctx.level >= Level.SAFE:
            out.extend(self._exposure(http, origin_of(page_url)))
            out.extend(self._cors_probe(http, page_url))
        return out

    def _dns_checks(self, host: str, loc: str) -> list[Finding]:
        from ..scope import _dns_txt, registrable
        domain = registrable(host)
        out = []
        try:
            txt = _dns_txt(domain)
            dmarc = _dns_txt(f"_dmarc.{domain}")
        except Exception:
            return out
        if txt is None or dmarc is None:
            return out   # no DNS resolver available here; don't guess
        if not any(r.lower().startswith("v=spf1") for r in txt):
            out.append(Finding("web.dns-spf-missing", f"No SPF record for {domain}", Severity.LOW, self.name, domain,
                               "Others can send email pretending to be your domain.",
                               fix="Publish an SPF TXT record, e.g. `v=spf1 include:<your mail provider> -all`.",
                               cwe=["CWE-290"], owasp=[A02], confidence="medium"))
        if not any(r.lower().startswith("v=dmarc1") for r in dmarc):
            out.append(Finding("web.dns-dmarc-missing", f"No DMARC record for {domain}", Severity.MEDIUM, self.name, domain,
                               "Mail providers have no policy for rejecting spoofed email from your domain (phishing risk).",
                               fix="Add `_dmarc` TXT `v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain` and move to p=reject.",
                               cwe=["CWE-290"], owasp=[A02], confidence="medium"))
        elif any("p=none" in r.lower() for r in dmarc):
            out.append(Finding("web.dns-dmarc-none", f"DMARC policy for {domain} is p=none", Severity.LOW, self.name, domain,
                               "Spoofed mail is reported but still delivered.", fix="Move to p=quarantine, then p=reject.",
                               cwe=["CWE-290"], owasp=[A02], confidence="high"))
        return out

    def _exposure(self, http: SafeHttp, origin: str) -> list[Finding]:
        out = []
        # learn how the site answers a path that surely doesn't exist (soft-404 baseline)
        try:
            baseline = http.get(f"{origin}/{secrets.token_hex(8)}.txt", follow=0)
            base_body = baseline.body[:4096]
        except Exception:
            base_body = b""
        for path, sig, sev, title, cwe in EXPOSURE_PATHS:
            try:
                r = http.get(origin + path, follow=0)
            except Exception:
                continue
            if r.status == 200 and r.body[:4096] != base_body and re.search(sig, r.text[:20000], re.I | re.M):
                out.append(Finding("web.exposed-" + re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-"), title, sev, self.name, origin + path,
                                   "This file should never be reachable from the internet; it can reveal source code, "
                                   "credentials or internal settings.",
                                   fix=f"Block {path} at the web server/CDN, remove it from the web root, and rotate any secrets it held.",
                                   cwe=[cwe], owasp=[A02], evidence=mask_values(r.text[:200])[:160], confidence="high"))
        return out

    def _cors_probe(self, http: SafeHttp, url: str) -> list[Finding]:
        probe = "https://secagent-cors-check.invalid"
        try:
            r = http.get(url, headers={"Origin": probe}, follow=0)
        except Exception:
            return []
        if r.header("access-control-allow-origin") == probe:
            sev = Severity.HIGH if (r.header("access-control-allow-credentials") or "").lower() == "true" else Severity.MEDIUM
            return [Finding("web.cors-reflect", "CORS reflects any Origin", sev, self.name, url,
                            "The server trusts whatever site asks. With credentials allowed, any website a logged-in user "
                            "visits can read their data from this API.",
                            fix="Check Origin against an explicit allow-list before echoing it back.",
                            cwe=["CWE-942"], owasp=[A01], evidence=f"Origin: {probe} reflected", confidence="high")]
        return []


MAX_PARSE = 500_000


def origin_of(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"
