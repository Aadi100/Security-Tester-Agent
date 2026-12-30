"""Attack surface: everything of yours that's reachable under a domain, and what changes over time.

Target `domain://example.com` (needs --i-own-this). The engine:

1. finds subdomains from public certificate logs (crt.sh) and a short list of common names, and resolves them,
2. checks each live one's HTTPS certificate (expired, expiring, wrong name, untrusted),
3. looks for subdomains an attacker could take over (DNS pointing at a deleted GitHub Pages site, S3 bucket, Heroku
   app and similar, or at a name that no longer exists),
4. knocks once on a short list of risky ports (databases, Docker, RDP...) on each address: a plain TCP connect,
   nothing is sent,
5. flags names that sound internal (dev, staging, admin, jenkins...) but are reachable from the internet.

Each subdomain and open port is also a finding, so a scheduled rescan's "new since the last run" shows new subdomains
and new open ports, and its alert tells you when they appear.

Only names under the domain you gave are touched. Set SECAGENT_DNS_OVERRIDES to a JSON file of fake DNS answers
(tests and practice runs) and SECAGENT_CT_FILE to a saved crt.sh answer to work offline.
"""
from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import json
import os
import re
import socket
import ssl
import tempfile
import urllib.parse
import urllib.request

from .. import __version__
from ..models import Finding, Severity
from . import recon
from .base import Engine, EngineSkipped, ScanContext


def _is_internal_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False

A02, A04 = "A02:2025 Security Misconfiguration", "A04:2025 Cryptographic Failures"
COMMON = ("www", "api", "app", "admin", "dev", "staging", "stage", "test", "beta", "mail", "webmail", "vpn", "portal", "dashboard",
          "git", "gitlab", "jenkins", "ci", "grafana", "kibana", "status", "cdn", "static", "assets", "docs", "blog", "shop",
          "old", "legacy", "backup", "db", "internal", "intranet", "m", "auth", "sso", "login", "files", "uploads")
INTERNAL_NAMES = re.compile(r"(?i)^(dev|develop|staging|stage|stg|test|testing|qa|uat|beta|preview|admin|internal|intranet|jenkins|ci|"
                            r"gitlab|git|grafana|kibana|prometheus|phpmyadmin|pma|db|database|backup|old|legacy|debug)(\d+|-[a-z0-9-]+)?\.")
PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 2375: "Docker API", 3306: "MySQL", 3389: "Remote Desktop",
         5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
PORT_SEV = {22: Severity.INFO, 21: Severity.MEDIUM, 445: Severity.HIGH, 2375: Severity.CRITICAL, 3389: Severity.HIGH,
            5900: Severity.HIGH, 23: Severity.HIGH, 11211: Severity.MEDIUM}
# CNAME target suffix -> text on the page when the thing behind it was deleted (based on can-i-take-over-xyz)
TAKEOVER = [
    (".github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    (".herokuapp.com", "No such app", "Heroku"), (".herokudns.com", "No such app", "Heroku"),
    (".s3.amazonaws.com", "NoSuchBucket", "Amazon S3"), (".s3-website", "NoSuchBucket", "Amazon S3"),
    (".amazonaws.com", "NoSuchBucket", "Amazon S3"),
    (".azurewebsites.net", None, "Azure App Service"), (".cloudapp.net", None, "Azure"), (".trafficmanager.net", None, "Azure"),
    (".blob.core.windows.net", "The specified container does not exist", "Azure Storage"),
    (".surge.sh", "project not found", "Surge"), (".bitbucket.io", "Repository not found", "Bitbucket"),
    (".ghost.io", "Domain is not configured", "Ghost"), (".myshopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
    (".fastly.net", "Fastly error: unknown domain", "Fastly"), (".readthedocs.io", "unknown to Read the Docs", "Read the Docs"),
    (".netlify.app", "Not Found - Request ID", "Netlify"), (".wordpress.com", "Do you want to register", "WordPress.com"),
    (".zendesk.com", "Help Center Closed", "Zendesk"), (".pantheonsite.io", "The gods are wise", "Pantheon"),
]
MAX_HOSTS = 60


def _F(rule, title, sev, loc, why, fix, cwe, owasp=A02, ev="", conf="high") -> Finding:
    return Finding(rule_id=f"surface.{rule}", title=title, severity=sev, engine="builtin-surface", location=loc, description=why,
                   fix=fix, cwe=[cwe], owasp=[owasp] if owasp else [], evidence=str(ev)[:200], confidence=conf, tags=["surface"])


class Resolver:
    """A/AAAA/CNAME answers, from dnspython when installed, else the system resolver (no CNAMEs then)."""

    def __init__(self):
        self.fake = None
        if os.environ.get("SECAGENT_DNS_OVERRIDES"):
            with open(os.environ["SECAGENT_DNS_OVERRIDES"], encoding="utf-8") as fh:
                self.fake = {k.lower(): v for k, v in json.load(fh).items()}
        try:
            import dns.resolver  # noqa: F401
            self.dns = True
        except ImportError:
            self.dns = False

    def lookup(self, name: str) -> dict:
        """{"cname": str|None, "ips": [..], "nxdomain": bool}"""
        name = name.lower().rstrip(".")
        if self.fake is not None:
            v = self.fake.get(name)
            if v is None:
                return {"cname": None, "ips": [], "nxdomain": True}
            cname = v.get("cname")
            ips = list(v.get("ips") or [])
            if cname and not ips:
                tgt = self.fake.get(cname.lower())
                ips = list((tgt or {}).get("ips") or [])
            return {"cname": cname, "ips": ips, "nxdomain": not ips and not cname}
        if self.dns:
            import dns.resolver
            r = dns.resolver.Resolver()
            r.lifetime = 4
            out = {"cname": None, "ips": [], "nxdomain": False}
            try:
                ans = r.resolve(name, "CNAME")
                out["cname"] = str(ans[0].target).rstrip(".")
            except Exception:  # noqa: BLE001 - no CNAME is normal
                pass
            for rt in ("A", "AAAA"):
                try:
                    out["ips"] += [str(x) for x in r.resolve(name, rt)]
                except dns.resolver.NXDOMAIN:
                    out["nxdomain"] = not out["cname"]
                    break
                except Exception:  # noqa: BLE001
                    pass
            return out
        try:
            ips = sorted({ai[4][0] for ai in socket.getaddrinfo(name, None)})
            return {"cname": None, "ips": ips, "nxdomain": False}
        except socket.gaierror:
            return {"cname": None, "ips": [], "nxdomain": True}

    def exists(self, name: str) -> bool:
        r = self.lookup(name)
        return bool(r["ips"] or r["cname"])


def ct_names(domain: str, timeout: int = 25) -> tuple[set[str], str | None]:
    """Names under the domain seen in public certificate logs (crt.sh)."""
    if os.environ.get("SECAGENT_CT_FILE"):
        with open(os.environ["SECAGENT_CT_FILE"], encoding="utf-8") as fh:
            rows = json.load(fh)
    else:
        url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
        req = urllib.request.Request(url, headers={"User-Agent": f"secagent/{__version__}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                rows = json.loads(r.read(20_000_000) or b"[]")
        except Exception as e:  # noqa: BLE001
            return set(), f"the certificate log (crt.sh) didn't answer ({e.__class__.__name__}); only common names were tried"
    out = set()
    for row in rows if isinstance(rows, list) else []:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if n == domain or n.endswith("." + domain):
                if re.match(r"^[a-z0-9.-]+$", n):
                    out.add(n)
    return out, None


def cert_info(ip: str, host: str, port: int = 443, timeout: float = 6) -> dict | None:
    """{"days": int, "error": str|None, "subject": str} or None when nothing answers TLS there."""
    def handshake(verify: bool):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            return ss.getpeercert(binary_form=not verify), ss.getpeercert() if verify else None

    try:
        _, cert = handshake(True)
        exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        return {"days": (exp - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days, "error": None}
    except ssl.SSLCertVerificationError as e:
        err = e.verify_message or str(e)
    except (OSError, ssl.SSLError, ValueError, KeyError):
        return None
    try:                                                  # read the dates from the untrusted certificate too
        der, _ = handshake(False)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        try:
            dec = ssl._ssl._test_decode_cert(fh.name)     # noqa: SLF001 - stdlib's own decoder, no extra dependency
        finally:
            os.unlink(fh.name)
        exp = dt.datetime.strptime(dec["notAfter"], "%b %d %H:%M:%S %Y %Z")
        return {"days": (exp - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days, "error": err}
    except Exception:  # noqa: BLE001
        return {"days": None, "error": err}


def page(ip: str, host: str, https: bool, timeout: float = 6) -> str:
    """The first few KB of / on host (connecting to ip), for takeover fingerprints. One GET, redirects not followed."""
    try:
        sock = socket.create_connection((ip, 443 if https else 80), timeout=timeout)
        if https:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        with sock:
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: secagent/{__version__}\r\nConnection: close\r\n\r\n".encode())
            buf = b""
            while len(buf) < 20000:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
        return buf.decode("utf-8", "replace")
    except (OSError, ssl.SSLError):
        return ""


def port_open(ip: str, port: int, timeout: float = 2.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


class BuiltinSurface(Engine):
    name = "builtin-surface"
    kinds = ("domain",)
    builtin = True
    weight = 2
    description = "Attack surface of a domain: subdomains, certificates, takeover risks and risky open ports (tracks changes when scheduled)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        domain = ctx.target.host
        o = ctx.options
        notes = o.setdefault("engine_notes", [])
        res = Resolver()
        names, ct_err = (set(), None) if ctx.offline else ct_names(domain)
        if ct_err:
            notes.append(ct_err)
        names |= {f"{c}.{domain}" for c in COMMON} | {domain}
        # extra subdomains from the professional finders, when they're installed and we're online
        tools = {} if ctx.offline else recon.which_available(ctx)
        found_by = []
        if "subfinder" in tools:
            extra = recon.subfinder(domain, ctx)
            if extra:
                found_by.append(f"subfinder ({len(extra - names)} new)")
            names |= extra
        if "amass" in tools:
            extra = recon.amass(domain, ctx)
            if extra:
                found_by.append(f"amass ({len(extra - names)} new)")
            names |= extra
        if found_by:
            notes.append("Subdomain finders used: " + ", ".join(found_by) + ".")
        names = sorted(names)[:1200 if tools else 400]
        ctx.log(f"  [builtin-surface] resolving {len(names)} name(s) under {domain}")
        if "dnsx" in tools:                     # resolve in bulk with dnsx, falling back to Python for anything it missed
            looked = recon.dnsx(names, ctx)
            missing = [n for n in names if n not in looked]
            if missing:
                with cf.ThreadPoolExecutor(16) as pool:
                    looked.update(zip(missing, pool.map(res.lookup, missing)))
        else:
            with cf.ThreadPoolExecutor(16) as pool:
                looked = dict(zip(names, pool.map(res.lookup, names)))
        live = {n: r for n, r in looked.items() if r["ips"] or r["cname"]}
        if len(live) > MAX_HOSTS:
            notes.append(f"{len(live)} live names found; checked the first {MAX_HOSTS}.")
        hosts = dict(sorted(live.items())[:MAX_HOSTS])
        out: list[Finding] = []
        for n, r in hosts.items():
            out.append(_F("subdomain", f"Live name: {n}", Severity.INFO, n, "A name under your domain that answers on the internet. "
                          "Listed so scheduled rescans can tell you when a new one appears.", "Remove DNS records you no longer use.",
                          "CWE-1059", None, ev=", ".join(([f"CNAME {r['cname']}"] if r["cname"] else []) + r["ips"][:3])))
        ports_list = [int(p) for p in (o.get("surface_ports") or PORTS)]
        naabu_ports = {}
        if "naabu" in tools and hosts:                 # a wider port scan than the built-in short list
            ips = {}
            for n, r in hosts.items():
                ip = (r.get("ips") or [None])[0]
                if ip and not _is_internal_ip(ip):
                    ips.setdefault(ip, n)
            for ip, n in list(ips.items())[:MAX_HOSTS]:
                found = recon.naabu(ip, ctx, top=int(o.get("naabu_top") or 1000))
                if found:
                    naabu_ports[n] = found
            if naabu_ports:
                notes.append(f"naabu scanned the top {int(o.get('naabu_top') or 1000)} ports on {len(naabu_ports)} address(es).")
        with cf.ThreadPoolExecutor(12) as pool:
            for f in pool.map(lambda kv: self.check_host(kv[0], kv[1], res, ports_list, naabu_ports.get(kv[0])), hosts.items()):
                out += f
        if "httpx" in tools and hosts:                 # title, web server and technologies of each live name
            probes = recon.httpx(sorted(hosts), ctx)
            for n, p in probes.items():
                if p.get("tech") or p.get("webserver"):
                    out.append(_F("tech", f"{n} runs: {', '.join(p['tech'][:6]) or p['webserver']}", Severity.INFO, n,
                                  "What this site is built with, found by httpx. Useful to match against known-vulnerable versions, "
                                  "and a reminder to keep each one patched.", "Keep these up to date; hide version numbers where you can.",
                                  "CWE-200", None, ev="; ".join(filter(None, [p.get("webserver"), ", ".join(p["tech"][:12]),
                                                                              f"\"{p['title']}\"" if p.get("title") else ""]))))
            notes.append(f"httpx read the technologies of {len(probes)} live site(s).")
        notes.append(f"Checked {len(hosts)} live name(s) under {domain}: certificates, takeover risks and ports "
                     "(a plain connect on each, nothing sent).")
        return out

    def check_host(self, name: str, r: dict, res: Resolver, ports: list[int], naabu_ports: list[int] | None = None) -> list[Finding]:
        out = []
        cname = (r.get("cname") or "").lower()
        ip = (r.get("ips") or [None])[0]
        # takeover
        if cname:
            svc = next(((sfx, text, label) for sfx, text, label in TAKEOVER if cname.endswith(sfx)), None)
            target = res.lookup(cname)
            if not target["ips"] and target["nxdomain"]:
                out.append(_F("dangling-cname", f"{name} points to {cname}, which no longer exists", Severity.HIGH, name,
                              "Whoever registers or claims that name gets your subdomain: they can serve pages, steal cookies set on "
                              "your domain and phish your users (subdomain takeover).",
                              "Delete the DNS record, or claim the target again.", "CWE-350", ev=f"CNAME {cname}"))
            elif svc and ip:
                body = page(ip, name, True) or page(ip, name, False)
                if svc[1] and svc[1].lower() in body.lower():
                    out.append(_F("takeover", f"{name} can be taken over ({svc[2]})", Severity.HIGH, name,
                                  f"{name} points to {svc[2]}, but the site or bucket behind it was deleted. Anyone can create one with "
                                  "that name and serve their own content on your subdomain.",
                                  f"Delete the DNS record for {name}, or recreate the {svc[2]} resource.", "CWE-350", ev=f"CNAME {cname}"))
        if not ip:
            return out
        # certificate
        ci = cert_info(ip, name)
        if ci:
            if ci["days"] is not None and ci["days"] < 0:
                out.append(_F("cert-expired", f"The HTTPS certificate of {name} has expired", Severity.HIGH, name,
                              "Browsers block the site with a full-page warning, and people learn to click through warnings.",
                              "Renew it now and turn on automatic renewal (certbot renew, or your host's setting).", "CWE-298", A04,
                              ev=f"expired {-ci['days']} day(s) ago"))
            elif ci["days"] is not None and ci["days"] < 21:
                out.append(_F("cert-expiring", f"The HTTPS certificate of {name} expires in {ci['days']} day(s)",
                              Severity.MEDIUM if ci["days"] < 7 else Severity.LOW, name,
                              "When it runs out, browsers block the site.", "Renew it, and check that automatic renewal works.",
                              "CWE-298", A04, ev=f"{ci['days']} day(s) left"))
            if ci["error"] and not (ci["days"] is not None and ci["days"] < 0):
                out.append(_F("cert-untrusted", f"Browsers don't trust the HTTPS certificate of {name}", Severity.MEDIUM, name,
                              "Visitors get a warning, and anything that checks certificates refuses to connect.",
                              "Use a certificate from a public authority (Let's Encrypt is free) that covers this exact name.",
                              "CWE-295", A04, ev=str(ci["error"])[:120]))
        # risky ports: naabu's list when we have it, otherwise a plain connect to the short list
        if naabu_ports is not None:
            opened = sorted(set(ports) & set(naabu_ports)) + [p for p in naabu_ports if p not in PORTS]
            how = "naabu reported it open"
        else:
            with cf.ThreadPoolExecutor(max(1, min(len(ports), 16))) as pool:
                opened = [p for p, ok in zip(ports, pool.map(lambda p: port_open(ip, p), ports)) if ok]
            how = "accepted a connection"
        for p in opened:
            label = PORTS.get(p, f"port {p}")
            sev = PORT_SEV.get(p, Severity.HIGH if p in PORTS else Severity.LOW)
            out.append(_F("open-port", f"{label} is reachable from the internet on {name} (port {p})", sev, f"{name}:{p}",
                          "Services like this should be reached through a private network or VPN; bots scan for them all day."
                          if sev > Severity.INFO else "SSH open to everyone is common; make sure it accepts keys only.",
                          f"Close port {p} in the firewall (or bind the service to 127.0.0.1) and reach it over a VPN or SSH tunnel.",
                          "CWE-1327", ev=f"{ip}:{p} {how}"))
        # names that sound internal
        if INTERNAL_NAMES.match(name):
            out.append(_F("internal-name-exposed", f"{name} sounds internal but is reachable from the internet", Severity.LOW, name,
                          "Test, admin and tool sites are usually less hardened than the main site and often hold real data.",
                          "Put it behind a VPN, a login or an IP allow-list, or remove it.", "CWE-1059", conf="medium",
                          ev=", ".join(r["ips"][:3])))
        return out


def parse_target(raw: str) -> str:
    m = re.match(r"^domain://([a-z0-9][a-z0-9.-]{0,251}[a-z0-9])\.?/?$", raw.strip().lower())
    if not m or "." not in m.group(1) or ".." in m.group(1):
        raise ValueError("domains look like domain://example.com")
    return m.group(1)
