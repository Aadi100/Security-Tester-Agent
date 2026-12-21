"""A deliberately limited HTTP client for the built-in web checks.

- only talks to hosts it was told are allowed (redirects to other hosts are not followed)
- rate limited (default 4 requests/second) and capped in total requests
- reads at most 2 MB of a response
- only GET/HEAD; never sends a body
"""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from . import __version__

USER_AGENT = f"secagent/{__version__} (+authorized security scan)"


def _is_local(host: str) -> bool:
    import ipaddress
    h = (host or "").strip("[]").lower()
    if h in ("localhost",) or h.endswith(".localhost") or h.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def proxy_for(scheme: str, host: str) -> tuple[str, int, str | None] | None:
    """The proxy from HTTPS_PROXY / HTTP_PROXY (and NO_PROXY) for this host: (host, port, basic-auth header) or None.
    Local and private addresses never go through a proxy."""
    import base64
    import urllib.request
    from urllib.parse import unquote
    if _is_local(host):
        return None
    try:
        if urllib.request.proxy_bypass(host):
            return None
    except Exception:  # noqa: BLE001
        pass
    url = urllib.request.getproxies().get(scheme) or urllib.request.getproxies().get("https" if scheme == "http" else "http")
    if not url:
        return None
    p = urlparse(url if "://" in url else "http://" + url)
    if not p.hostname:
        return None
    auth = None
    if p.username:
        auth = "Basic " + base64.b64encode(f"{unquote(p.username)}:{unquote(p.password or '')}".encode()).decode()
    return p.hostname, p.port or 8080, auth


def connect(host: str, port: int, timeout: float) -> socket.socket:
    """A TCP connection to host:port, tunnelled through the HTTPS proxy when one is configured."""
    px = proxy_for("https", host)
    if not px:
        return socket.create_connection((host, port), timeout=timeout)
    sock = socket.create_connection((px[0], px[1]), timeout=timeout)
    req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
    if px[2]:
        req += f"Proxy-Authorization: {px[2]}\r\n"
    sock.sendall((req + "\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    status = buf.split(b"\r\n", 1)[0].decode(errors="replace")
    if not re.match(r"HTTP/1\.[01] 200", status):
        sock.close()
        raise OSError(f"proxy refused the connection to {host}:{port} ({status or 'no answer'})")
    return sock
MAX_BODY = 2 * 1024 * 1024


class RateLimiter:
    def __init__(self, per_second: float = 4.0):
        self.interval = 1.0 / max(per_second, 0.1)
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            if self._next > now:
                time.sleep(self._next - now)
            self._next = max(now, self._next) + self.interval


class HostNotAllowed(Exception):
    pass


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, list[str]]
    body: bytes
    redirect_chain: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        vals = self.headers.get(name.lower())
        return vals[0] if vals else None

    def header_all(self, name: str) -> list[str]:
        return self.headers.get(name.lower(), [])

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class SafeHttp:
    """GET/HEAD client with an optional session (cookie jar + fixed headers).

    POST exists only for logging in (`post`) and for read-only GraphQL queries (`graphql`), and is never used by
    crawlers or other checks.
    """

    def __init__(self, allowed_hosts: set[str], rate: float = 4.0, max_requests: int = 60, timeout: float = 15.0,
                 cookies: dict | None = None, headers: dict | None = None):
        self.allowed = {h.lower() for h in allowed_hosts}
        self.limiter = RateLimiter(rate)
        self.max_requests = max_requests
        self.timeout = timeout
        self.count = 0
        self._lock = threading.Lock()
        self.cookies: dict[str, str] = dict(cookies or {})
        self.headers: dict[str, str] = dict(headers or {})
        self.set_cookie_log: list[str] = []   # raw Set-Cookie headers seen, for cookie-flag checks

    def clone(self, with_session: bool = True) -> "SafeHttp":
        c = SafeHttp(self.allowed, 1 / self.limiter.interval, self.max_requests, self.timeout,
                     self.cookies if with_session else None, self.headers if with_session else None)
        c.limiter = self.limiter       # share the rate limit
        return c

    def _store_cookies(self, resp: "Response") -> None:
        import datetime as _dt
        for raw in resp.header_all("set-cookie"):
            self.set_cookie_log.append(raw)
            first, _, attrs = raw.partition(";")
            name, _, value = first.partition("=")
            name, low = name.strip(), attrs.lower()
            if not name:
                continue
            expired = "max-age=0" in low.replace(" ", "") or "max-age=-" in low.replace(" ", "")
            m = re.search(r"expires=([^;]+)", attrs, re.I)
            if m:
                try:
                    expired = expired or _dt.datetime.strptime(m.group(1).strip(), "%a, %d %b %Y %H:%M:%S GMT") < _dt.datetime.utcnow()
                except ValueError:
                    pass
            if expired or value.strip() == "":
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value.strip()

    def post(self, url: str, data: dict | None = None, json_body: dict | None = None) -> "Response":
        """Used only by the login step. Follows the redirect after login with GET."""
        import json as _json
        from urllib.parse import urlencode
        self._check(url)
        if json_body is not None:
            body, ctype = _json.dumps(json_body).encode(), "application/json"
        else:
            body, ctype = urlencode(data or {}).encode(), "application/x-www-form-urlencoded"
        with self._lock:
            self.count += 1
        self.limiter.wait()
        resp = self._once(url, "POST", {"Content-Type": ctype}, body)
        loc = resp.header("location")
        if resp.status in (301, 302, 303, 307, 308) and loc:
            nxt = urljoin(url, loc)
            if (urlparse(nxt).hostname or "").lower() in self.allowed:
                after = self.request(nxt, "GET")
                after.redirect_chain = [url] + after.redirect_chain
                return after
        return resp

    def graphql(self, url: str, payload, headers: dict | None = None) -> "Response":
        """POST a GraphQL *query* (or a small batch of them). Mutations and subscriptions are refused here, so the
        checks that use this can read data but never change it."""
        import json as _json
        items = payload if isinstance(payload, list) else [payload]
        for it in items:
            q = re.sub(r"#[^\n]*", "", str((it or {}).get("query", ""))).strip()
            if re.match(r"^(mutation|subscription)\b", q, re.I) or re.search(r"\}\s*(mutation|subscription)\b", q, re.I):
                raise ValueError("only GraphQL queries are sent; mutations and subscriptions are never used")
        self._check(url)
        with self._lock:
            if self.count >= self.max_requests:
                raise RuntimeError("request budget for this scan is used up")
            self.count += 1
        self.limiter.wait()
        return self._once(url, "POST", {"Content-Type": "application/json", **(headers or {})}, _json.dumps(payload).encode())

    def _check(self, url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        if host not in self.allowed:
            raise HostNotAllowed(host)

    def request(self, url: str, method: str = "GET", follow: int = 5, headers: dict | None = None) -> Response:
        chain: list[str] = []
        for _ in range(follow + 1):
            self._check(url)
            with self._lock:
                if self.count >= self.max_requests:
                    raise RuntimeError("request budget for this scan is used up")
                self.count += 1
            self.limiter.wait()
            resp = self._once(url, method, headers or {})
            loc = resp.header("location")
            if resp.status in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(url, loc)
                chain.append(url)
                if (urlparse(nxt).hostname or "").lower() not in self.allowed:
                    resp.redirect_chain = chain + [nxt]
                    return resp           # stop at the edge of scope
                url = nxt
                continue
            resp.redirect_chain = chain
            return resp
        return resp

    def _once(self, url: str, method: str, headers: dict, body: bytes | None = None) -> Response:
        p = urlparse(url)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        px = proxy_for(p.scheme, p.hostname or "")
        proxy_hdr = {}
        if p.scheme == "https":
            ctx = ssl.create_default_context()
            if px:
                conn = http.client.HTTPSConnection(px[0], px[1], timeout=self.timeout, context=ctx)
                conn.set_tunnel(p.hostname, p.port or 443, headers={"Proxy-Authorization": px[2]} if px[2] else None)
            else:
                conn = http.client.HTTPSConnection(p.hostname, p.port or 443, timeout=self.timeout, context=ctx)
        elif px:
            conn = http.client.HTTPConnection(px[0], px[1], timeout=self.timeout)
            path = f"http://{p.netloc.rsplit('@', 1)[-1]}{path}"       # absolute form for a plain-HTTP proxy
            if px[2]:
                proxy_hdr["Proxy-Authorization"] = px[2]
        else:
            conn = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=self.timeout)
        try:
            send = {"User-Agent": USER_AGENT, "Accept": "*/*", **self.headers, **headers, **proxy_hdr}
            if self.cookies and "Cookie" not in headers:
                send["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            if method not in ("GET", "HEAD", "POST"):
                raise ValueError(f"method {method} is not allowed")
            conn.request(method, path, body=body, headers=send)
            r = conn.getresponse()
            data = r.read(MAX_BODY) if method != "HEAD" else b""
            hdrs: dict[str, list[str]] = {}
            for k, v in r.getheaders():
                hdrs.setdefault(k.lower(), []).append(v)
            resp = Response(url=url, status=r.status, headers=hdrs, body=data)
            self._store_cookies(resp)
            return resp
        finally:
            conn.close()

    def get(self, url: str, **kw) -> Response:
        return self.request(url, "GET", **kw)

    def get_text(self, url: str) -> tuple[int, str]:
        r = self.get(url)
        return r.status, r.text


@dataclass
class TlsInfo:
    version: str | None
    cipher: str | None
    cert_not_after: str | None
    cert_subject: str | None
    cert_issuer: str | None
    days_left: int | None
    verify_error: str | None = None
    legacy_protocols: list[str] = field(default_factory=list)
    via_proxy: bool = False


def tls_probe(host: str, port: int = 443, timeout: float = 10.0) -> TlsInfo:
    """One normal TLS handshake (what a browser does) plus a check of which old protocols are refused."""
    import datetime as dt
    verify_error = None
    version = cipher = not_after = subject = issuer = None
    days = None
    try:
        ctx = ssl.create_default_context()
        with connect(host, port, timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                version = ss.version()
                cipher = ss.cipher()[0] if ss.cipher() else None
                cert = ss.getpeercert()
                not_after = cert.get("notAfter")
                subject = dict(x[0] for x in cert.get("subject", ())).get("commonName")
                issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName")
                if not_after:
                    exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days = (exp - dt.datetime.utcnow()).days
    except ssl.SSLCertVerificationError as e:
        verify_error = e.verify_message or str(e)
    except (OSError, ssl.SSLError) as e:
        verify_error = str(e)

    legacy = []
    via_proxy = proxy_for("https", host) is not None
    for name, ver in ([] if via_proxy else  (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1))):   # a proxy would answer, not the site
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    legacy.append(name)
        except (OSError, ssl.SSLError, ValueError):
            pass
    return TlsInfo(version, cipher, not_after, subject, issuer, days, verify_error, legacy, via_proxy)
