"""API checks from an OpenAPI 3 / Swagger 2 spec.

Spec review (any level): plain-HTTP servers, endpoints with no authentication, API keys in URLs, deprecated
OAuth flows, write operations with no auth. Live checks (level 'safe'): calls the spec's GET endpoints that
declare authentication WITHOUT credentials and reports those that still answer with data. GET only; no
request bodies are ever sent.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

from ..models import Finding, Level, Severity
from ..net import SafeHttp
from .base import Engine, EngineSkipped, ScanContext

A01, A02, A04, A07 = ("A01:2025 Broken Access Control", "A02:2025 Security Misconfiguration",
                      "A04:2025 Cryptographic Failures", "A07:2025 Authentication Failures")
API = "OWASP API Top 10 2023"
METHODS = ("get", "put", "post", "delete", "patch", "head", "options")


def load_spec(src: str, http: SafeHttp | None = None) -> dict:
    if re.match(r"^https?://", src):
        if http is None:
            raise EngineSkipped("spec URL needs the web scan context")
        text = http.get(src).text
    else:
        text = Path(src).read_text("utf-8", "replace")
    try:
        return json.loads(text)
    except ValueError:
        try:
            import yaml   # PyYAML, if installed
        except ImportError as e:
            raise EngineSkipped("YAML specs need PyYAML (pip install pyyaml), or give the JSON version") from e
        return yaml.safe_load(text)


def base_urls(spec: dict, fallback: str) -> list[str]:
    if spec.get("swagger"):
        schemes = spec.get("schemes") or [urlparse(fallback).scheme or "https"]
        host = spec.get("host") or urlparse(fallback).netloc
        return [f"{s}://{host}{spec.get('basePath', '')}" for s in schemes]
    urls = []
    for s in spec.get("servers") or [{"url": "/"}]:
        u = re.sub(r"\{[^}]+\}", lambda m: str(((s.get("variables") or {}).get(m.group(0)[1:-1]) or {}).get("default", "")), s.get("url", "/"))
        urls.append(urljoin(fallback, u))
    return urls


def security_schemes(spec: dict) -> dict:
    return (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}


def operations(spec: dict):
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters", [])
        for m in METHODS:
            op = item.get(m)
            if isinstance(op, dict):
                yield path, m, op, shared + op.get("parameters", [])


def requires_auth(spec: dict, op: dict) -> bool:
    sec = op.get("security", spec.get("security"))
    return bool(sec) and any(bool(x) for x in sec)   # [] or [{}] means public


def example_for(param: dict, spec: dict):
    if "$ref" in param:
        ref = param["$ref"].split("/")[-1]
        param = ((spec.get("components") or {}).get("parameters") or spec.get("parameters") or {}).get(ref, {})
    sch = param.get("schema") or param
    for v in (param.get("example"), sch.get("example"), sch.get("default"), (sch.get("enum") or [None])[0]):
        if v is not None:
            return param.get("name"), param.get("in"), v
    t = sch.get("type")
    if t == "integer" or t == "number":
        return param.get("name"), param.get("in"), 1
    if sch.get("format") == "uuid":
        return param.get("name"), param.get("in"), "00000000-0000-0000-0000-000000000001"
    return param.get("name"), param.get("in"), None


def review_spec(spec: dict, where: str, engine: str) -> list[Finding]:
    out = []
    schemes = security_schemes(spec)
    servers = [s.get("url", "") for s in spec.get("servers") or []] + \
        ([f"{s}://{spec.get('host', '')}" for s in spec.get("schemes") or []] if spec.get("swagger") else [])
    http_servers = [u for u in servers if u.startswith("http://") and not re.search(r"//(localhost|127\.0\.0\.1)", u)]
    if http_servers:
        out.append(Finding("api.http-server", "API is offered over plain HTTP", Severity.MEDIUM, engine, where,
                           "Tokens and data sent to this server can be read on the network.", fix="List only https:// servers.",
                           cwe=["CWE-319"], owasp=[A04], evidence=", ".join(http_servers[:3]), confidence="high", tags=["api"]))
    if not schemes:
        out.append(Finding("api.no-security-schemes", "API spec defines no authentication at all", Severity.MEDIUM, engine, where,
                           "Either the API is fully public, or its authentication isn't documented, which makes it easy to miss "
                           "an unprotected endpoint.", fix="Declare securitySchemes and apply them globally with `security:`.",
                           cwe=["CWE-306"], owasp=[A07, "API2:2023 Broken Authentication"], confidence="medium", tags=["api"]))
    for name, sc in schemes.items():
        if sc.get("type") == "apiKey" and sc.get("in") == "query":
            out.append(Finding("api.key-in-query", f"API key '{name}' is sent in the URL", Severity.LOW, engine, where,
                               "URLs end up in server logs, browser history and Referer headers, leaking the key.",
                               fix="Send API keys in a header (e.g. X-API-Key) instead.", cwe=["CWE-598"], owasp=[A07], confidence="high", tags=["api"]))
        flows = sc.get("flows") or ({sc.get("flow"): {}} if sc.get("flow") else {})
        if "implicit" in flows:
            out.append(Finding("api.oauth-implicit", f"OAuth implicit flow used by '{name}'", Severity.MEDIUM, engine, where,
                               "The implicit flow puts access tokens in URLs and is deprecated by OAuth 2.0 Security BCP.",
                               fix="Use the authorization code flow with PKCE.", cwe=["CWE-522"], owasp=[A07], confidence="high", tags=["api"]))
        if sc.get("type") == "http" and str(sc.get("scheme", "")).lower() == "basic" or sc.get("type") == "basic":
            out.append(Finding("api.basic-auth", f"HTTP Basic authentication ('{name}')", Severity.LOW, engine, where,
                               "Basic auth sends the password with every request and can't be logged out.", fix="Prefer tokens (OAuth 2 / OIDC).",
                               cwe=["CWE-522"], owasp=[A07], confidence="high", tags=["api"]))
    if schemes:
        open_writes = [f"{m.upper()} {p}" for p, m, op, _ in operations(spec) if m in ("post", "put", "patch", "delete") and not requires_auth(spec, op)]
        if open_writes:
            out.append(Finding("api.unauthenticated-writes", f"{len(open_writes)} write endpoint(s) declare no authentication", Severity.HIGH, engine, where,
                               "The spec says anyone can create, change or delete data through these endpoints.",
                               fix="Add a security requirement to each, or confirm in code that they really are meant to be public.",
                               cwe=["CWE-306"], owasp=[A01, "API5:2023 Broken Function Level Authorization"], evidence="; ".join(open_writes[:5]),
                               confidence="medium", tags=["api"]))
    return out


class BuiltinApi(Engine):
    name = "builtin-api"
    kinds = ("url",)
    builtin = True
    weight = 2
    description = "OpenAPI/Swagger review, plus 'does this protected endpoint answer without a token?' checks at 'safe'"

    def configured(self, ctx):
        return bool(ctx.options.get("api_spec"))

    def run(self, ctx: ScanContext) -> list[Finding]:
        src = ctx.options.get("api_spec")
        if not src:
            raise EngineSkipped("no --api-spec given")
        http = SafeHttp(ctx.allowed_hosts or {ctx.target.host}, rate=ctx.rate, max_requests=120)
        spec = load_spec(src, http)
        out = review_spec(spec, src, self.name)
        if ctx.level < Level.SAFE:
            return out
        bases = [b for b in base_urls(spec, ctx.target.url) if (urlparse(b).hostname or "").lower() in http.allowed]
        if not bases:
            ctx.log("  [builtin-api] the spec's servers are outside the scan scope; reviewed the spec only")
            return out
        base = bases[0].rstrip("/")
        checked = 0
        for path, method, op, params in operations(spec):
            if method != "get" or not requires_auth(spec, op) or checked >= 60:
                continue
            url_path, query, ok = path, {}, True
            for prm in params:
                name, where, val = example_for(prm, spec)
                if where == "path":
                    if val is None:
                        ok = False
                        break
                    url_path = url_path.replace("{" + str(name) + "}", str(val))
                elif where == "query" and prm.get("required") and val is not None:
                    query[name] = val
                elif where in ("query", "header") and prm.get("required") and val is None:
                    ok = False
            if not ok:
                continue
            from urllib.parse import urlencode
            url = base + url_path + (("?" + urlencode(query)) if query else "")
            checked += 1
            try:
                r = http.get(url, follow=0)
            except Exception:
                continue
            body = r.text.strip()
            if 200 <= r.status < 300 and body and body not in ("{}", "[]", "null") and "json" in (r.header("content-type") or "json"):
                out.append(Finding("api.auth-not-enforced", f"GET {path} answers without authentication", Severity.HIGH, self.name, url,
                                   "The spec says this endpoint needs authentication, but a request with no token returned data.",
                                   fix="Enforce the authentication middleware on this route (and add a test that a missing token gets 401).",
                                   cwe=["CWE-306"], owasp=[A01, "API2:2023 Broken Authentication"], evidence=body[:120],
                                   confidence="high", tags=["api"]))
        ctx.log(f"  [builtin-api] called {checked} protected GET endpoint(s) without a token")
        return out
