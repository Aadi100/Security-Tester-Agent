"""Deeper API testing: GraphQL, one user reaching another user's data, tampered tokens, data the API shouldn't
return, and (at 'active') rate limits.

Everything at 'safe' reads only: GET requests and GraphQL *queries* (the HTTP client refuses mutations). The
'active' checks send a burst of requests: up to 15 wrong-password logins for your own test account, and 30 quick
GETs to one endpoint, to see whether the API slows them down. Nothing is created, changed or deleted.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urlencode, urljoin, urlparse

from ..models import Finding, Level, Severity
from ..net import SafeHttp
from .base import Engine, EngineSkipped, ScanContext

API1, API2, API3, API4, API8 = ("API1:2023 Broken Object Level Authorization", "API2:2023 Broken Authentication",
                                "API3:2023 Broken Object Property Level Authorization", "API4:2023 Unrestricted Resource Consumption",
                                "API8:2023 Security Misconfiguration")
GQL_PATHS = ("/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/query", "/gql", "/api/gql")
SENSITIVE_KEY = re.compile(r"(?i)^(password|passwd|password_?hash|pass_?hash|hash|salt|ssn|social_?security(_number)?|"
                           r"credit_?card|card_?number|cvv|cvc|secret|client_?secret|private_?key|api_?key|reset_?token|"
                           r"otp_?secret|mfa_?secret|totp_?secret|refresh_?token)$")
PRIVATE_NAMES = re.compile(r"(?i)(user|account|customer|order|invoice|payment|member|admin|profile|employee|patient)")
INTROSPECTION = ("query { __schema { queryType { name } types { name kind fields { name args { name type { kind name "
                 "ofType { kind name ofType { kind name } } } } type { kind name ofType { kind name ofType { kind name } } } } } } }")
IDS_TO_TRY = ("1", "2", "3", "4", "5")


def _F(rule, title, sev, loc, why, fix, cwe, owasp, ev="", conf="high") -> Finding:
    return Finding(rule_id=f"api.{rule}", title=title, severity=sev, engine="builtin-apitest", location=loc, description=why,
                   fix=fix, cwe=[cwe], owasp=[owasp], evidence=str(ev)[:200], confidence=conf, tags=["api"])


def _json(resp):
    try:
        return json.loads(resp.text)
    except (ValueError, AttributeError):
        return None


def sensitive_keys(obj, path="", found=None, depth=0) -> list[str]:
    found = found if found is not None else []
    if depth > 6 or len(found) > 10:
        return found
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else str(k)
            if SENSITIVE_KEY.match(str(k)) and v not in (None, "", [], {}):
                found.append(p)
            sensitive_keys(v, p, found, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:20]:
            sensitive_keys(v, path + "[]", found, depth + 1)
    return found


def _unwrap(t: dict | None) -> tuple[str | None, bool]:
    """(type name, is a list) from an introspection type reference."""
    is_list = False
    while t and t.get("kind") in ("NON_NULL", "LIST"):
        is_list = is_list or t.get("kind") == "LIST"
        t = t.get("ofType")
    return (t or {}).get("name"), is_list


def jwt_variants(token: str) -> dict[str, str]:
    """Copies of a JWT that a correct server must reject: unsigned (alg=none) and with a broken signature."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()
    try:
        head = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
    except ValueError:
        return {}
    out = {"alg-none": f"{b64({**head, 'alg': 'none'})}.{parts[1]}."}
    sig = parts[2]
    if sig:
        flipped = sig[:-2] + ("A" if sig[-2] != "A" else "B") + sig[-1]
        out["bad-signature"] = f"{parts[0]}.{parts[1]}.{flipped}"
    return out


class BuiltinApiTest(Engine):
    name = "builtin-apitest"
    kinds = ("url",)
    builtin = True
    min_level = Level.SAFE
    weight = 3
    description = ("Deeper API tests: GraphQL (introspection, data without login, batching), one user reaching another's "
                   "data, tampered JWTs, sensitive fields in responses; rate limits at 'active'")

    def run(self, ctx: ScanContext) -> list[Finding]:
        t = ctx.target
        o = ctx.options
        hosts = ctx.allowed_hosts or {t.host}
        self.anon = SafeHttp(hosts, rate=ctx.rate, max_requests=int(o.get("apitest_budget", 250)))
        self.sessions = o.get("auth_sessions") or []
        self._clients: dict[int, SafeHttp] = {}
        self.base = f"{urlparse(t.url).scheme}://{urlparse(t.url).netloc}"
        self.notes = o.setdefault("engine_notes", [])
        out: list[Finding] = []
        out += self.graphql(ctx)
        out += self.rest_cross_user(ctx)
        out += self.jwt_tamper(ctx)
        if ctx.level >= Level.ACTIVE:
            out += self.rate_limits(ctx)
        return out

    # ------------------------------------------------------------ helpers
    def _who(self, s) -> str:
        return s.profile.name

    def _marker(self, s) -> str | None:
        return s.profile.marker or s.profile.username

    def h(self, s) -> SafeHttp:
        """This engine's own client for a session: same cookies and headers, its own request budget."""
        if id(s) not in self._clients:
            c = s.http.clone()
            c.max_requests = 200
            self._clients[id(s)] = c
        return self._clients[id(s)]

    # ------------------------------------------------------------ GraphQL
    def find_graphql(self, ctx) -> str | None:
        given = ctx.options.get("graphql_url")
        if given and (urlparse(given).hostname or "").lower() not in self.anon.allowed:
            self.notes.append(f"The GraphQL endpoint {given} is outside the scan's scope, so it wasn't tested.")
            return None
        cands = [given] if given else [self.base + p for p in GQL_PATHS]
        http = self.h(self.sessions[0]) if self.sessions else self.anon
        for url in cands:
            try:
                r = http.graphql(url, {"query": "{ __typename }"})
            except Exception:  # noqa: BLE001
                continue
            d = _json(r)
            if r.status < 500 and isinstance(d, dict) and ("data" in d or "errors" in d):
                return url
        return None

    def graphql(self, ctx) -> list[Finding]:
        url = self.find_graphql(ctx)
        if not url:
            return []
        ctx.log(f"  [builtin-apitest] GraphQL endpoint at {url}")
        out = []
        r = self.anon.graphql(url, {"query": INTROSPECTION})
        schema = ((_json(r) or {}).get("data") or {}).get("__schema") if r.status < 400 else None
        if not schema and self.sessions:
            schema = ((_json(self.h(self.sessions[0]).graphql(url, {"query": INTROSPECTION})) or {}).get("data") or {}).get("__schema")
            who = "logged-in users"
        else:
            who = "anyone"
        if schema:
            out.append(_F("graphql-introspection", f"GraphQL schema is open to {who} (introspection)", Severity.MEDIUM if who == "anyone" else Severity.LOW,
                          url, "The full list of queries, types and fields is handed out, which maps the API for an attacker.",
                          "Turn off introspection in production (most servers have a setting), or limit it to developers.",
                          "CWE-200", API8))
        r = self.anon.graphql(url, {"query": "{ __typenam }"})
        msg = json.dumps((_json(r) or {}).get("errors") or "")
        if "Did you mean" in msg:
            out.append(_F("graphql-suggestions", "GraphQL suggests field names in error messages", Severity.LOW, url,
                          "Even with introspection off, 'Did you mean…' hints let attackers rebuild the schema field by field.",
                          "Turn off field suggestions in production.", "CWE-209", API8, ev=msg[:150], conf="high"))
        try:
            g = self.anon.get(url + "?" + urlencode({"query": "{ __typename }"}), follow=0)
            if g.status == 200 and ((_json(g) or {}).get("data") or {}).get("__typename"):
                out.append(_F("graphql-get", "GraphQL answers queries sent with GET", Severity.LOW, url,
                              "If mutations are also accepted over GET, a link on another site can make a logged-in user's browser change data (CSRF).",
                              "Accept only POST with Content-Type application/json, at least for mutations.", "CWE-352", API8, conf="medium"))
        except Exception:  # noqa: BLE001
            pass
        r = self.anon.graphql(url, [{"query": "{ __typename }"}, {"query": "{ __typename }"}])
        if isinstance(_json(r), list):
            out.append(_F("graphql-batching", "GraphQL accepts batches of queries in one request", Severity.LOW, url,
                          "One HTTP request can carry hundreds of queries (for example login or code guesses), slipping past per-request rate limits.",
                          "Turn off batching, or cap the batch size and count each query against the rate limit.", "CWE-770", API4))
        if schema:
            out += self.graphql_data(url, schema)
        return out

    def graphql_data(self, url: str, schema: dict) -> list[Finding]:
        out = []
        types = {t.get("name"): t for t in schema.get("types") or [] if t.get("name")}
        qname = (schema.get("queryType") or {}).get("name") or "Query"
        query = types.get(qname) or {}

        def scalars(tname):
            fs = []
            for f in (types.get(tname) or {}).get("fields") or []:
                n, _ = _unwrap(f.get("type"))
                if (types.get(n) or {}).get("kind") in ("SCALAR", "ENUM") or n in ("ID", "String", "Int", "Float", "Boolean"):
                    fs.append(f["name"])
            return fs[:12]
        # sensitive fields anywhere in the schema
        leaks = [f"{tn}.{f['name']}" for tn, tdef in types.items() if not tn.startswith("__")
                 for f in tdef.get("fields") or [] if SENSITIVE_KEY.match(f.get("name", ""))]
        # top-level queries without required arguments: does private data come back without logging in?
        for f in (query.get("fields") or [])[:40]:
            if f["name"].startswith("__") or any((a.get("type") or {}).get("kind") == "NON_NULL" for a in f.get("args") or []):
                continue
            tname, _ = _unwrap(f.get("type"))
            cols = scalars(tname)
            if not cols:
                continue
            q = f"{{ {f['name']} {{ {' '.join(cols)} }} }}"
            d = _json(self.anon.graphql(url, {"query": q})) or {}
            val = (d.get("data") or {}).get(f["name"])
            if not val:
                continue
            hidden = sensitive_keys(val)
            if hidden:
                out.append(_F("graphql-sensitive-field", f"GraphQL query {f['name']} returns {hidden[0].split('.')[-1]} to anyone",
                              Severity.CRITICAL, url, "Data like password hashes or secrets comes back without logging in.",
                              "Remove the field from the schema, or check permissions on the field itself, not only the query.",
                              "CWE-200", API3, ev=f"{f['name']}: {', '.join(sorted(set(h.split('.')[-1] for h in hidden)))}"))
            elif PRIVATE_NAMES.search(f["name"]) or PRIVATE_NAMES.search(tname or ""):
                out.append(_F("graphql-no-auth", f"GraphQL query {f['name']} returns data without logging in", Severity.HIGH, url,
                              f"An anonymous request got {tname} records back.", "Require authentication in the resolver (or a directive) for this query.",
                              "CWE-306", API2, ev=json.dumps(val)[:120]))
        if leaks and not any(x.rule_id == "api.graphql-sensitive-field" for x in out):
            out.append(_F("graphql-sensitive-schema", f"GraphQL schema has sensitive fields ({', '.join(leaks[:3])})", Severity.MEDIUM, url,
                          "Fields that hold secrets are part of the public API; one missing permission check exposes them.",
                          "Keep secrets out of the GraphQL types entirely.", "CWE-213", API3, conf="medium"))
        # one user reading another user's objects through queries like order(id: …)
        if len(self.sessions) >= 2:
            for f in (query.get("fields") or [])[:40]:
                args = f.get("args") or []
                req = [a for a in args if (a.get("type") or {}).get("kind") == "NON_NULL"]
                if len(req) != 1 or not re.search(r"(?i)^id$|Id$", req[0].get("name", "")):
                    continue
                tname, _ = _unwrap(f.get("type"))
                cols = scalars(tname)
                if not cols:
                    continue
                out += self._cross_user(f"GraphQL {f['name']}(id)", url, lambda s, i: self.h(s).graphql(
                    url, {"query": f'{{ {f["name"]}({req[0]["name"]}: "{i}") {{ {" ".join(cols)} }} }}'}))
        return out

    # ------------------------------------------------------------ cross-user access
    def _cross_user(self, what: str, where: str, fetch) -> list[Finding]:
        """For ids 1-5, ask as each user; report when a user gets back an object that carries another user's marker."""
        out = []
        for a in self.sessions:
            for b in self.sessions:
                if a is b or not self._marker(b) or not self._marker(a):
                    continue
                for i in IDS_TO_TRY:
                    try:
                        r = fetch(a, i)
                    except Exception:  # noqa: BLE001
                        break
                    if r.status != 200 or self._marker(b) not in r.text or self._marker(a) in r.text:
                        continue
                    out.append(_F("bola", f"{self._who(a)} can read {self._who(b)}'s data through {what}", Severity.HIGH, where,
                                  f"Logged in as {self._who(a)}, asking for id {i} returned an object that belongs to {self._who(b)}. "
                                  "Any user can read others' records by changing the id (broken object level authorization, IDOR).",
                                  "Check that the logged-in user owns (or may see) the object before returning it, in every handler.",
                                  "CWE-639", API1, ev=r.text[:150]))
                    return out
        return out

    def rest_cross_user(self, ctx) -> list[Finding]:
        spec_src = ctx.options.get("api_spec")
        if not spec_src or len(self.sessions) < 2:
            if spec_src and len(self.sessions) < 2:
                self.notes.append("Add a second test login to check whether one user can read another user's data through the API.")
            return []
        from .builtin_api import base_urls, load_spec, operations
        try:
            spec = load_spec(spec_src, self.anon)
        except Exception as e:  # noqa: BLE001
            self.notes.append(f"The API spec couldn't be read for the cross-user test: {e}")
            return []
        bases = [b for b in base_urls(spec, ctx.target.url) if (urlparse(b).hostname or "").lower() in self.anon.allowed]
        if not bases:
            return []
        base = bases[0].rstrip("/")
        out, tried, seen_bodies = [], 0, []
        for path, method, op, params in operations(spec):
            pp = [p for p in params if p.get("in") == "path"]
            if method != "get" or len(pp) != 1 or tried >= 25:
                continue
            tried += 1
            name = pp[0].get("name")
            out += self._cross_user(f"GET {path}", base + path,
                                    lambda s, i, path=path, name=name: self._get(s, base + path.replace("{" + name + "}", i), seen_bodies))
        # anything the logged-in API calls returned that it shouldn't
        for url, body in seen_bodies[:60]:
            keys = sensitive_keys(_json_text(body))
            if keys:
                out.append(_F("sensitive-field", f"API response includes {keys[0].split('.')[-1].split('[')[0]}", Severity.HIGH,
                              url, "The response carries data the app never needs to show, such as password hashes or secrets.",
                              "Return only the fields the client needs (use a response schema or serializer allow-list).",
                              "CWE-213", API3, ev=", ".join(sorted(set(k.split('.')[-1] for k in keys)))))
                break
        ctx.log(f"  [builtin-apitest] tried {tried} API path(s) as each of {len(self.sessions)} users")
        return out

    def _get(self, s, url, log):
        r = self.h(s).get(url, follow=0)
        if r.status == 200:
            log.append((url, r.text))
        return r

    # ------------------------------------------------------------ JWT
    def jwt_tamper(self, ctx) -> list[Finding]:
        out = []
        for s in self.sessions:
            auth = s.http.headers.get(s.profile.header_name or "Authorization", "")
            tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if tok.count(".") != 2:
                continue
            url = s.profile.check_url
            if not url:
                self.notes.append(f"Add check_url to the {s.profile.name} login to test whether forged tokens are refused.")
                continue
            ok = self.h(s).get(url, follow=0)
            plain = self.anon.get(url, follow=0)
            if ok.status != 200 or plain.status == 200:
                continue                             # can't tell accepted from rejected on this URL
            for kind, forged in jwt_variants(tok).items():
                r = self.anon.request(url, "GET", follow=0, headers={s.profile.header_name or "Authorization": f"Bearer {forged}"})
                if r.status == 200 and (not s.profile.success_text or s.profile.success_text in r.text):
                    title = ("API accepts unsigned tokens (alg=none)" if kind == "alg-none" else "API accepts tokens with a wrong signature")
                    out.append(_F(f"jwt-{kind}", title, Severity.CRITICAL, url,
                                  "A token anyone can write was accepted, so attackers can log in as any user by editing the token's claims.",
                                  "Verify the signature with a fixed algorithm list (for example algorithms=['RS256']) and reject 'none'.",
                                  "CWE-347", API2))
            break
        return out

    # ------------------------------------------------------------ rate limits (active only)
    def rate_limits(self, ctx) -> list[Finding]:
        out = []
        profs = [s.profile for s in self.sessions if s.profile.type in ("form", "json") and s.profile.login_url]
        if profs:
            p = profs[0]
            from ..auth import login
            h = SafeHttp(self.anon.allowed, rate=max(ctx.rate, 5), max_requests=40)
            statuses = []
            for _ in range(15):
                try:
                    if p.type == "json":
                        r = h.post(p.login_url, json_body={p.username_field: p.username, p.password_field: "secagent-wrong-password-0"})
                    else:
                        r = h.post(p.login_url, data={p.username_field: p.username, p.password_field: "secagent-wrong-password-0"})
                except Exception:  # noqa: BLE001
                    break
                statuses.append(r.status)
                low = r.text.lower()
                if r.status == 429 or r.header("retry-after") or any(w in low for w in ("too many", "locked", "captcha", "try again later")):
                    break
            limited = any(x == 429 for x in statuses) or len(statuses) < 15
            if not limited and len(statuses) == 15:
                out.append(_F("no-login-rate-limit", "Login has no rate limit", Severity.MEDIUM, p.login_url,
                              "15 wrong passwords in a row for the same account were all processed without a slowdown, lockout or "
                              "CAPTCHA, so passwords can be guessed at full speed.",
                              "Limit failed logins per account and per IP (for example 5 per minute), with a growing delay or CAPTCHA.",
                              "CWE-307", API4))
            try:
                login(p, self.anon.allowed, ctx.rate)
            except Exception:  # noqa: BLE001
                self.notes.append(f"After the login rate-limit test the {p.name} test account couldn't sign in; it may be locked for a while.")
        target = (self.sessions[0].profile.check_url if self.sessions else None) or ctx.target.url
        src = self.h(self.sessions[0]) if self.sessions else self.anon
        h = SafeHttp(self.anon.allowed, rate=20, max_requests=35, cookies=src.cookies, headers=src.headers)
        codes, headers = [], False
        for _ in range(30):
            try:
                r = h.get(target, follow=0)
            except Exception:  # noqa: BLE001
                break
            codes.append(r.status)
            headers = headers or any(r.header(x) for x in ("ratelimit-limit", "x-ratelimit-limit", "ratelimit-policy", "retry-after"))
            if r.status == 429:
                break
        if len(codes) == 30 and 429 not in codes and not headers:
            out.append(_F("no-api-rate-limit", "No rate limit seen on the API", Severity.LOW, target,
                          "30 requests in a few seconds were all answered, with no 429 and no rate-limit headers.",
                          "Add a rate limit (per user and per IP) at the gateway or in the app, and send RateLimit headers.",
                          "CWE-770", API4, conf="medium"))
        return out


def _json_text(body: str):
    try:
        return json.loads(body)
    except ValueError:
        return None
