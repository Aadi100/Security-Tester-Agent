"""Logged-in scanning: auth profiles and the login step.

Profiles live in secagent-auth.toml. Passwords and tokens are NEVER written in that file: each profile names
an environment variable that holds the secret, so the file can be committed and shared safely.

    [[auth]]
    name = "alice"                                  # label used in reports
    host = "staging.myshop.com"                     # must also be in secagent-scope.toml
    type = "form"                                   # form | json | bearer | header | cookie | basic
    login_url = "https://staging.myshop.com/login"
    username = "alice@example.com"
    password_env = "SECAGENT_PW_ALICE"              # export SECAGENT_PW_ALICE=...   (never in the file)
    username_field = "email"                        # form/json field names (defaults: username, password)
    password_field = "password"
    check_url = "https://staging.myshop.com/account"
    success_text = "Sign out"                       # text only a logged-in user sees on check_url
    logout_url = "https://staging.myshop.com/logout"  # optional: lets secagent test that logout really ends the session
    exclude = ["/account/delete", "/billing"]       # paths the crawler must never open

Add a second profile (a different user) to test whether one user can see another user's data.
"""
from __future__ import annotations

import base64
import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse

from .net import SafeHttp

AUTH_TYPES = ("form", "json", "bearer", "header", "cookie", "basic")
SECRET_KEYS = ("password", "token", "secret", "api_key", "apikey", "cookie_value")


class AuthError(Exception):
    pass


@dataclass
class AuthProfile:
    name: str
    host: str
    type: str
    login_url: str | None = None
    username: str | None = None
    password_env: str | None = None
    username_field: str = "username"
    password_field: str = "password"
    extra_fields: dict = field(default_factory=dict)
    token_env: str | None = None
    token_path: str = "access_token"          # json login: where the token is in the response
    header_name: str = "Authorization"
    cookie_name: str | None = None
    check_url: str | None = None
    success_text: str | None = None
    logout_url: str | None = None
    logout_method: str = "GET"
    exclude: list[str] = field(default_factory=list)
    marker: str | None = None                 # text that identifies this user's data (default: username)

    def secret(self, env_name: str | None, what: str) -> str:
        if not env_name:
            raise AuthError(f"profile '{self.name}': set {what}_env to the name of an environment variable")
        val = os.environ.get(env_name)
        if not val:
            raise AuthError(f"profile '{self.name}': environment variable {env_name} is not set")
        return val

    @property
    def identity(self) -> str | None:
        return self.marker or self.username


def load_profiles(path: str | None) -> list[AuthProfile]:
    if path is None:
        cand = Path.cwd() / "secagent-auth.toml" if os.path.exists(".") else None
        if not cand or not cand.exists():
            return []
        path = str(cand)
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    out = []
    for i, item in enumerate(data.get("auth", [])):
        bad = [k for k in item if k.lower() in SECRET_KEYS]
        if bad:
            raise AuthError(f"{path}: '{bad[0]}' must not be written in the file; put it in an environment variable "
                            f"and set {bad[0]}_env = \"VAR_NAME\" instead")
        typ = str(item.get("type", "form")).lower()
        if typ not in AUTH_TYPES:
            raise AuthError(f"{path}: unknown auth type {typ!r}; use one of {', '.join(AUTH_TYPES)}")
        host = str(item.get("host") or urlparse(item.get("login_url") or item.get("check_url") or "").hostname or "")
        if not host:
            raise AuthError(f"{path}: profile #{i + 1} needs host")
        known = AuthProfile.__dataclass_fields__
        kw = {k: v for k, v in item.items() if k in known}
        kw.update(name=str(item.get("name") or f"user{i + 1}"), host=host.lower(), type=typ)
        out.append(AuthProfile(**kw))
    return out


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "button", "select", "textarea") and self._cur is not None and a.get("name"):
            self._cur["inputs"].append({"name": a["name"], "type": a.get("type", "text").lower(), "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def parse_forms(html: str) -> list[dict]:
    p = _Forms()
    try:
        p.feed(html)
    except Exception:
        pass
    return p.forms


def _dig(obj, path: str):
    for part in path.split("."):
        if isinstance(obj, list) and part.isdigit():
            obj = obj[int(part)]
        elif isinstance(obj, dict):
            obj = obj.get(part)
        else:
            return None
    return obj


@dataclass
class Session:
    profile: AuthProfile
    http: SafeHttp
    pre_login_cookies: dict = field(default_factory=dict)
    login_set_cookies: list[str] = field(default_factory=list)
    token: str | None = None

    def auth_headers(self) -> dict[str, str]:
        """Headers that carry this session, for engines like ZAP and Nuclei."""
        h = dict(self.http.headers)
        if self.http.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.http.cookies.items())
        return h


def logged_in(http: SafeHttp, p: AuthProfile) -> bool:
    if not p.check_url:
        return True
    r = http.get(p.check_url)
    if r.status >= 400:
        return False
    if p.success_text:
        return p.success_text in r.text
    # without a success text: assume logged in if we were not bounced back to the login page
    return not (p.login_url and urlparse(r.url).path == urlparse(p.login_url).path)


def login(p: AuthProfile, allowed_hosts: set[str], rate: float = 4.0, max_requests: int = 200) -> Session:
    http = SafeHttp(allowed_hosts | {p.host}, rate=rate, max_requests=max_requests)
    sess = Session(p, http)
    if p.type in ("bearer", "header", "cookie", "basic"):
        if p.type == "basic":
            raw = f"{p.username}:{p.secret(p.password_env, 'password')}".encode()
            http.headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        else:
            tok = p.secret(p.token_env, "token")
            if p.type == "bearer":
                http.headers[p.header_name] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
                sess.token = tok.split()[-1]
            elif p.type == "header":
                http.headers[p.header_name] = tok
            else:
                if not p.cookie_name:
                    raise AuthError(f"profile '{p.name}': cookie auth needs cookie_name")
                http.cookies[p.cookie_name] = tok
    elif p.type == "form":
        if not p.login_url:
            raise AuthError(f"profile '{p.name}': form login needs login_url")
        page = http.get(p.login_url)
        sess.pre_login_cookies = dict(http.cookies)
        forms = parse_forms(page.text)
        form = next((f for f in forms if any(i["type"] == "password" or i["name"] == p.password_field for i in f["inputs"])), None)
        if form is None:
            raise AuthError(f"profile '{p.name}': no login form with a password field on {p.login_url} "
                            "(a JavaScript-only login page needs type = \"json\" or a token instead)")
        data = {i["name"]: i["value"] for i in form["inputs"] if i["type"] not in ("submit", "button", "checkbox", "password")}
        data.update({p.username_field: p.username or "", p.password_field: p.secret(p.password_env, "password")})
        data.update(p.extra_fields)
        before = len(http.set_cookie_log)
        http.post(urljoin(page.url, form["action"] or page.url), data=data)
        sess.login_set_cookies = http.set_cookie_log[before:]
    elif p.type == "json":
        if not p.login_url:
            raise AuthError(f"profile '{p.name}': json login needs login_url")
        sess.pre_login_cookies = dict(http.cookies)
        body = {p.username_field: p.username or "", p.password_field: p.secret(p.password_env, "password"), **p.extra_fields}
        before = len(http.set_cookie_log)
        r = http.post(p.login_url, json_body=body)
        sess.login_set_cookies = http.set_cookie_log[before:]
        try:
            tok = _dig(json.loads(r.text), p.token_path)
        except ValueError:
            tok = None
        if isinstance(tok, str) and tok:
            http.headers[p.header_name] = f"Bearer {tok}"
            sess.token = tok
        elif not http.cookies:
            raise AuthError(f"profile '{p.name}': login answered {r.status} with no token at '{p.token_path}' and no cookie")
    if not logged_in(http, p):
        raise AuthError(f"profile '{p.name}': login did not work (check_url did not show the logged-in text). "
                        "Check the username, the password variable and success_text.")
    return sess


AUTH_TEMPLATE = """# secagent logged-in scanning. NEVER put passwords or tokens in this file:
# each profile names an environment variable that holds the secret.
# The host must also be listed in secagent-scope.toml, and scans need --level safe or active.
# Use test accounts on a staging site where you can.

[[auth]]
name = "alice"
host = "localhost"
type = "form"                         # form | json | bearer | header | cookie | basic
login_url = "http://localhost:3000/login"
username = "alice@example.com"
password_env = "SECAGENT_PW_ALICE"    # export SECAGENT_PW_ALICE='...'
username_field = "email"
password_field = "password"
check_url = "http://localhost:3000/account"
success_text = "Sign out"
logout_url = "http://localhost:3000/logout"
exclude = ["/account/delete"]

# A second user lets secagent check whether one user can open another user's pages (IDOR / BOLA).
# [[auth]]
# name = "bob"
# host = "localhost"
# type = "form"
# login_url = "http://localhost:3000/login"
# username = "bob@example.com"
# password_env = "SECAGENT_PW_BOB"
# username_field = "email"
# check_url = "http://localhost:3000/account"
# success_text = "Sign out"

# Token-based API example:
# [[auth]]
# name = "api"
# host = "api.example.com"
# type = "bearer"
# token_env = "SECAGENT_API_TOKEN"
# check_url = "https://api.example.com/v1/me"
"""


def decode_jwt(token: str) -> tuple[dict, dict] | None:
    parts = token.split(".")
    if len(parts) != 3 or not re.match(r"^eyJ", parts[0]):
        return None
    try:
        dec = lambda s: json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
        return dec(parts[0]), dec(parts[1])
    except (ValueError, json.JSONDecodeError):
        return None
