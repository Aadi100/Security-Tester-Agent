"""Deliberately vulnerable test targets used by `secagent selftest` and the unit tests.

Everything here is fake: made-up users, made-up keys that only look like real ones. The web app runs on a
random local port for a few minutes at most.
"""
from __future__ import annotations

import http.server
import base64
import html
import json
import os
import plistlib
import secrets
import shutil
import struct
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .engines.axml import encode

# Fake credentials shaped like real ones so secret scanners recognise them. None of them work anywhere.
FAKE_AWS_ID = "AKIA" + "Z7XQ2M4P6RTV9WKD"
FAKE_AWS_SECRET = "q8Vt2kR9mXw4Lp7Zs1Nf6Hj3Bd5Gc0Ye" + "Ta2Uv8Qx"
FAKE_GITHUB = "ghp_" + "R4nd0mF4k3T0k3nF0rS3c4g3ntT3st1ng9"
FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"

VULN_FILES = {
    "app.py": '''from flask import Flask, request
import os, sqlite3, subprocess, pickle, yaml, requests, hashlib
app = Flask(__name__)
app.config["DEBUG"] = True

@app.route("/user")
def user():
    uid = request.args.get("id")
    db = sqlite3.connect("app.db").cursor()
    db.execute("SELECT * FROM users WHERE id = " + uid)
    os.system("ping -c1 " + request.args["host"])
    requests.get(request.args.get("url"), verify=False)
    return open(request.args["file"]).read()

def load(blob, path):
    data = pickle.loads(blob)
    cfg = yaml.load(open(path))
    subprocess.run(path, shell=True)
    return hashlib.md5(blob).hexdigest()
''',
    "web/server.js": '''const express = require("express");
const { exec } = require("child_process");
const app = express();
app.get("/x", (req, res) => {
  exec("ls " + req.query.dir);
  db.query(`SELECT * FROM items WHERE name = '${req.query.name}'`);
  res.send("<p>Hello " + req.query.q + "</p>");
});
document.getElementById("out").innerHTML = location.hash;
''',
    "config/settings.py": f'AWS_ACCESS_KEY_ID = "{FAKE_AWS_ID}"\nAWS_SECRET_ACCESS_KEY = "{FAKE_AWS_SECRET}"\n',
    "requirements.txt": "Django==2.2.0\nrequests==2.19.0\nPyYAML==5.3\nJinja2==2.10\n",
    "package.json": '{"name":"demo","version":"1.0.0","dependencies":{"lodash":"4.17.15","minimist":"1.2.5"}}\n',
    "package-lock.json": json.dumps({"name": "demo", "version": "1.0.0", "lockfileVersion": 3, "requires": True, "packages": {
        "": {"name": "demo", "version": "1.0.0", "dependencies": {"lodash": "4.17.15", "minimist": "1.2.5"}},
        "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
        "node_modules/minimist": {"version": "1.2.5", "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz"}}}, indent=1),
    "Dockerfile": "FROM python:latest\nRUN curl -fsSL https://example.com/install.sh | sh\nENV DB_PASSWORD=hunter2hunter2\nADD . /app\nCMD [\"python\", \"app.py\"]\n",
    "k8s/deploy.yaml": """apiVersion: apps/v1
kind: Deployment
metadata: {name: demo}
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: demo
          image: demo:latest
          securityContext: {privileged: true, allowPrivilegeEscalation: true}
""",
    "infra/main.tf": """resource "aws_s3_bucket_acl" "data" {
  bucket = "demo-data"
  acl    = "public-read"
}
resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "main" {
  publicly_accessible = true
  storage_encrypted   = false
}
""",
    ".github/workflows/ci.yml": """on: [issues]
permissions: write-all
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - uses: some-org/greeter@v1
      - run: echo "Thanks for ${{ github.event.issue.title }}"
""",
}


def make_vulnerable_repo(dest: str | None = None, git: bool = True) -> str:
    d = dest or tempfile.mkdtemp(prefix="secagent-fixture-")
    for path, content in VULN_FILES.items():
        full = os.path.join(d, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(content)
    if git and shutil.which("git"):
        env = {**os.environ, "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
               "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
        run = lambda *a: subprocess.run(["git", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", *a],
                                        cwd=d, env=env, capture_output=True)
        run("init", "-q")
        # a secret that was committed and later "removed": only history scanners can still see it
        with open(os.path.join(d, "deploy.sh"), "w") as fh:
            fh.write(f'export GITHUB_TOKEN="{FAKE_GITHUB}"\nexport STRIPE_KEY="{FAKE_STRIPE}"\n')
        run("add", "-A"); run("commit", "-qm", "initial")
        os.remove(os.path.join(d, "deploy.sh"))
        run("add", "-A"); run("commit", "-qm", "remove deploy script")
    return d


# ---------------------------------------------------------------- vulnerable web app

USERS = {"alice@example.com": "alice-pass-123", "bob@example.com": "bob-pass-456"}
ORDERS = {"1": "alice@example.com", "2": "bob@example.com"}
SPEC = {
    "openapi": "3.0.3", "info": {"title": "Demo API", "version": "1"}, "servers": [{"url": "/"}],
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"},
                                       "key": {"type": "apiKey", "in": "query", "name": "api_key"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/api/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}],
                                    "responses": {"200": {"description": "user"}}}},
        "/api/health": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}},
        "/api/users": {"post": {"security": [], "responses": {"201": {"description": "created"}}}},
    },
}
SPEC["paths"]["/api/v2/products"] = {"get": {"security": [], "responses": {"200": {"description": "products"}}}}
SPEC["paths"]["/api/admin/users"] = {"get": {"responses": {"200": {"description": "every user (admins only)"}}}}
SPEC["paths"]["/api/orders/{id}"] = {"get": {"parameters": [{"name": "id", "in": "path", "required": True,
                                                              "schema": {"type": "integer", "example": 1}}],
                                             "responses": {"200": {"description": "one order"}}}}
JWT_SECRET = b"demo-shop-signing-key"
GQL_TYPES = {
    "Query": [("users", "LIST", "User", []), ("order", "OBJECT", "Order", [("id", "ID")]), ("products", "LIST", "Product", [])],
    "User": [("id", "SCALAR", "ID", []), ("email", "SCALAR", "String", []), ("passwordHash", "SCALAR", "String", [])],
    "Order": [("id", "SCALAR", "ID", []), ("item", "SCALAR", "String", []), ("ownerEmail", "SCALAR", "String", [])],
    "Product": [("id", "SCALAR", "ID", []), ("name", "SCALAR", "String", []), ("price", "SCALAR", "Float", [])],
}


def _gql_type(kind, name):
    if kind == "LIST":
        return {"kind": "LIST", "name": None, "ofType": {"kind": "OBJECT", "name": name, "ofType": None}}
    return {"kind": kind, "name": name, "ofType": None}


def gql_schema() -> dict:
    types = [{"kind": "OBJECT", "name": t, "fields": [
        {"name": f, "args": [{"name": a, "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": at, "ofType": None}}}
                             for a, at in args], "type": _gql_type(k, tn)} for f, k, tn, args in fs]} for t, fs in GQL_TYPES.items()]
    return {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": None, "types": types}}}


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def make_jwt(email: str) -> str:
    import hashlib
    import hmac
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps({"sub": email, "exp": 4102444800}).encode())
    sig = _b64(hmac.new(JWT_SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def read_jwt(token: str) -> str | None:
    """Bug on purpose: a token whose header says alg=none is trusted without a signature."""
    import hashlib
    import hmac
    try:
        head, body, sig = token.split(".")
        pad = lambda x: x + "=" * (-len(x) % 4)
        h = json.loads(base64.urlsafe_b64decode(pad(head)))
        claims = json.loads(base64.urlsafe_b64decode(pad(body)))
    except Exception:
        return None
    if str(h.get("alg", "")).lower() == "none":
        return claims.get("sub")
    good = _b64(hmac.new(JWT_SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return claims.get("sub") if hmac.compare_digest(good, sig) else None


def gql_answer(q: str, user: str | None) -> dict:
    import re as _re
    q = q or ""
    if _re.match(r"^\s*mutation\b", q):
        return {"errors": [{"message": "mutations are not part of the demo"}]}
    if "__schema" in q:
        return gql_schema()
    if _re.search(r"\b__typenam\b", q):
        return {"errors": [{"message": 'Cannot query field "__typenam" on type "Query". Did you mean "__typename"?'}]}
    data = {}
    for alias, field, args, sel in _re.findall(r"(?:(\w+)\s*:\s*)?\b(users|order|products|__typename)\b\s*(\([^)]*\))?\s*(\{[^}]*\})?", q):
        key = alias or field
        cols = _re.findall(r"\w+", sel or "")
        pick = lambda row: {c: row.get(c) for c in cols if c in row}
        if field == "__typename":
            data[key] = "Query"
        elif field == "users":                   # bug: no login needed, and the hash comes back too
            data[key] = [pick({"id": str(i), "email": e, "passwordHash": "$2b$12$" + _b64(e.encode())[:20]})
                         for i, e in enumerate(USERS, 1)]
        elif field == "products":
            data[key] = [pick({"id": "1", "name": "widget", "price": 9.5})]
        elif field == "order":                   # bug: any logged-in user can read any order
            if not user:
                return {"errors": [{"message": "not authenticated"}], "data": None}
            oid = (_re.search(r"id\s*:\s*\"?(\w+)", args or "") or [None, ""])[1]
            owner = ORDERS.get(oid)
            data[key] = pick({"id": oid, "item": "2 x widget", "ownerEmail": owner}) if owner else None
    return {"data": data}


PAGE = """<!doctype html><html><head><title>Demo shop</title>
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script></head>
<body><h1>Demo shop</h1><a href="/login">Log in</a> <a href="/go?next=/login">Continue</a> <a href="/item?id=1">Widget</a><form action="/login" method="post"><input type="password" name="password"></form></body></html>"""


def _handler_factory(state):
    class H(http.server.BaseHTTPRequestHandler):
        server_version = "Apache/2.4.29 (Ubuntu)"

        def log_message(self, *a):
            pass

        def _sid(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sid":
                    return v
            return None

        def _user(self):
            return state["sessions"].get(self._sid() or "")

        def _bearer(self):
            auth = self.headers.get("Authorization") or ""
            return read_jwt(auth[7:].strip()) if auth.lower().startswith("bearer ") else None

        def _send(self, code, body="", ctype="text/html", headers=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("X-Powered-By", "PHP/7.2.1")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _redirect(self, to, headers=None):
            self._send(302, "", headers={"Location": to, **(headers or {})})

        def do_GET(self):
            u = urlparse(self.path)
            p = u.path
            user = self._user()
            if p == "/":
                h = {} if self._sid() else {"Set-Cookie": f"sid={secrets.token_hex(8)}; Path=/"}
                return self._send(200, PAGE, headers=h)
            if p == "/login":
                h = {} if self._sid() else {"Set-Cookie": f"sid={secrets.token_hex(8)}; Path=/"}
                return self._send(200, '<form method="post" action="/login"><input type="hidden" name="csrf" value="x1">'
                                       '<input name="email"><input type="password" name="password"><button>Log in</button></form>', headers=h)
            if p == "/go":               # bug: redirects anywhere (open redirect)
                return self._redirect(parse_qs(u.query).get("next", ["/"])[0])
            if p == "/item":             # bug: a non-numeric id crashes with a Python traceback
                iid = parse_qs(u.query).get("id", ["1"])[0]
                if not iid.isdigit():
                    return self._send(500, "<pre>Traceback (most recent call last):\n  File \"/srv/shop/views.py\", line 42, in item\n"
                                           f"    return ITEMS[int(iid)]\nValueError: invalid literal for int() with base 10</pre>")
                return self._send(200, "<p>Widget, $5</p>")
            if p == "/account":
                if not user:
                    return self._redirect("/login")
                # bug: preferences kept as a Java serialized object in a cookie
                return self._send(200, f"<p>Welcome {user}</p><a href='/orders/{'1' if user.startswith('alice') else '2'}'>My order</a> "
                                       f"<a href='/statement'>Statement</a> <a href='/search?q=widget'>Search</a> "
                                       f"<a href='/products?sort=name'>Products</a> <a href='/logout'>Sign out</a>"
                                       "<form method='post' action='/profile'><input name='bio'><button>Save</button></form>",
                                  headers={"Set-Cookie": "prefs=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3Rvcg; Path=/"})
            if p.startswith("/orders/"):
                if not user:
                    return self._redirect("/login")
                owner = ORDERS.get(p.rsplit("/", 1)[-1])
                return self._send(200, f"<p>Order for {owner}: 2 x widget</p>") if owner else self._send(404, "no order")
            if p == "/search":           # bug (logged in only): echoes the query without escaping (reflected XSS)
                if not user:
                    return self._redirect("/login")
                q = parse_qs(u.query).get("q", [""])[0]
                return self._send(200, f"<html><body><p>Results for {q}</p></body></html>")
            if p == "/products":         # bug (logged in only): sort goes into SQL unchecked, errors leak
                if not user:
                    return self._redirect("/login")
                sort = parse_qs(u.query).get("sort", ["name"])[0]
                if any(c in sort for c in "'\"();"):
                    return self._send(500, "<html><body>You have an error in your SQL syntax; check the manual that "
                                           "corresponds to your MySQL server version for the right syntax to use near "
                                           f"'{html.escape(sort)}' at line 1</body></html>")
                return self._send(200, "<html><body><ul><li>widget</li><li>gadget</li></ul></body></html>")
            if p == "/statement":       # bug: falls back to alice when nobody is logged in
                return self._send(200, f"<p>Statement for {user or 'alice@example.com'}: balance $120</p>")
            if p == "/logout":           # bug: deletes the cookie but keeps the server-side session
                return self._redirect("/", {"Set-Cookie": "sid=; Max-Age=0; Path=/"})
            if p == "/openapi.json":
                return self._send(200, json.dumps(SPEC), "application/json")
            if p.startswith("/api/users/"):   # bug: no auth check
                uid = p.rsplit("/", 1)[-1]
                email = list(USERS)[0] if uid == "1" else list(USERS)[1]
                return self._send(200, json.dumps({"id": uid, "email": email}), "application/json")
            if p.startswith("/api/orders/"):     # bug: any logged-in user (cookie or token) can read any order
                who = user or self._bearer()
                if not who:
                    return self._send(401, '{"error": "login required"}', "application/json")
                oid = p.rsplit("/", 1)[-1]
                if oid not in ORDERS:
                    return self._send(404, '{"error": "no such order"}', "application/json")
                return self._send(200, json.dumps({"id": oid, "item": "2 x widget", "owner": ORDERS[oid]}), "application/json")
            if p in ("/api/v1/products", "/api/v2/products"):   # bug: v1 was never retired
                return self._send(200, json.dumps([{"id": 1, "name": "widget"}]), "application/json")
            if p == "/api/admin/users":   # bug: any logged-in user, not only admins
                if not (user or self._bearer()):
                    return self._send(401, '{"error": "login required"}', "application/json")
                return self._send(200, json.dumps([{"email": e} for e in USERS]), "application/json")
            if p == "/api/me":
                who = self._bearer()
                if not who:
                    return self._send(401, '{"error": "token required"}', "application/json")
                return self._send(200, json.dumps({"email": who, "orders": [k for k, v in ORDERS.items() if v == who]}), "application/json")
            if p == "/graphql":
                q = parse_qs(u.query).get("query", [""])[0]
                return self._send(200, json.dumps(gql_answer(q, user or self._bearer())), "application/json")
            if p == "/api/health":
                return self._send(200, '{"ok": true}', "application/json")
            if p == "/.git/HEAD":
                return self._send(200, "ref: refs/heads/main\n", "text/plain")
            if p == "/.git/config":
                return self._send(200, "[core]\n\trepositoryformatversion = 0\n", "text/plain")
            if p == "/.env" and "/.env" not in state.get("fixed", ()):
                return self._send(200, "DB_PASSWORD=hunter2\nAPP_KEY=base64:abc\n", "text/plain")
            if p == "/actuator/env" and "/actuator/env" in state.get("added", ()):   # toggled on by tests of rescans
                return self._send(200, '{"activeProfiles": ["prod"], "propertySources": []}', "application/json")
            return self._send(200, "<html>Sorry, that page was not found</html>")   # soft 404

        def do_POST(self):
            u = urlparse(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode()
            state.setdefault("posts", []).append(u.path)
            if u.path == "/graphql":
                try:
                    body = json.loads(raw or "{}")
                except ValueError:
                    return self._send(400, '{"errors": [{"message": "bad json"}]}', "application/json")
                who = self._user() or self._bearer()
                if isinstance(body, list):           # batching is accepted
                    return self._send(200, json.dumps([gql_answer(b.get("query", ""), who) for b in body[:20]]), "application/json")
                return self._send(200, json.dumps(gql_answer(body.get("query", ""), who)), "application/json")
            if u.path == "/api/token":
                try:
                    body = json.loads(raw or "{}")
                except ValueError:
                    body = {}
                if USERS.get(body.get("email")) == body.get("password"):
                    return self._send(200, json.dumps({"access_token": make_jwt(body["email"])}), "application/json")
                return self._send(401, '{"error": "bad login"}', "application/json")
            form = parse_qs(raw)
            if u.path == "/login":
                email, pw = form.get("email", [""])[0], form.get("password", [""])[0]
                if state.get("ratelimit"):             # tests turn this on to model a site that does limit logins
                    state["fails"] = state.get("fails", 0) + (USERS.get(email) != pw)
                    if state["fails"] > 5:
                        return self._send(429, "too many attempts", headers={"Retry-After": "60"})
                if USERS.get(email) == pw:
                    sid = self._sid() or secrets.token_hex(8)
                    state["sessions"][sid] = email        # bug: keeps the pre-login session id (fixation)
                    return self._redirect("/account", {"Set-Cookie": f"sid={sid}; Path=/"})
                # bug: tells real accounts apart from unknown ones (user enumeration)
                return self._send(401, "Wrong password" if email in USERS else "No account with that email")
            return self._send(200, "saved")

    return H


class _QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):   # scanners send odd handshakes; don't print tracebacks
        pass


class VulnerableApp:
    def __init__(self, host: str = "127.0.0.1", tls: bool = False):
        self.state = {"sessions": {}, "fixed": set(), "added": set()}   # fixed/added let tests change the app between scans
        self.srv = _QuietServer((host, 0), _handler_factory(self.state))
        self.port = self.srv.server_address[1]
        scheme = "http"
        if tls:
            import ssl
            cert_dir = tempfile.mkdtemp(prefix="secagent-cert-")
            crt, key = os.path.join(cert_dir, "c.pem"), os.path.join(cert_dir, "k.pem")
            r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3", "-subj", "/CN=localhost",
                                "-keyout", key, "-out", crt], capture_output=True)
            if r.returncode != 0:
                raise RuntimeError("openssl is needed for the TLS test server")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, key)
            self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
            scheme = "https"
        self.url = f"{scheme}://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()

    def auth_toml(self, both=True) -> str:
        out = []
        for name, (email, _) in list(zip(("alice", "bob"), USERS.items()))[: 2 if both else 1]:
            out.append(f'''[[auth]]
name = "{name}"
host = "127.0.0.1"
type = "form"
login_url = "{self.url}/login"
username = "{email}"
password_env = "SECAGENT_FIXTURE_PW_{name.upper()}"
username_field = "email"
check_url = "{self.url}/account"
success_text = "Sign out"
logout_url = "{self.url}/logout"
''')
        return "\n".join(out)

    @staticmethod
    def set_password_env():
        os.environ["SECAGENT_FIXTURE_PW_ALICE"] = USERS["alice@example.com"]
        os.environ["SECAGENT_FIXTURE_PW_BOB"] = USERS["bob@example.com"]


# ---------------------------------------------------------------- packages

def build_apk(path: str) -> str:
    man = ET.Element("manifest", {"package": "com.example.shop"})
    ET.SubElement(man, "uses-sdk", {"minSdkVersion": "21", "targetSdkVersion": "30"})
    for perm in ("android.permission.READ_SMS", "android.permission.INTERNET", "android.permission.CAMERA"):
        ET.SubElement(man, "uses-permission", {"name": perm})
    app = ET.SubElement(man, "application", {"debuggable": "true", "allowBackup": "true", "usesCleartextTraffic": "true",
                                             "networkSecurityConfig": "@xml/nsc"})
    main = ET.SubElement(app, "activity", {"name": "com.example.shop.Main", "exported": "true"})
    f = ET.SubElement(main, "intent-filter")
    ET.SubElement(f, "action", {"name": "android.intent.action.MAIN"})
    ET.SubElement(f, "category", {"name": "android.intent.category.LAUNCHER"})
    ET.SubElement(app, "activity", {"name": "com.example.shop.Profile", "exported": "true"})        # opens for any app
    ET.SubElement(app, "activity", {"name": "com.example.shop.DeleteAccount", "exported": "true"})  # never opened by tests
    ET.SubElement(app, "provider", {"name": "com.example.shop.DataProvider", "exported": "true",
                                    "authorities": "com.example.shop.data"})
    ET.SubElement(app, "service", {"name": "com.example.shop.Sync", "exported": "true", "permission": "com.example.PRIV"})
    recv = ET.SubElement(app, "receiver", {"name": "com.example.shop.Push"})
    ET.SubElement(ET.SubElement(recv, "intent-filter"), "action", {"name": "com.example.PUSH"})
    nsc = ET.Element("network-security-config")
    base = ET.SubElement(nsc, "base-config", {"cleartextTrafficPermitted": "true"})
    ta = ET.SubElement(base, "trust-anchors")
    ET.SubElement(ta, "certificates", {"src": "system"})
    ET.SubElement(ta, "certificates", {"src": "user"})
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", encode(man))
        z.writestr("res/xml/nsc.xml", encode(nsc))
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00garbage\x00" + FAKE_AWS_ID.encode() + b"\x00addJavascriptInterface\x00"
                   b"https://shop-prod.firebaseio.com\x00")
        z.writestr("assets/config.json", json.dumps({"stripe": FAKE_STRIPE}))
        z.writestr("META-INF/CERT.RSA", b"\x30\x82...CN=Android Debug, O=Android, C=US...")
    return path


def macho_bytes(signed=False, pie=False) -> bytes:
    ncmds = 1 if signed else 0
    flags = 0x200000 if pie else 0
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds, 16 if signed else 0, flags, 0)
    cmds = struct.pack("<IIII", 0x1D, 16, 0, 0) if signed else b""
    return hdr + cmds + b"\x00" * 64 + FAKE_GITHUB.encode() + b"\x00"


def build_ipa(path: str) -> str:
    info = {"CFBundleExecutable": "Shop", "CFBundleIdentifier": "com.example.shop",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True,
                                       "NSExceptionDomains": {"legacy.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True}}},
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["shopapp"]}]}
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/Shop.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        z.writestr("Payload/Shop.app/Shop", macho_bytes())
        z.writestr("Payload/Shop.app/embedded.mobileprovision", b"...<key>get-task-allow</key>\n<true/>...")
        z.writestr("Payload/Shop.app/GoogleService-Info.plist", plistlib.dumps({"API_KEY": "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"}))
    return path


def build_sim_app(dest_dir: str, device_build: bool = False) -> str:
    """An iOS Simulator build of the demo shop (a flat Shop.app folder), for the iOS dynamic tests."""
    app = Path(dest_dir, "Shop.app")
    app.mkdir(parents=True, exist_ok=True)
    info = {"CFBundleExecutable": "Shop", "CFBundleIdentifier": "com.example.shop", "CFBundleName": "Shop",
            "DTPlatformName": "iphoneos" if device_build else "iphonesimulator",
            "CFBundleSupportedPlatforms": ["iPhoneOS" if device_build else "iPhoneSimulator"],
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["shopapp"]}],
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
    (app / "Info.plist").write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    (app / "Shop").write_bytes(macho_bytes())
    return str(app)


def pe_bytes(dll_chars=0, signed=False, x64=True) -> bytes:
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664 if x64 else 0x14C, 1, 0, 0, 0, 240 if x64 else 224, 0x0022)
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x20B if x64 else 0x10B)
    struct.pack_into("<H", buf, opt + 70, dll_chars)
    dd = opt + (112 if x64 else 96)
    if signed:
        struct.pack_into("<II", buf, dd + 32, 0x300, 0x80)
    return bytes(buf)


def build_desktop_app(dest: str) -> str:
    """A folder that looks like an installed Electron app with an unhardened .exe and a vulnerable bundled library."""
    os.makedirs(os.path.join(dest, "resources", "app", "node_modules", "lodash"), exist_ok=True)
    with open(os.path.join(dest, "DemoApp.exe"), "wb") as fh:
        fh.write(pe_bytes(0))
    with open(os.path.join(dest, "resources", "app", "main.js"), "w") as fh:
        fh.write("new BrowserWindow({webPreferences: {nodeIntegration: true, contextIsolation: false}})\n")
    with open(os.path.join(dest, "resources", "app", "node_modules", "lodash", "package.json"), "w") as fh:
        fh.write('{"name": "lodash", "version": "4.17.15"}')
    with open(os.path.join(dest, "resources", "app", "package.json"), "w") as fh:
        fh.write('{"name": "demo-app", "version": "1.0.0", "main": "main.js", "dependencies": {"lodash": "4.17.15"}}')
    return dest
