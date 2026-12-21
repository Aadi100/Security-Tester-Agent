"""Shared fixtures: sample vulnerable code, fake engines, a local test web server, and APK/IPA builders."""
from __future__ import annotations

import http.server
import json
import os
import plistlib
import struct
import tempfile
import threading
import xml.etree.ElementTree as ET
import zipfile
from types import SimpleNamespace

from secagent.engines.axml import encode
from secagent.engines.base import Engine
from secagent.models import Finding, Severity

VULN_PY = '''import subprocess, pickle, yaml, requests
AWS_KEY = "AKIAIOSFODNN7EXAMPLQ"
def run(cmd, uid, cur):
    subprocess.run(cmd, shell=True)
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    data = pickle.loads(cmd)
    cfg = yaml.load(open("x"))
    requests.get("https://x", verify=False)
    safe = yaml.load(open("y"), Loader=yaml.SafeLoader)
    eval(cmd)  # secagent:ignore
'''
VULN_JS = '''const { exec } = require("child_process");
el.innerHTML = userInput;
exec(`ls ${dir}`);
db.query(`SELECT * FROM t WHERE id = ${id}`);
const agent = new https.Agent({ rejectUnauthorized: false });
jwt.verify(t, k, { algorithms: ["none"] });
'''
WORKFLOW = '''on: [issues, pull_request_target]
permissions: write-all
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some/action@v1
      - uses: other/action@0123456789abcdef0123456789abcdef01234567
      - run: echo "${{ github.event.issue.title }}"
'''


def make_codebase() -> str:
    d = tempfile.mkdtemp(prefix="sa-test-code-")
    os.makedirs(os.path.join(d, ".github", "workflows"))
    os.makedirs(os.path.join(d, "infra"))
    os.makedirs(os.path.join(d, "node_modules", "x"))
    files = {
        "app.py": VULN_PY,
        "web/app.js": VULN_JS,
        "Dockerfile": "FROM python:latest\nRUN curl https://x.sh | sh\nENV API_TOKEN=abc123\n",
        ".github/workflows/ci.yml": WORKFLOW,
        "infra/main.tf": 'resource "aws_security_group_rule" "ssh" {\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
                         'resource "aws_s3_bucket_acl" "b" {\n  acl = "public-read"\n}\n',
        "requirements.txt": "flask==1.0\nrequests==2.19.0  # pinned\n",
        "node_modules/x/leak.js": 'const k = "AKIAIOSFODNN7EXAMPLQ";',
        "tests/fixture.py": 'password = "Zq8!vX2#mL9@pR4$"\n',
        "config.py": 'API_KEY = "changeme"\nSECRET_KEY = "Zq8vX2mL9pR4tY7uW1"\n',
    }
    for p, c in files.items():
        full = os.path.join(d, p)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(c)
    return d


class FakeEngine(Engine):
    builtin = True

    def __init__(self, name, kinds=("codebase",), findings=None, error=None, weight=1):
        self.name, self.kinds, self._f, self._err, self.weight = name, kinds, findings or [], error, weight
        self.description = f"fake {name}"
        self.calls = 0

    def run(self, ctx):
        self.calls += 1
        if self._err:
            raise self._err
        return [Finding(**f) if isinstance(f, dict) else f for f in self._f]


def fake_response(payload, stop_reason="end_turn"):
    return SimpleNamespace(stop_reason=stop_reason, stop_details=SimpleNamespace(category="cyber") if stop_reason == "refusal" else None,
                           content=[SimpleNamespace(type="text", text=json.dumps(payload))])


class FakeClient:
    """Mimics client.beta.messages.create; returns queued responses and records calls."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.calls.append(kw)
        r = self.responses.pop(0) if self.responses else fake_response({})
        if callable(r):
            return r(kw)
        return r


# ---------------------------------------------------------------- web server

PAGE = b"""<!doctype html><html><head><title>Shop</title>
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
<script src="https://cdn.example.net/lib.js"></script>
</head><body><form action="/login"><input type="password" name="p"></form></body></html>"""


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        p = self.path
        if p == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "Apache/2.4.29 (Ubuntu)")
            self.send_header("X-Powered-By", "PHP/7.2.1")
            self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(PAGE)
            return
        body, code = {"/.git/HEAD": (b"ref: refs/heads/main\n", 200), "/.env": (b"DB_PASSWORD=hunter2\nAPP_KEY=x\n", 200),
                      "/redirect": (b"", 302)}.get(p, (b"<html>Sorry, page not found</html>", 200))   # soft 404
        self.send_response(code)
        if p == "/redirect":
            self.send_header("Location", "https://evil.example.org/")
        self.end_headers()
        self.wfile.write(body)


def start_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ---------------------------------------------------------------- mobile packages

def build_apk(path: str) -> str:
    A = "{a}"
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
    ET.SubElement(app, "provider", {"name": "com.example.shop.DataProvider", "exported": "true"})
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
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00garbage\x00AKIAIOSFODNN7EXAMPLQ\x00addJavascriptInterface\x00"
                   b"https://shop-prod.firebaseio.com\x00")
        z.writestr("assets/config.json", '{"stripe": "sk_live_' + 'abcdefghijklmnopqrstuvwx"}')
        z.writestr("META-INF/CERT.RSA", b"\x30\x82...CN=Android Debug, O=Android, C=US...")
    return path


def macho_bytes(signed=False, pie=False) -> bytes:
    ncmds = 1 if signed else 0
    flags = 0x200000 if pie else 0
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds, 16 if signed else 0, flags, 0)
    cmds = struct.pack("<IIII", 0x1D, 16, 0, 0) if signed else b""
    return hdr + cmds + b"\x00" * 64 + b"ghp_" + b"a" * 36 + b"\x00"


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


def build_asar(path: str, files: dict[str, str]) -> str:
    entries, blobs, off = {}, b"", 0
    for name, text in files.items():
        b = text.encode()
        entries[name] = {"size": len(b), "offset": str(off)}
        blobs += b
        off += len(b)
    hj = json.dumps({"files": entries}).encode()
    pad = (4 - len(hj) % 4) % 4
    pickle_payload = struct.pack("<I", len(hj)) + hj + b"\x00" * pad
    header_pickle = struct.pack("<I", len(pickle_payload)) + pickle_payload
    with open(path, "wb") as fh:
        fh.write(struct.pack("<II", 4, len(header_pickle)) + header_pickle + blobs)
    return path


def F(**kw):
    base = dict(rule_id="x.rule", title="t", severity=Severity.MEDIUM, engine="e")
    base.update(kw)
    return Finding(**base)
