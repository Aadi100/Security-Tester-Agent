"""FastAPI backend for the secagent web app.

Security of the app itself:
- an owner password (scrypt-hashed) plus team members with their own password and a role (admin, analyst, viewer);
  12-hour sessions in an HttpOnly, SameSite=Strict cookie; every change is written to an activity log
- every state-changing request must also send the header X-Requested-With: secagent (blocks cross-site forms)
- failed logins are rate limited per IP
- binds to 127.0.0.1 by default; put it behind HTTPS (Caddy/nginx) before exposing it
- server-side folders can't be scanned from the web unless SECAGENT_WEB_ALLOW_PATHS=1
- uploads are stored under generated names and deleted after the scan
"""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import re
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .. import __version__
from .. import scope as scope_mod
from ..engines import all_engines
from ..models import Level
from . import scheduler as sched_mod
from .runner import Runner
from .. import fixer as fixer_mod
from .. import github as gh_mod_fix
from .scheduler import Scheduler
from .store import Store
from .store import now as sch_now

STATIC = Path(__file__).parent / "static"
COOKIE = "sa_session"


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

REPORT_FILES = ("report.html", "compliance-pci.html", "compliance-iso27001.html", "compliance-cis.html", "report.json", "report.sarif",
                "report.md", "sbom.cdx.json")
UPLOAD_EXT = {".zip", ".apk", ".aab", ".xapk", ".apks", ".ipa", ".exe", ".dll", ".msi", ".dmg", ".pkg", ".appimage", ".deb",
              ".rpm", ".jar", ".asar", ".so", ".dylib"}
MAX_UPLOAD = int(os.environ.get("SECAGENT_WEB_MAX_UPLOAD_MB", "1024")) * 1024 * 1024
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$")
HOST_RE = re.compile(r"^(\*\.)?[a-z0-9.-]+$|^\[?[0-9a-f:.]+\]?$")


def normalize_url(raw: str) -> str:
    """Accept what people paste: myshop.com, www.myshop.com/page, http://..., with stray spaces. Returns a full URL."""
    from urllib.parse import urlparse
    raw = (raw or "").strip().strip("<>\"'")
    if not raw:
        raise HTTPException(400, "paste a website address, like myshop.com")
    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I):
        raw = "https://" + raw.lstrip("/")
    p = urlparse(raw)
    host = (p.hostname or "").lower()
    if p.scheme not in ("http", "https") or not host or re.search(r"\s", raw):
        raise HTTPException(400, "that doesn't look like a website address; try something like myshop.com")
    if "." not in host and host != "localhost" and not re.match(r"^[0-9a-f:]+$", host):
        raise HTTPException(400, f"{host} isn't a full address; include the ending, like {host}.com")
    return raw


def check_target(target_type: str, target: str) -> str:
    """Validate a scan target from the web; returns the target string the agent should get. Raises HTTPException."""
    target = (target or "").strip()
    if target_type == "url":
        target = normalize_url(target)
    elif target_type == "git":
        if not re.match(r"^https://[^\s]+$", target):
            raise HTTPException(400, "use an https:// git URL (public, or with a read-only token in your git credentials)")
    elif target_type == "image":
        t = target.removeprefix("docker://")
        if not IMAGE_RE.match(t):
            raise HTTPException(400, "enter an image like nginx:1.27 or ghcr.io/org/app:tag")
        target = "docker://" + t
    elif target_type == "path":
        if os.environ.get("SECAGENT_WEB_ALLOW_PATHS") != "1":
            raise HTTPException(403, "scanning server folders is off; set SECAGENT_WEB_ALLOW_PATHS=1 to allow it")
        if not os.path.exists(target):
            raise HTTPException(400, "path not found on the server")
    elif target_type == "cloud":
        if not (re.match(r"^(aws|gcp|azure)://[A-Za-z0-9._:-]{0,100}$", target)
                or re.match(r"^k8s://[A-Za-z0-9._:@/-]{0,120}$", target)):
            raise HTTPException(400, "cloud accounts look like aws://, aws://PROFILE, gcp://PROJECT_ID, azure://SUBSCRIPTION_ID or k8s://CONTEXT")
        if target.startswith(("gcp://", "azure://")) and target.endswith("://"):
            raise HTTPException(400, "enter the project ID (Google Cloud) or subscription ID (Azure)")
    elif target_type == "host":
        from ..engines.builtin_host import parse_target
        try:
            parse_target(target)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
    elif target_type == "domain":
        from ..engines.builtin_surface import parse_target as parse_domain
        raw = target.strip()
        raw = raw if raw.lower().startswith("domain://") else "domain://" + re.sub(r"^https?://", "", raw, flags=re.I).split("/")[0]
        try:
            target = "domain://" + parse_domain(raw)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
    elif target_type != "upload":
        raise HTTPException(400, "unknown target type")
    return target


def create_app(data_dir: str | None = None, workers: int = 2, secure_cookie: bool = False, run_scheduler: bool = True) -> FastAPI:
    data_dir = data_dir or str(Path(os.environ.get("SECAGENT_HOME", Path.home() / ".secagent")) / "web")
    store = Store(data_dir)
    if store.imported:
        print(f"  secagent web: copied {store.imported} saved item(s) from the old SQLite file into MongoDB "
              "(the old file is now secagent.db.imported)")
    store.mark_interrupted()
    runner = Runner(store, workers)
    scheduler = Scheduler(store, runner)
    if run_scheduler:
        scheduler.start()
    app = FastAPI(title="secagent", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store, app.state.runner, app.state.scheduler = store, runner, scheduler
    failures: dict[str, deque] = defaultdict(deque)

    if not store.password_set():
        pw = os.environ.get("SECAGENT_WEB_PASSWORD") or secrets.token_urlsafe(15)
        store.set_password(pw)
        if not os.environ.get("SECAGENT_WEB_PASSWORD"):
            print(f"\n  secagent web: first run. Admin password: {pw}\n  (change it under Settings; it is not shown again)\n")

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        path = request.url.path
        if path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS") and path not in ("/api/login",) \
                and not path.startswith("/api/github/webhook") and not getattr(request.state, "logged", False) \
                and getattr(request.state, "actor", None) and (resp.status_code < 400 or resp.status_code == 403):
            words = (describe(request.method, path) or f"{request.method} {path}") + (" (refused)" if resp.status_code == 403 else "")
            parts = path.split("/")
            store.log_activity(request.state.actor, words, request.client.host if request.client else "", resp.status_code,
                               parts[3] if len(parts) > 3 and parts[2] in ("scans", "schedules") else "")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        if not request.url.path.endswith("/report.html"):
            resp.headers.setdefault("Content-Security-Policy",
                                    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                                    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if request.url.path.startswith("/api/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    ADMIN_WRITE = ("/api/scope", "/api/auth-profiles", "/api/github", "/api/users", "/api/tickets/config")
    ADMIN_READ = ("/api/users", "/api/activity")
    SELF_SERVICE = ("/api/logout", "/api/password")

    def user(request: Request) -> dict:
        u = store.session_user(request.cookies.get(COOKIE))
        if not u:
            raise HTTPException(401, "log in first")
        request.state.actor = u
        path, write = request.url.path, request.method not in ("GET", "HEAD")
        if write and request.headers.get("x-requested-with") != "secagent":
            raise HTTPException(403, "missing X-Requested-With header")
        if write and u.get("must_change") and path not in SELF_SERVICE:
            raise HTTPException(403, "change your temporary password first (Settings)")
        role = u["role"]
        if role != "admin":
            if path.startswith(ADMIN_READ) or (write and path.startswith(ADMIN_WRITE)):
                raise HTTPException(403, "only an admin can do this")
            if role == "viewer" and write and path not in SELF_SERVICE:
                raise HTTPException(403, "your role is viewer: you can look at results but not change anything")
        return u

    def audit(request: Request, action: str, target: str = "", status: int = 200) -> None:
        request.state.logged = True
        store.log_activity(getattr(request.state, "actor", None), action, request.client.host if request.client else "", status, target)

    ACTIONS = [   # (method, path pattern, words) for the activity log; the most specific first
        ("DELETE", r"/api/scans/[^/]+", "Deleted a scan"), ("POST", r"/api/scans/[^/]+/fixes", "Generated fixes"),
        ("POST", r"/api/scans/[^/]+/fixes/pr", "Opened a fix pull request"), ("POST", r"/api/scans/[^/]+/deeper", "Started a deeper scan"),
        ("POST", r"/api/quick", "Started a quick scan"), ("POST", r"/api/schedules/\d+/run", "Ran a schedule now"),
        ("POST", r"/api/schedules/\d+/enabled", "Paused or resumed a schedule"), ("POST", r"/api/schedules/\d+/test-alert", "Sent a test alert"),
        ("PUT", r"/api/schedules/\d+", "Changed a schedule"), ("DELETE", r"/api/schedules/\d+", "Deleted a schedule"),
        ("DELETE", r"/api/scope/\d+", "Removed a scope entry"), ("POST", r"/api/scope/.+/verify", "Checked ownership proof"),
        ("DELETE", r"/api/auth-profiles/\d+", "Deleted a test login"), ("DELETE", r"/api/github/repos/\d+", "Removed a GitHub repository"),
        ("POST", r"/api/github/.*", "Changed GitHub settings"), ("POST", r"/api/logout", "Signed out"),
        ("POST", r"/api/schedules", "Created a schedule"), ("POST", r"/api/auth-profiles", "Saved a test login"),
        ("POST", r"/api/scans/[^/]+/rescan", "Rescanned"),
        ("POST", r"/api/scope", "Changed the scope"), ("POST", r"/api/scans", "Started a scan"), ("POST", r"/api/users.*", "Changed the team"),
        ("PUT", r"/api/users/\d+", "Changed the team"), ("DELETE", r"/api/users/\d+", "Changed the team"),
    ]

    def describe(method: str, path: str) -> str | None:
        for m, rx, words in ACTIONS:
            if m == method and re.fullmatch(rx, path):
                return words
        return None

    # ------------------------------------------------------------ auth
    @app.post("/api/login")
    async def do_login(request: Request, response: Response):
        ip = request.client.host if request.client else "?"
        q = failures[ip]
        while q and q[0] < time.time() - 300:
            q.popleft()
        if len(q) >= 5:
            raise HTTPException(429, "too many attempts; wait 5 minutes")
        if request.headers.get("x-requested-with") != "secagent":
            raise HTTPException(403, "missing X-Requested-With header")
        body = await request.json()
        name, pw = str(body.get("username") or "").strip().lower(), str(body.get("password", ""))
        who = store.check_user(name, pw) if name and name != "owner" else (store.get_user(0) if store.check_password(pw) else None)
        if not who:
            q.append(time.time())
            store.log_activity({"username": name or "owner"}, "Failed sign-in", ip, 401)
            raise HTTPException(401, "wrong user name or password" if name else "wrong password")
        store.log_activity(who, "Signed in", ip)
        tok = store.new_session(who)
        response.set_cookie(COOKIE, tok, httponly=True, samesite="strict", secure=secure_cookie, max_age=12 * 3600, path="/")
        return {"ok": True}

    @app.post("/api/logout")
    def do_logout(request: Request, response: Response, _=Depends(user)):
        store.end_session(request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/me")
    def me(u=Depends(user)):
        return {"version": __version__, "user": {k: u.get(k) for k in ("id", "username", "name", "role")},
                "must_change": bool(u.get("must_change"))}

    @app.post("/api/password")
    async def change_password(request: Request, u=Depends(user)):
        body = await request.json()
        cur, new = str(body.get("current", "")), str(body.get("new", ""))
        try:
            if u["id"] == 0:
                if not store.check_password(cur):
                    raise PermissionError("current password is wrong")
                store.set_password(new)
            else:
                store.set_user_password(u["id"], cur, new)
        except PermissionError as e:
            raise HTTPException(401, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        audit(request, "Changed their password")
        return {"ok": True, "note": "your sessions were signed out"}

    # ------------------------------------------------------------ team and activity (admins)
    @app.get("/api/users")
    def users_list(_=Depends(user)):
        return [store.get_user(0) | {"owner": True}] + store.list_users()

    @app.post("/api/users")
    async def users_add(request: Request, _=Depends(user)):
        b = await request.json()
        try:
            uid, temp = store.create_user(str(b.get("username", "")), str(b.get("name", "")), str(b.get("role", "viewer")))
        except ValueError as e:
            raise HTTPException(400, str(e))
        audit(request, f"Added {b.get('username', '').strip().lower()} as {b.get('role')}")
        return {"id": uid, "temporary_password": temp}

    def member(uid: int) -> dict:
        if uid == 0:
            raise HTTPException(400, "the owner account can't be changed here; the owner changes their password under Settings")
        m = store.get_user(uid)
        if not m:
            raise HTTPException(404, "no such member")
        return m

    @app.put("/api/users/{uid}")
    async def users_edit(uid: int, request: Request, u=Depends(user)):
        m = member(uid)
        b = await request.json()
        if uid == u["id"] and ("role" in b or b.get("disabled")):
            raise HTTPException(400, "you can't change your own role or turn off your own account")
        try:
            store.update_user(uid, {k: b[k] for k in ("name", "role", "disabled") if k in b})
        except ValueError as e:
            raise HTTPException(400, str(e))
        bits = [f"role {b['role']}" if "role" in b else "", "turned off" if b.get("disabled") else "turned on" if "disabled" in b else ""]
        audit(request, f"Changed {m['username']}: " + ", ".join(x for x in bits if x) if any(bits) else f"Renamed {m['username']}")
        return {"ok": True}

    @app.post("/api/users/{uid}/reset")
    def users_reset(uid: int, request: Request, _=Depends(user)):
        m = member(uid)
        temp = store.reset_user(uid)
        audit(request, f"Reset the password of {m['username']}")
        return {"temporary_password": temp}

    @app.delete("/api/users/{uid}")
    def users_del(uid: int, request: Request, u=Depends(user)):
        m = member(uid)
        if uid == u["id"]:
            raise HTTPException(400, "you can't remove yourself")
        store.delete_user(uid)
        audit(request, f"Removed {m['username']}")
        return {"ok": True}

    @app.get("/api/activity")
    def activity(limit: int = 200, user_name: str | None = None, q: str | None = None, before: str | None = None, _=Depends(user)):
        return store.activity(limit, user_name, q, before)

    # ------------------------------------------------------------ engines
    @app.get("/api/engines")
    def engines(_=Depends(user)):
        out = []
        for e in all_engines():
            ok, how = e.available()
            out.append({"name": e.name, "kinds": list(e.kinds), "min_level": e.min_level.name.lower(), "available": ok,
                        "how": how, "description": e.description, "builtin": e.builtin})
        return out

    # ------------------------------------------------------------ scope + ownership
    @app.get("/api/scope")
    def scope_list(_=Depends(user)):
        rows = store.find("scope", sort=[("host", 1)])
        for r in rows:
            r["verified"] = scope_mod.is_verified(r["host"])
        return rows

    @app.post("/api/scope")
    async def scope_add(request: Request, _=Depends(user)):
        b = await request.json()
        host = str(b.get("host", "")).strip().lower()
        if not HOST_RE.match(host) or host in ("*", "*.com") or (host.startswith("*.") and "." not in host[2:]):
            raise HTTPException(400, "enter one host you own, like app.example.com or *.example.com")
        try:
            Level.parse(b.get("max_level", "safe"))
        except ValueError as e:
            raise HTTPException(400, str(e))
        if not b.get("confirmed"):
            raise HTTPException(400, "confirm that you own this host or have written permission to test it")
        store.upsert("scope", {"host": host}, {"max_level": b.get("max_level", "safe"), "expires": b.get("expires") or None,
                                               "note": str(b.get("note", ""))[:300]}, auto_id=True)
        audit(request, f"Added {host} to the scope (up to {b.get('max_level', 'safe')})", host)
        return {"ok": True}

    @app.delete("/api/scope/{sid}")
    def scope_del(sid: int, _=Depends(user)):
        store.delete("scope", {"id": sid})
        return {"ok": True}

    @app.get("/api/verify/{host}")
    def verify_info(host: str, _=Depends(user)):
        host = host.lower()
        return {"host": host, "token": f"secagent-verify={scope_mod.token_for(host)}", "verified": scope_mod.is_verified(host),
                "dns_names": [host, f"_secagent.{host}"], "file_url": f"https://{host}{scope_mod.WELL_KNOWN_PATH}"}

    @app.post("/api/verify/{host}")
    def verify_check(host: str, _=Depends(user)):
        host = host.lower()
        if not store.exists("scope", {"host": host}):
            raise HTTPException(400, "add the host to your scope first")
        ok, how = scope_mod.check_ownership(host)
        if ok:
            scope_mod.record_verified(host, how)
        return {"verified": ok, "how": how}

    # ------------------------------------------------------------ login profiles for logged-in scans
    PROFILE_KEYS = ("host", "type", "login_url", "username", "password_env", "username_field", "password_field", "token_env",
                    "token_path", "header_name", "cookie_name", "check_url", "success_text", "logout_url", "exclude", "marker")

    @app.get("/api/auth-profiles")
    def profiles(_=Depends(user)):
        rows = store.find("auth_profiles", sort=[("name", 1)])
        for r in rows:
            r["config"] = json.loads(r["config"])
            env = r["config"].get("password_env") or r["config"].get("token_env")
            r["secret_present"] = bool(env and os.environ.get(env))
        return rows

    @app.post("/api/auth-profiles")
    async def profile_save(request: Request, _=Depends(user)):
        b = await request.json()
        name = str(b.get("name", "")).strip()
        if not re.match(r"^[A-Za-z0-9 _.-]{1,40}$", name):
            raise HTTPException(400, "name: letters, digits, spaces, - _ . (max 40)")
        cfg = {k: b.get(k) for k in PROFILE_KEYS if b.get(k) not in (None, "")}
        if any(k in b for k in ("password", "token", "secret")):
            raise HTTPException(400, "secrets are never stored: put them in an environment variable on the server and enter its name")
        if isinstance(cfg.get("exclude"), str):
            cfg["exclude"] = [x.strip() for x in cfg["exclude"].split(",") if x.strip()]
        for k in ("password_env", "token_env"):
            if cfg.get(k) and not re.match(r"^[A-Z_][A-Z0-9_]{0,63}$", cfg[k]):
                raise HTTPException(400, f"{k} must be an environment variable name like SECAGENT_PW_ALICE")
        store.upsert("auth_profiles", {"name": name}, {"config": json.dumps(cfg)}, auto_id=True)
        return {"ok": True}

    @app.delete("/api/auth-profiles/{pid}")
    def profile_del(pid: int, _=Depends(user)):
        store.delete("auth_profiles", {"id": pid})
        return {"ok": True}

    # ------------------------------------------------------------ scans
    @app.post("/api/scans")
    async def new_scan(request: Request, _=Depends(user), target_type: str = Form(...), target: str = Form(""),
                       level: str = Form("passive"), confirmed: bool = Form(False), profile: str = Form("standard"),
                       ai: bool = Form(False), offline: bool = Form(False), sbom: bool = Form(False),
                       auth_profiles: str = Form(""), api_spec: str = Form(""), file: UploadFile | None = File(None),
                       zap_active_minutes: int = Form(30), android: str = Form(""), android_device: str = Form(""), graphql: str = Form(""),
                       android_wait: int = Form(30), ios: str = Form(""), ios_device: str = Form(""), windows: str = Form(""),
                       windows_install: bool = Form(False), windows_no_network: bool = Form(False)):
        try:
            Level.parse(level)
        except ValueError as e:
            raise HTTPException(400, str(e))
        if profile not in ("quick", "standard", "deep"):
            raise HTTPException(400, "profile must be quick, standard or deep")
        opts = {"confirmed": confirmed, "profile": profile, "ai": ai, "offline": offline, "sbom": sbom,
                "auth_profiles": [int(x) for x in auth_profiles.split(",") if x.strip().isdigit()]}
        if level == "active":
            if not 5 <= zap_active_minutes <= 240:
                raise HTTPException(400, "attack scan time limit must be 5 to 240 minutes")
            opts["zap_active_minutes"] = zap_active_minutes
        if android:
            if android not in ("adb", "mobsf"):
                raise HTTPException(400, "android must be adb or mobsf")
            if target_type != "upload" or not (file and file.filename and file.filename.lower().endswith(".apk")):
                raise HTTPException(400, "running an app on an emulator needs an uploaded .apk file")
            if not confirmed:
                raise HTTPException(400, "confirm you own this app or may test it before running it on an emulator")
            if not 10 <= android_wait <= 600:
                raise HTTPException(400, "run time must be 10 to 600 seconds")
            dev = android_device.strip() or "auto"
            if not re.match(r"^[A-Za-z0-9._:-]{1,64}$", dev):
                raise HTTPException(400, "device should look like emulator-5554, or leave it empty for the first emulator")
            opts.update(android=android, android_wait=android_wait, **({"android_device": dev} if android == "adb" else {}))
        if graphql.strip():
            if not re.match(r"^https?://\S+$", graphql.strip()):
                raise HTTPException(400, "GraphQL endpoint must be a URL on the scanned site")
            opts["graphql_url"] = graphql.strip()
        if ios:
            if ios != "sim":
                raise HTTPException(400, "ios must be sim")
            fname = (file.filename or "").lower() if target_type == "upload" and file else ""
            if not fname.endswith((".ipa", ".zip")):
                raise HTTPException(400, "running an iOS app needs an uploaded simulator build (.zip of the .app, or .ipa)")
            if not confirmed:
                raise HTTPException(400, "confirm you own this app or may test it before running it in the simulator")
            if not 10 <= android_wait <= 600:
                raise HTTPException(400, "run time must be 10 to 600 seconds")
            dev = ios_device.strip() or "auto"
            if dev != "auto" and not re.match(r"^[0-9A-Fa-f-]{36}$", dev):
                raise HTTPException(400, "simulator should be a UDID like 11111111-2222-3333-4444-555555555555, or empty")
            opts.update(ios_simulator=dev, ios_wait=android_wait, kind="mobile")
        if windows:
            if windows not in ("sandbox", "host"):
                raise HTTPException(400, "windows must be sandbox or host")
            fname = (file.filename or "").lower() if target_type == "upload" and file else ""
            if not fname.endswith((".exe", ".msi")):
                raise HTTPException(400, "running a Windows app needs an uploaded .exe or .msi")
            if not confirmed:
                raise HTTPException(400, "confirm you own this app or may test it before running it")
            if windows == "host" and os.environ.get("SECAGENT_WINDOWS_ALLOW_HOST") != "1":
                raise HTTPException(403, "running uploaded apps on the server itself is off; use Windows Sandbox")
            if windows == "host" and (windows_install or fname.endswith(".msi")):
                raise HTTPException(400, "installers only run in Windows Sandbox")
            if not 10 <= android_wait <= 600:
                raise HTTPException(400, "run time must be 10 to 600 seconds")
            opts.update(windows_run=windows, windows_wait=android_wait, windows_install=windows_install,
                        windows_no_network=windows_no_network, windows_allow_host=windows == "host")
        if api_spec.strip():
            if not re.match(r"^https?://", api_spec.strip()):
                raise HTTPException(400, "API spec must be a URL on the scanned site")
            opts["api_spec"] = api_spec.strip()
        target = check_target(target_type, target)
        if target_type == "url":
            private_guard(target)
        if target_type == "cloud" and not confirmed:
            raise HTTPException(400, "confirm this is your cloud account, or that you're authorized to audit it")
        if target_type == "host" and not confirmed:
            raise HTTPException(400, "confirm this is your server, or that you're authorized to audit it")
        if target_type == "domain" and not confirmed:
            raise HTTPException(400, "confirm this domain is yours, or that you're authorized to test it")
        if target_type == "upload" and (file is None or not file.filename):
            raise HTTPException(400, "choose a file to upload")
        sid = store.create_scan(file.filename if target_type == "upload" else target, target_type, level, opts)
        audit(request, f"Started a {level} scan" + (" (confirmed as theirs)" if confirmed else ""),
              file.filename if target_type == "upload" else target)
        if target_type == "upload":
            name = Path(file.filename).name.lower()
            ext = ".tar.gz" if name.endswith(".tar.gz") else Path(name).suffix
            if ext not in UPLOAD_EXT:
                store.delete_scan(sid)
                hint = " (zip the folder instead)" if ext in (".tar", ".gz", ".tgz", ".tar.gz") else ""
                raise HTTPException(400, f"unsupported file type {ext or '(none)'}{hint}")
            dest = store.scan_dir(sid) / "upload"
            dest.mkdir(exist_ok=True)
            path = dest / ("target" + ext)
            size = 0
            with open(path, "wb") as fh:
                while chunk := await file.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        fh.close()
                        store.delete_scan(sid)
                        raise HTTPException(413, "file too large")
                    fh.write(chunk)
            opts["target_path"] = str(path)
            store.update_scan(sid, options=opts)
        runner.submit(sid)
        return {"id": sid}

    @app.get("/api/android")
    def android_info(_=Depends(user)):
        """What this server can use to run Android apps: adb with its connected devices, and/or a MobSF server."""
        from ..engines.android_dynamic import Adb
        has_adb = bool(os.environ.get("ADB") or shutil.which("adb"))
        try:
            devices = Adb.devices() if has_adb else []
        except Exception:  # noqa: BLE001
            devices = []
        return {"adb": has_adb, "devices": devices, "emulators": [d for d in devices if d.startswith("emulator-")],
                "mobsf": bool(os.environ.get("MOBSF_URL") and os.environ.get("MOBSF_API_KEY"))}

    @app.get("/api/ios")
    def ios_info(_=Depends(user)):
        """Whether this server can run iOS Simulator builds (a Mac with Xcode and a booted simulator)."""
        from ..engines.ios_dynamic import Sim
        has = bool(os.environ.get("XCRUN") or shutil.which("xcrun"))
        try:
            booted = Sim.booted() if has else []
        except Exception:  # noqa: BLE001
            booted = []
        return {"xcrun": has, "booted": [{"udid": d.get("udid"), "name": d.get("name")} for d in booted]}

    @app.get("/api/windows")
    def windows_info(_=Depends(user)):
        """Whether this server can run uploaded Windows apps (Windows Sandbox, or the server itself if the admin allows it)."""
        from ..engines.windows_dynamic import powershell, sandbox_exe
        return {"windows": os.name == "nt", "sandbox": bool(sandbox_exe()),
                "host_allowed": os.environ.get("SECAGENT_WINDOWS_ALLOW_HOST") == "1" and bool(powershell())}

    @app.get("/api/scans")
    def scans(_=Depends(user)):
        return store.list_scans()

    @app.get("/api/scans/{sid}")
    def scan(sid: str, _=Depends(user)):
        s = store.get_scan(sid)
        if not s:
            raise HTTPException(404, "no such scan")
        s["options"] = {k: v for k, v in (s["options"] or {}).items() if k != "target_path"}
        d = store.dir / "scans" / sid
        s["reports"] = [f for f in REPORT_FILES if (d / f).exists()]
        return s

    @app.get("/api/scans/{sid}/findings")
    def findings(sid: str, _=Depends(user)):
        p = store.dir / "scans" / sid / "report.json"
        if not re.match(r"^[a-f0-9]{12}$", sid) or not p.exists():
            raise HTTPException(404, "no report yet")
        data = json.loads(p.read_text())
        return {"findings": data["findings"], "engines": data["engines"], "notes": data["notes"], "plan": data["plan"],
                "owasp": data.get("owasp") or [], "chains": data.get("chains") or [],
                "compliance": data.get("compliance") or []}

    # ------------------------------------------------------------ tickets (GitHub issues, Jira)
    from .. import tickets as tk

    def ticket_cfgs() -> dict:
        return {r["key"][8:]: r["value"] for r in store.find("config", {"key": {"$in": ["tickets_github", "tickets_jira"]}})}

    @app.get("/api/tickets/config")
    def tickets_config(_=Depends(user)):
        out = {}
        for kind, c in ticket_cfgs().items():
            ready = bool(os.environ.get(c.get("token_env") or "")) and (kind != "jira" or not c.get("email_env") or bool(os.environ.get(c["email_env"])))
            out[kind] = {**c, "ready": ready}
        return out

    @app.post("/api/tickets/config")
    async def tickets_config_save(request: Request, _=Depends(user)):
        try:
            c = tk.validate_config(await request.json())
        except tk.TicketError as e:
            raise HTTPException(400, str(e))
        store.upsert("config", {"key": f"tickets_{c['kind']}"}, {"value": c})
        audit(request, f"Set up {'GitHub issues' if c['kind'] == 'github' else 'Jira'} tickets", c.get("repo") or f"{c.get('base')} {c.get('project')}")
        return {"ok": True}

    @app.delete("/api/tickets/config/{kind}")
    def tickets_config_del(kind: str, request: Request, _=Depends(user)):
        if kind not in ("github", "jira"):
            raise HTTPException(404)
        store.delete("config", {"key": f"tickets_{kind}"})
        audit(request, f"Turned off {kind} tickets")
        return {"ok": True}

    @app.get("/api/scans/{sid}/tickets")
    def scan_tickets(sid: str, _=Depends(user)):
        out: dict = {}
        for t in store.find("tickets", {"target": (store.get_scan(sid) or {}).get("target")}):
            out.setdefault(t["fingerprint"], []).append({"kind": t["kind"], "url": t["url"]})
        return out

    @app.post("/api/scans/{sid}/tickets")
    async def scan_tickets_make(sid: str, request: Request, _=Depends(user)):
        from .scheduler import public_link
        s = store.get_scan(sid)
        p = store.dir / "scans" / sid / "report.json"
        if not s or not re.match(r"^[a-f0-9]{12}$", sid) or not p.exists():
            raise HTTPException(404, "no report yet")
        b = await request.json()
        cfg = ticket_cfgs().get(str(b.get("kind")))
        if not cfg:
            raise HTTPException(400, "set up GitHub or Jira tickets under Settings first")
        findings = json.loads(p.read_text())["findings"]
        fps = b.get("fingerprints")
        chosen = [f for f in findings if f["fingerprint"] in set(fps)] if fps else tk.pick(findings, str(b.get("min_severity") or cfg["min_severity"]))
        if not chosen:
            return {"results": [], "created": 0, "existing": 0}
        if len(chosen) > 50:
            raise HTTPException(400, f"that's {len(chosen)} tickets; raise the minimum severity or pick findings (50 at most at once)")
        try:
            dest = tk.from_config(cfg)
        except tk.TicketError as e:
            raise HTTPException(400, str(e))
        results, made, old = [], 0, 0
        for f in chosen:
            try:
                url, created = dest.create(f, public_link(sid), s["target"])
            except tk.TicketError as e:
                results.append({"fingerprint": f["fingerprint"], "error": str(e)})
                if len(results) == 1 and not made:
                    raise HTTPException(502, str(e))     # the first one failed: settings are wrong, stop here
                continue
            made, old = made + created, old + (not created)
            store.upsert("tickets", {"fingerprint": f["fingerprint"], "kind": cfg["kind"], "target": s["target"]},
                         {"url": url, "scan_id": sid, "created": now_iso()})
            results.append({"fingerprint": f["fingerprint"], "url": url, "created": created})
        audit(request, f"Made {made} {'GitHub issue' if cfg['kind'] == 'github' else 'Jira ticket'}(s)" + (f", {old} already existed" if old else ""), s["target"])
        return {"results": results, "created": made, "existing": old}

    # ------------------------------------------------------------ fixes
    from .fixes import FixJobs
    fixjobs = FixJobs(store, runner.pool)
    app.state.fixjobs = fixjobs

    def fix_scan(sid: str) -> dict:
        s = store.get_scan(sid) if re.match(r"^[a-f0-9]{12}$", sid) else None
        if not s:
            raise HTTPException(404, "no such scan")
        return s

    @app.get("/api/scans/{sid}/fixes")
    def fixes_get(sid: str, _=Depends(user)):
        s = fix_scan(sid)
        st = fixjobs.state(sid)
        st["can_fix"] = fixjobs.can_fix(s)
        row = fixjobs.repo_row(s["target"]) if s["target_type"] == "git" else None
        st["github_repo"] = row["full_name"] if row else None
        st["token_ready"] = bool(row and row.get("token_env") and os.environ.get(row["token_env"]))
        st["ai_available"] = bool(os.environ.get("ANTHROPIC_API_KEY"))
        return st

    @app.post("/api/scans/{sid}/fixes")
    async def fixes_start(sid: str, request: Request, _=Depends(user)):
        s = fix_scan(sid)
        why = fixjobs.can_fix(s)
        if why:
            raise HTTPException(400, f"Can't write fixes: {why}")
        b = await request.json()
        try:
            fixjobs.start(s, bool(b.get("ai")))
        except RuntimeError as e:
            raise HTTPException(409, str(e))
        return {"status": "running"}

    @app.post("/api/scans/{sid}/fixes/pr")
    async def fixes_pr(sid: str, request: Request, _=Depends(user)):
        s = fix_scan(sid)
        b = await request.json()
        if not b.get("confirmed"):
            raise HTTPException(400, "confirm that the branch may be pushed to GitHub")
        from .scheduler import public_link
        try:
            url = fixjobs.open_pr(s, public_link(sid))
        except (RuntimeError, fixer_mod.FixError) as e:
            raise HTTPException(400, str(e))
        except gh_mod_fix.GitHubError as e:
            raise HTTPException(502, str(e))
        return {"url": url}

    @app.get("/api/scans/{sid}/fixes.patch")
    def fixes_patch(sid: str, _=Depends(user)):
        fix_scan(sid)
        p = fixjobs.dir(sid) / "fixes.patch"
        if not p.exists():
            raise HTTPException(404, "no fixes yet")
        return FileResponse(p, filename=f"secagent-{sid}-fixes.patch", media_type="text/x-diff")

    @app.get("/api/scans/{sid}/{name}")
    def report_file(sid: str, name: str, _=Depends(user)):
        if not re.match(r"^[a-f0-9]{12}$", sid) or name not in REPORT_FILES:
            raise HTTPException(404)
        p = store.dir / "scans" / sid / name
        if not p.exists():
            raise HTTPException(404)
        if name.endswith(".html"):
            return HTMLResponse(p.read_text(), headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                                           "frame-ancestors 'self'; sandbox allow-scripts"})
        return FileResponse(p, filename=f"secagent-{sid}-{name}")

    @app.delete("/api/scans/{sid}")
    def scan_del(sid: str, _=Depends(user)):
        s = store.get_scan(sid)
        if s and s["status"] in ("queued", "running"):
            raise HTTPException(409, "wait for the scan to finish")
        store.delete_scan(sid)
        return {"ok": True}

    # ------------------------------------------------------------ paste a URL: quick passive scan, then opt-in deeper scan
    def private_guard(url: str) -> None:
        """Internal addresses (this server, its network, cloud metadata) need a scope entry even for a passive look,
        so a pasted link can't be used to poke around the machine the app runs on."""
        import socket
        from urllib.parse import urlparse
        from ..net import _is_local
        host = (urlparse(url).hostname or "").lower()
        internal = _is_local(host)
        if not internal:
            try:      # a public-looking name can still point at an internal address
                internal = any(_is_local(ai[4][0]) for ai in socket.getaddrinfo(host, None))
            except (OSError, UnicodeError):
                pass  # can't resolve here (for example behind a proxy): the scan itself will say if the site is unreachable
        if internal and not any(scope_mod.ScopeEntry(host=r["host"], max_level=Level.SAFE).matches(host)
                                       for r in store.find("scope", fields=["host"])):
            raise HTTPException(400, f"{host} is an internal address. Add it under Scope & ownership first if you mean to scan it.")

    @app.post("/api/quick-scan")
    async def quick_scan(request: Request, _=Depends(user)):
        b = await request.json()
        url = normalize_url(str(b.get("url", "")))
        private_guard(url)
        sid = store.create_scan(url, "url", "passive", {"confirmed": False, "profile": "standard", "quick": True,
                                                       "auth_profiles": []})
        runner.submit(sid)
        return {"id": sid, "url": url}

    @app.post("/api/scans/{sid}/deeper")
    async def deeper(sid: str, request: Request, _=Depends(user)):
        """Run a Safe scan of the same site. Needs the user's explicit statement that they own it or may test it;
        that statement is recorded as a scope entry, exactly as if they had added it under Scope & ownership."""
        s = store.get_scan(sid)
        if not s or s["target_type"] != "url":
            raise HTTPException(404, "no such website scan")
        b = await request.json()
        if not b.get("confirmed"):
            raise HTTPException(400, "tick the box to confirm you own this site or have written permission to test it")
        from urllib.parse import urlparse
        host = (urlparse(s["target"]).hostname or "").lower()
        rows = store.find("scope")
        entry = next((r for r in rows if scope_mod.ScopeEntry(host=r["host"], max_level=Level.parse(r["max_level"])).matches(host)), None)
        added = False
        if entry is None:
            store.upsert("scope", {"host": host}, {"max_level": "safe", "expires": None,
                         "note": f"added from a quick scan on {dt.date.today()}: you confirmed you own it or may test it"}, auto_id=True)
            added = True
        elif entry.get("expires") and dt.date.fromisoformat(entry["expires"]) < dt.date.today():
            raise HTTPException(400, f"your scope entry for {host} expired on {entry['expires']}; update it under Scope & ownership")
        opts = {"confirmed": True, "profile": "standard", "auth_profiles": [int(x) for x in (b.get("auth_profiles") or []) if str(x).isdigit()]}
        new_id = store.create_scan(s["target"], "url", "safe", opts)
        runner.submit(new_id)
        return {"id": new_id, "scope_added": added}

    # ------------------------------------------------------------ GitHub pull request scans
    from .. import github as gh_mod
    PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}

    def repo_cfg(full_name: str) -> dict | None:
        return store.find_one("github_repos", {"full_name": full_name, "enabled": 1}, ci=True)

    def queue_pr(cfg: dict, pull: dict, repo_full: str) -> str:
        head, base = pull.get("head") or {}, pull.get("base") or {}
        clone = ((base.get("repo") or {}).get("clone_url") or f"https://{gh_mod.web_host()}/{repo_full}.git")
        meta = {"repo": repo_full, "number": int(pull["number"]), "head_sha": head.get("sha", ""), "base_sha": base.get("sha", ""),
                "clone_url": clone, "title": str(pull.get("title", ""))[:200], "html_url": str(pull.get("html_url", ""))[:300],
                "author": str((pull.get("user") or {}).get("login", ""))[:60]}
        if not re.match(r"^[0-9a-f]{40}$", meta["head_sha"]) or not re.match(r"^[0-9a-f]{40}$", meta["base_sha"]):
            raise HTTPException(400, "the pull request is missing its commits")
        for old in store.find("scans", {"target_type": "github-pr", "target": f"{repo_full}#{meta['number']}", "status": "queued"},
                              fields=["id"]):
            store.update_scan(old["id"], status="failed", finished=sch_now(), error="Replaced by a newer push to the same PR.")
        opts = {"pr": meta, "token_env": cfg["token_env"], "min_severity": cfg["min_severity"], "fail_on": cfg["fail_on"],
                "only": [x for x in (cfg.get("engines") or "").split(",") if x],
                "comment": bool(cfg["comment"]), "inline": bool(cfg["inline"]), "status": bool(cfg["status"]),
                "profile": "standard", "confirmed": False, "auth_profiles": []}
        sid = store.create_scan(f"{repo_full}#{meta['number']}", "github-pr", "passive", opts)
        runner.submit(sid)
        return sid

    @app.post("/api/github/webhook")
    async def github_webhook(request: Request):
        """Called by GitHub. Authenticated by the shared secret (HMAC), not by the admin session."""
        secret = os.environ.get("SECAGENT_GITHUB_WEBHOOK_SECRET", "")
        if not secret:
            raise HTTPException(503, "set SECAGENT_GITHUB_WEBHOOK_SECRET on the server first")
        body = await request.body()
        if len(body) > 5 * 1024 * 1024 or not gh_mod.verify_signature(secret, body, request.headers.get("x-hub-signature-256")):
            raise HTTPException(401, "bad signature")
        event = request.headers.get("x-github-event", "")
        delivery = request.headers.get("x-github-delivery", "")[:80]
        if event == "ping":
            return {"ok": True, "note": "pong"}
        if event != "pull_request":
            return JSONResponse({"ignored": f"event {event}"}, status_code=202)
        if delivery:
            if not store.record_delivery(delivery):
                return JSONResponse({"ignored": "already handled"}, status_code=202)
        payload = json.loads(body or b"{}")
        if payload.get("action") not in PR_ACTIONS:
            return JSONResponse({"ignored": f"action {payload.get('action')}"}, status_code=202)
        full = str((payload.get("repository") or {}).get("full_name", ""))
        cfg = repo_cfg(full) if gh_mod.REPO_RE.match(full) else None
        if not cfg:
            return JSONResponse({"ignored": f"{full} is not set up in secagent"}, status_code=202)
        return JSONResponse({"queued": queue_pr(cfg, payload["pull_request"], full)}, status_code=202)

    @app.get("/api/github")
    def github_info(_=Depends(user)):
        repos = store.find("github_repos", sort=[("full_name", 1)])
        for r in repos:
            r["token_set"] = bool(os.environ.get(r["token_env"] or ""))
        runs = [x for x in store.list_scans(300) if x["target_type"] == "github-pr"][:50]
        base = os.environ.get("SECAGENT_WEB_PUBLIC_URL", "").rstrip("/")
        return {"repos": repos, "runs": runs, "secret_set": bool(os.environ.get("SECAGENT_GITHUB_WEBHOOK_SECRET")),
                "webhook_url": f"{base}/api/github/webhook" if base else None, "github_host": gh_mod.web_host()}

    @app.post("/api/github/repos")
    async def github_repo_add(request: Request, _=Depends(user)):
        b = await request.json()
        full = re.sub(r"^https?://[^/]+/", "", str(b.get("full_name", "")).strip()).removesuffix(".git").strip("/")
        if not gh_mod.REPO_RE.match(full):
            raise HTTPException(400, "enter the repository as owner/name")
        if any(k in b for k in ("token", "github_token")):
            raise HTTPException(400, "tokens are secrets: put the token in an environment variable on the server and enter its name")
        env = str(b.get("token_env") or "SECAGENT_GITHUB_TOKEN").strip()
        if not re.match(r"^[A-Z_][A-Z0-9_]{0,63}$", env):
            raise HTTPException(400, "token: enter the name of an environment variable, like SECAGENT_GITHUB_TOKEN")
        sevs = ("critical", "high", "medium", "low", "info")
        ms, fo = b.get("min_severity", "high"), b.get("fail_on", "high")
        if ms not in sevs or fo not in sevs + ("never",):
            raise HTTPException(400, "pick a severity")
        known = {e.name for e in all_engines()}
        engines = [x.strip() for x in str(b.get("engines") or "").split(",") if x.strip()]
        bad = [x for x in engines if x not in known]
        if bad:
            raise HTTPException(400, f"unknown engine(s): {', '.join(bad)}")
        store.upsert("github_repos", {"full_name": full},
                     {"token_env": env, "min_severity": ms, "fail_on": fo, "comment": int(bool(b.get("comment", True))),
                      "inline": int(bool(b.get("inline", True))), "status": int(bool(b.get("status", True))), "enabled": 1,
                      "created": sch_now(), "engines": ",".join(engines)}, auto_id=True)
        return {"ok": True}

    @app.delete("/api/github/repos/{rid}")
    def github_repo_del(rid: int, _=Depends(user)):
        store.delete("github_repos", {"id": rid})
        return {"ok": True}

    @app.post("/api/github/scan")
    async def github_scan_now(request: Request, _=Depends(user)):
        """Scan one PR by hand: owner/name and number (or the PR's link)."""
        b = await request.json()
        raw = str(b.get("pr", "")).strip()
        m = re.match(rf"^(?:https://{re.escape(gh_mod.web_host())}/)?([^/\s]+/[^/\s#]+?)(?:/pull/|#)(\d+)/?$", raw)
        if not m or not gh_mod.REPO_RE.match(m.group(1)):
            raise HTTPException(400, "enter a PR link, or owner/name#number")
        cfg = repo_cfg(m.group(1))
        if not cfg:
            raise HTTPException(400, f"add {m.group(1)} under GitHub first")
        token = os.environ.get(cfg["token_env"] or "", "")
        if not token:
            raise HTTPException(400, f"the token variable {cfg['token_env']} is not set on the server")
        try:
            pull = gh_mod.GitHub(token).pull(m.group(1), int(m.group(2)))
        except gh_mod.GitHubError as e:
            raise HTTPException(400, str(e))
        return {"id": queue_pr(cfg, pull, m.group(1))}

    # ------------------------------------------------------------ scheduled rescans
    def scope_precheck(target_type: str, target: str, level: str, confirmed: bool) -> None:
        """Fail early, in plain words, if a schedule could never pass the authorization gate. Each run re-checks anyway."""
        lvl = Level.parse(level)
        if target_type != "url" or lvl == Level.PASSIVE:
            return
        if not confirmed:
            raise HTTPException(400, "tick the box to confirm you own this target or have written permission to test it")
        from urllib.parse import urlparse
        host = (urlparse(target).hostname or "").lower()
        rows = [scope_mod.ScopeEntry(host=r["host"], max_level=Level.parse(r["max_level"]), note=r.get("note") or "",
                                     expires=dt.date.fromisoformat(r["expires"]) if r.get("expires") else None)
                for r in store.find("scope")]
        e = next((x for x in rows if x.matches(host)), None)
        if not e:
            raise HTTPException(400, f"{host} is not in your scope. Add it under Scope & ownership, or schedule a Passive scan.")
        if e.expired():
            raise HTTPException(400, f"the scope entry for {host} has expired")
        if lvl > e.max_level:
            raise HTTPException(400, f"your scope allows at most {e.max_level.name.lower()} for {host}")
        if lvl == Level.ACTIVE and not scope_mod.is_private_host(host) and not scope_mod.is_verified(host):
            raise HTTPException(400, f"active scans need ownership proof for {host}: use Prove ownership under Scope & ownership")

    def schedule_fields(b: dict) -> dict:
        target_type = str(b.get("target_type", ""))
        if target_type == "upload":
            raise HTTPException(400, "uploaded files can't be rescanned on a schedule; use a git URL or a server folder")
        level = str(b.get("level", "passive"))
        try:
            Level.parse(level)
            timing = sched_mod.validate(b)
            alert = sched_mod.validate_alert(b.get("alert") or {})
        except ValueError as e:
            raise HTTPException(400, str(e))
        target = check_target(target_type, str(b.get("target", "")))
        if target_type == "url":
            private_guard(target)
        else:
            level = "passive"
        confirmed = bool(b.get("confirmed"))
        if target_type in ("host", "domain") and not confirmed:
            raise HTTPException(400, "tick the box to confirm this is yours, or that you're authorized to test it")
        scope_precheck(target_type, target, level, confirmed)
        profile = b.get("profile", "standard")
        if profile not in ("quick", "standard", "deep"):
            raise HTTPException(400, "depth must be quick, standard or deep")
        opts = {"confirmed": confirmed, "profile": profile, "ai": bool(b.get("ai")), "offline": bool(b.get("offline")),
                "sbom": bool(b.get("sbom")), "auth_profiles": [int(x) for x in (b.get("auth_profiles") or []) if str(x).isdigit()]}
        spec = str(b.get("api_spec") or "").strip()
        if spec:
            if not re.match(r"^https?://", spec):
                raise HTTPException(400, "API spec must be a URL on the scanned site")
            opts["api_spec"] = spec
        name = str(b.get("name") or "").strip()[:80] or target
        keep = int(b.get("keep_runs") or 30)
        if not 2 <= keep <= 500:
            raise HTTPException(400, "keep between 2 and 500 runs")
        return {"name": name, "target_type": target_type, "target": target, "level": level, "options": opts,
                "alert": alert, "keep_runs": keep, "every_hours": None, "at_time": None, "weekday": None, **timing}

    def schedule_out(s: dict) -> dict:
        last = store.get_scan(s["last_scan_id"]) if s.get("last_scan_id") else None
        s["describe"] = sched_mod.describe(s)
        s["last_status"] = last["status"] if last else None
        s["last_grade"] = last["grade"] if last else None
        s["last_counts"] = last["counts"] if last else None
        return s

    @app.get("/api/schedules")
    def schedules(_=Depends(user)):
        return [schedule_out(s) for s in store.list_schedules()]

    @app.get("/api/schedules/meta")
    def schedules_meta(_=Depends(user)):
        from .. import notify
        return {"smtp": notify.smtp_configured(), "public_url": bool(sched_mod.public_link("x")),
                "weekdays": list(sched_mod.WEEKDAYS)}

    @app.get("/api/schedules/{sid}")
    def schedule_get(sid: int, _=Depends(user)):
        s = store.get_schedule(sid)
        if not s:
            raise HTTPException(404, "no such schedule")
        s = schedule_out(s)
        s["runs"] = [r for r in store.list_scans(1000) if r.get("schedule_id") == sid][:100]
        return s

    @app.post("/api/schedules")
    async def schedule_create(request: Request, _=Depends(user)):
        b = await request.json()
        f = schedule_fields(b)
        f["enabled"] = 1
        f["next_run"] = sched_mod.iso(sched_mod.next_run(f, dt.datetime.now(dt.timezone.utc)))
        new_id = store.create_schedule(**f)
        first = scheduler.run_now(new_id) if b.get("run_now") else None
        return {"id": new_id, "next_run": f["next_run"], "first_scan": first}

    @app.put("/api/schedules/{sid}")
    async def schedule_update(sid: int, request: Request, _=Depends(user)):
        if not store.get_schedule(sid):
            raise HTTPException(404, "no such schedule")
        f = schedule_fields(await request.json())
        f["next_run"] = sched_mod.iso(sched_mod.next_run(f, dt.datetime.now(dt.timezone.utc)))
        store.update_schedule(sid, **f)
        return {"ok": True, "next_run": f["next_run"]}

    @app.post("/api/schedules/{sid}/enabled")
    async def schedule_toggle(sid: int, request: Request, _=Depends(user)):
        s = store.get_schedule(sid)
        if not s:
            raise HTTPException(404, "no such schedule")
        on = bool((await request.json()).get("enabled"))
        nxt = sched_mod.iso(sched_mod.next_run(s, dt.datetime.now(dt.timezone.utc))) if on else s["next_run"]
        store.update_schedule(sid, enabled=int(on), next_run=nxt)
        return {"ok": True}

    @app.post("/api/schedules/{sid}/run")
    def schedule_run(sid: int, _=Depends(user)):
        try:
            return {"id": scheduler.run_now(sid)}
        except KeyError:
            raise HTTPException(404, "no such schedule")
        except RuntimeError as e:
            raise HTTPException(409, str(e))

    @app.post("/api/schedules/{sid}/test-alert")
    def schedule_test(sid: int, _=Depends(user)):
        try:
            return {"results": scheduler.test_alert(sid)}
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.delete("/api/schedules/{sid}")
    def schedule_del(sid: int, keep_scans: bool = True, _=Depends(user)):
        store.delete_schedule(sid, keep_scans=keep_scans)
        return {"ok": True}

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.exception_handler(HTTPException)
    async def http_err(request, exc):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)

    return app
