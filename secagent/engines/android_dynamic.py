"""Android dynamic testing: install the app on an emulator, run it, and look at what it really does.

Two ways to run it, both opt-in:

* `--android-device SERIAL` (or `auto`): secagent drives the emulator itself over `adb`. It installs the APK,
  launches it, opens every exported screen and content provider the way another app could, watches the
  system log and the app's network connections while it runs, then reads the app's private storage
  (when the emulator allows root or the app is debuggable) for passwords and tokens saved in plain text.
* `--android-mobsf`: hand the same job to a MobSF server that has an emulator attached (MOBSF_URL +
  MOBSF_API_KEY). MobSF adds Frida hooks and TLS tests (pinning, cleartext, bad certificates).

Safety: only emulators are used unless the operator passes `--android-allow-device`, because the test installs
the app, clears the system log and grants the app's permissions. Screens and providers whose names suggest they
delete, pay, log out or reset are never opened. Nothing is sent to the network by secagent itself.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
import uuid
import zipfile

from ..models import Finding, Severity
from . import axml
from .base import Engine, EngineSkipped, ScanContext
from .builtin_code import scan_text_for_secrets

ANDROID = "http://schemas.android.com/apk/res/android"
RISKY_COMPONENT = re.compile(r"(?i)(delete|remove|wipe|reset|logout|signout|pay|purchase|checkout|transfer|uninstall|factory)")
SECRET_IN_STORAGE = re.compile(
    r"(?i)<string name=\"([^\"]*(pass(word|wd)?|pin|secret|token|session|api[_-]?key|auth)[^\"]*)\">([^<]{4,})</string>")
SECRET_IN_LOG = re.compile(r"(?i)\b(pass(word|wd)?|pin|secret|token|session[_-]?id|api[_-]?key|authorization)\b\s*[:=]\s*(\S{4,})")
OWASP_MOBILE = {"M5": "M5: Insecure Communication", "M8": "M8: Security Misconfiguration", "M9": "M9: Insecure Data Storage",
                "M1": "M1: Improper Credential Usage"}


def _F(rule, title, sev, loc, why, fix, cwe, m, ev="", conf="high") -> Finding:
    return Finding(rule_id=f"android-dyn.{rule}", title=title, severity=sev, engine="android-dynamic", location=loc,
                   description=why, evidence=ev[:200], fix=fix, cwe=[cwe], owasp=[OWASP_MOBILE.get(m, m)], confidence=conf,
                   tags=["dynamic", "android"])


# ---------------------------------------------------------------- what the APK declares

def app_info(apk: str) -> dict:
    """Package name, launcher activity, and exported components without a permission, from the manifest."""
    with zipfile.ZipFile(apk) as z:
        if "AndroidManifest.xml" not in z.namelist():
            raise EngineSkipped("dynamic testing needs a single .apk (install split bundles yourself first)")
        root = axml.decode(z.read("AndroidManifest.xml"))
    pkg = root.get("package", "")

    def full(name: str) -> str:
        return pkg + name if name.startswith(".") else (name if "." in name else f"{pkg}.{name}")

    def attr(el, name):
        return el.get(name) if el.get(name) is not None else el.get(f"{{{ANDROID}}}{name}")

    sdk = root.find("uses-sdk")
    target = int(attr(sdk, "targetSdkVersion") or 0) if sdk is not None and str(attr(sdk, "targetSdkVersion") or "").isdigit() else 0
    info = {"package": pkg, "launcher": None, "activities": [], "providers": [], "debuggable": False}
    app = root.find("application")
    if app is None:
        return info
    info["debuggable"] = str(attr(app, "debuggable")).lower() == "true"
    for kind in ("activity", "activity-alias", "provider"):
        for comp in app.findall(kind):
            name = full(attr(comp, "name") or "")
            actions = " ".join((attr(a, "name") or "") for a in comp.iter("action"))
            cats = " ".join((attr(c, "name") or "") for c in comp.iter("category"))
            if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                info["launcher"] = info["launcher"] or name
                continue
            exp = attr(comp, "exported")
            exported = str(exp).lower() == "true" if exp is not None else (comp.find("intent-filter") is not None and target < 31)
            if not exported or attr(comp, "permission") or (kind == "provider" and (attr(comp, "readPermission"))):
                continue
            if kind == "provider":
                for auth in (attr(comp, "authorities") or "").split(";"):
                    if auth:
                        info["providers"].append({"name": name, "authority": auth})
            else:
                info["activities"].append(name)
    return info


# ---------------------------------------------------------------- adb

class Adb:
    def __init__(self, serial: str, binary: str | None = None, timeout: int = 120):
        self.serial, self.timeout = serial, timeout
        self.bin = binary or os.environ.get("ADB") or shutil.which("adb")
        if not self.bin:
            raise EngineSkipped("adb not found (install Android platform-tools or set ADB=/path/to/adb)")

    def run(self, *args: str, timeout: int | None = None, check: bool = False) -> str:
        p = subprocess.run([self.bin, "-s", self.serial, *args], capture_output=True, timeout=timeout or self.timeout)
        out = (p.stdout or b"").decode("utf-8", "replace")
        if check and p.returncode != 0:
            raise RuntimeError(f"adb {' '.join(args[:3])} failed: {(p.stderr or b'').decode('utf-8', 'replace')[-300:] or out[-300:]}")
        return out

    def raw(self, *args: str, timeout: int | None = None) -> bytes:
        p = subprocess.run([self.bin, "-s", self.serial, "exec-out", *args], capture_output=True, timeout=timeout or self.timeout)
        return p.stdout or b""

    def shell(self, cmd: str, timeout: int | None = None) -> str:
        return self.run("shell", cmd, timeout=timeout)

    @staticmethod
    def devices(binary: str | None = None) -> list[str]:
        b = binary or os.environ.get("ADB") or shutil.which("adb")
        if not b:
            return []
        out = subprocess.run([b, "devices"], capture_output=True, text=True, timeout=30).stdout
        return [ln.split()[0] for ln in out.splitlines()[1:] if ln.strip().endswith("device")]

    def is_emulator(self) -> bool:
        if self.serial.startswith("emulator-"):
            return True
        props = self.shell("getprop ro.kernel.qemu; getprop ro.boot.qemu; getprop ro.hardware").split()
        return "1" in props or any(p in ("ranchu", "goldfish", "vbox86") for p in props)


def parse_net(text: str, uid: str) -> list[tuple[str, int]]:
    """Remote (ip, port) pairs of the app's TCP connections from /proc/net/tcp and tcp6."""
    out = []
    for ln in text.splitlines():
        f = ln.split()
        if len(f) < 8 or not f[0].endswith(":") or f[7] != uid or f[3] == "0A":      # 0A = LISTEN
            continue
        addr, port = f[2].rsplit(":", 1)
        try:
            p = int(port, 16)
            if len(addr) == 8:
                ip = ".".join(str(b) for b in bytes.fromhex(addr)[::-1])
            else:
                b = bytes.fromhex(addr)
                words = [b[i:i + 4][::-1] for i in range(0, 16, 4)]
                raw = b"".join(words)
                ip = (".".join(str(x) for x in raw[12:]) if raw[:12] == b"\0" * 10 + b"\xff\xff"
                      else ":".join(raw[i:i + 2].hex() for i in range(0, 16, 2)))
        except ValueError:
            continue
        if p and ip not in ("0.0.0.0", "127.0.0.1", "::1", "0000:0000:0000:0000:0000:0000:0000:0000"):
            out.append((ip, p))
    return out


class AdbRun:
    """One dynamic test of one app on one device."""

    def __init__(self, ctx: ScanContext, adb: Adb, apk: str, info: dict, wait: int):
        self.ctx, self.adb, self.apk, self.info, self.wait = ctx, adb, apk, info, wait
        self.pkg = info["package"]
        self.findings: list[Finding] = []
        self.notes: list[str] = []
        self.conns: set[tuple[str, int]] = set()

    def go(self) -> list[Finding]:
        a, pkg = self.adb, self.pkg
        was_installed = f"package:{pkg}" in a.shell(f"pm list packages {pkg}").split()
        self.ctx.log(f"  [android-dynamic] installing {os.path.basename(self.apk)} on {a.serial}")
        out = a.run("install", "-r", "-t", "-g", self.apk, timeout=300)
        if "Success" not in out:
            raise RuntimeError(f"install failed: {out.strip()[-200:]}")
        try:
            uid = self._uid()
            a.run("logcat", "-c")
            a.shell(f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1")
            self._watch(min(5, self.wait), uid)
            self._exported_activities(uid)
            self._providers()
            self._watch(max(0, self.wait - 5), uid)
            self._log(uid)
            self._network()
            self._storage()
        finally:
            a.shell(f"am force-stop {pkg}")
            if not was_installed and not self.ctx.options.get("android_keep_app"):
                a.run("uninstall", pkg, timeout=120)
        return self.findings

    def _uid(self) -> str:
        m = re.search(r"uid:(\d+)", self.adb.shell(f"pm list packages -U {self.pkg}")) or \
            re.search(r"userId=(\d+)", self.adb.shell(f"dumpsys package {self.pkg}"))
        return m.group(1) if m else ""

    def _watch(self, seconds: int, uid: str) -> None:
        end = time.monotonic() + seconds
        while True:
            if uid:
                self.conns.update(parse_net(self.adb.shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"), uid))
            if time.monotonic() >= end:
                break
            time.sleep(min(2.0, max(0.0, end - time.monotonic())))

    def _exported_activities(self, uid: str) -> None:
        for act in self.info["activities"][:25]:
            short = act.rsplit(".", 1)[-1]
            if RISKY_COMPONENT.search(short):
                self.notes.append(f"Skipped opening {short}: its name suggests it changes or deletes data.")
                continue
            # start it the way any other app could: no extras, from the shell user (not the app itself)
            out = self.adb.shell(f"am start -W -n {self.pkg}/{act}")
            self.adb.shell("input keyevent 4")
            if "Error" in out or "SecurityException" in out or "not exported" in out:
                continue
            self.findings.append(_F(
                "exported-activity-opens", f"Any app can open the {short} screen", Severity.MEDIUM, f"{self.pkg}/{act}",
                "On the device, this screen opened when another app asked for it, with no permission check. If it shows "
                "account data or acts on input from the intent, other apps on the phone can use that.",
                "Set android:exported=\"false\" unless other apps really need it, or protect it with a signature-level permission, "
                "and treat every intent extra as untrusted input.", "CWE-926", "M8", ev=out.strip().splitlines()[0] if out.strip() else ""))

    def _providers(self) -> None:
        for p in self.info["providers"][:15]:
            if RISKY_COMPONENT.search(p["name"]):
                continue
            out = self.adb.shell(f"content query --uri content://{p['authority']}/")
            rows = [ln for ln in out.splitlines() if ln.startswith("Row:")]
            if rows:
                self.findings.append(_F(
                    "provider-readable", f"Any app can read data from {p['authority']}", Severity.HIGH, f"content://{p['authority']}/",
                    f"On the device, a plain query returned {len(rows)} row(s) without any permission.",
                    "Set android:exported=\"false\" on the provider, or require a signature-level readPermission.",
                    "CWE-200", "M9", ev=_mask(rows[0])))

    def _log(self, uid: str) -> None:
        text = self.adb.run("logcat", "-d", "-v", "brief", f"--uid={uid}") if uid else ""
        if not text.strip() or "Invalid" in text[:200] or "unknown option" in text[:200]:
            pid = self.adb.shell(f"pidof {self.pkg}").strip().split()
            text = self.adb.run("logcat", "-d", "-v", "brief", f"--pid={pid[0]}") if pid else ""
        hits = [ln for ln in text.splitlines() if SECRET_IN_LOG.search(ln)]
        hits += [f.evidence for f in scan_text_for_secrets(text, "logcat", self.ctx.options.get("engine_name", "android-dynamic"))]
        if hits:
            self.findings.append(_F(
                "secret-in-log", "App writes passwords or tokens to the system log", Severity.HIGH, f"logcat ({self.pkg})",
                f"While the app ran, {len(hits)} log line(s) contained what looks like a credential. On older Android and on "
                "rooted or debug phones, other apps and anyone with USB access can read these logs.",
                "Remove these log calls from release builds (or strip them with R8/ProGuard rules), and never log request "
                "headers or form fields.", "CWE-532", "M9", ev=_mask(hits[0])))

    def _network(self) -> None:
        plain = sorted({c for c in self.conns if c[1] in (80, 8080, 21, 23)})
        if plain:
            ip, port = plain[0]
            self.findings.append(_F(
                "cleartext-connection", "App opened an unencrypted connection", Severity.MEDIUM, f"{ip}:{port}",
                f"While it ran, the app connected to {len(plain)} address(es) on plain-text ports (HTTP, FTP or Telnet). Anyone "
                "on the same Wi-Fi can read or change that traffic.",
                "Use HTTPS for every request and set usesCleartextTraffic=\"false\" (or a network security config that forbids it).",
                "CWE-319", "M5", ev=", ".join(f"{i}:{p}" for i, p in plain[:5])))
        if self.conns:
            self.notes.append(f"The app connected to {len({c[0] for c in self.conns})} address(es) while it ran.")

    def _storage_cmd(self) -> str | None:
        for prefix in (f"run-as {self.pkg} ", "su 0 ", "su root "):
            if "uid=" in self.adb.shell(f"{prefix}id"):
                return prefix
        return None

    def _storage(self) -> None:
        prefix = self._storage_cmd()
        files: list[tuple[str, bytes]] = []
        base = f"/data/data/{self.pkg}"
        if prefix is None:
            self.notes.append("Couldn't read the app's private storage: the emulator has no root and the app isn't debuggable. "
                              "Use an emulator image without Google Play (those allow root) to include this check.")
        else:
            listing = self.adb.shell(f"{prefix}find {base} -type f -size -2048k 2>/dev/null")
            for path in [p.strip() for p in listing.splitlines() if p.strip().startswith(base)][:200]:
                files.append((path, self.adb.raw(*f"{prefix}cat".split(), path)))
            world = [p.strip() for p in self.adb.shell(f"{prefix}find {base} -type f -perm -o+r 2>/dev/null").splitlines()
                     if p.strip().startswith(base)]
            if world:
                self.findings.append(_F(
                    "world-readable-file", "App saves files other apps can read", Severity.MEDIUM, world[0],
                    f"{len(world)} file(s) in the app's private folder are readable by every app on the phone.",
                    "Create files with MODE_PRIVATE and don't chmod them; use EncryptedFile for anything sensitive.",
                    "CWE-732", "M9", ev=", ".join(os.path.basename(w) for w in world[:5])))
        ext = f"/sdcard/Android/data/{self.pkg}"
        for path in [p.strip() for p in self.adb.shell(f"find {ext} -type f -size -2048k 2>/dev/null").splitlines()
                     if p.strip().startswith(ext)][:100]:
            files.append((path, self.adb.raw("cat", path)))
        total = 0
        for path, data in files:
            total += len(data)
            if total > 20_000_000:
                break
            text = data.decode("utf-8", "replace") if not data.startswith(b"SQLite format 3") else _strings(data)
            shared = path.startswith("/sdcard")
            where = "shared storage" if shared else "private storage"
            m = SECRET_IN_STORAGE.search(text)
            if m and not re.match(r"(?i)^(true|false|null|0|1)$", m.group(4)):
                pw = bool(re.search(r"(?i)pass|pin", m.group(1)))
                self.findings.append(_F(
                    "plaintext-credential", f"App stores {'a password' if pw else 'a token'} in plain text ({where})",
                    Severity.HIGH if pw or shared else Severity.MEDIUM, path,
                    "Anyone who gets a backup of the phone, roots it, or (for shared storage) any app with storage access can "
                    "read this value and sign in as the user.",
                    "Don't store passwords at all; keep tokens in EncryptedSharedPreferences or the Android Keystore.",
                    "CWE-312", "M9", ev=_mask(m.group(0))))
                continue
            for f in scan_text_for_secrets(text, path, "android-dynamic")[:1]:
                if f.rule_id != "secret.generic":
                    self.findings.append(_F(
                        "secret-in-storage", f"{f.title.replace('Hardcoded ', '')} saved on the device ({where})",
                        Severity.HIGH if shared else Severity.MEDIUM, path,
                        "The app writes this credential to the device, where backups, root access or other apps can reach it.",
                        "Keep keys on the server, or in the Android Keystore if the device must hold one.", "CWE-312", "M9",
                        ev=_mask(f.evidence)))


def _strings(data: bytes) -> str:
    return "\n".join(m.decode("ascii", "replace") for m in re.findall(rb"[\x20-\x7e<>/=\"]{6,}", data[:5_000_000]))


def _mask(s: str) -> str:
    """Show where a secret is without showing the secret."""
    def hide(m):
        v = m.group(0)
        return v[:3] + "*" * max(3, len(v) - 3) if len(v) > 6 else "****"
    return re.sub(r"(?<=[=:>])[A-Za-z0-9+/_\-.!@#$%^&*]{4,}", hide, s)[:200]


# ---------------------------------------------------------------- MobSF dynamic analyzer

class MobsfDynamic:
    """Drives MobSF's dynamic analyzer over its REST API (MobSF must already have an emulator attached)."""

    def __init__(self, base: str, key: str, timeout: int = 300):
        self.base, self.key, self.timeout = base.rstrip("/"), key, timeout

    def post(self, path: str, data: dict | None = None, files: dict | None = None) -> dict:
        if files:
            boundary = uuid.uuid4().hex
            body = b""
            for name, (fname, blob) in files.items():
                body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{fname}\"\r\n"
                         "Content-Type: application/octet-stream\r\n\r\n").encode() + blob + b"\r\n"
            body += f"--{boundary}--\r\n".encode()
            ctype = f"multipart/form-data; boundary={boundary}"
        else:
            body, ctype = urllib.parse.urlencode(data or {}).encode(), "application/x-www-form-urlencoded"
        req = urllib.request.Request(self.base + path, data=body, method="POST",
                                     headers={"Authorization": self.key, "X-Mobsf-Api-Key": self.key, "Content-Type": ctype})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310  operator-configured MobSF URL
                return json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read().decode()).get("error") or e.reason
            except Exception:  # noqa: BLE001
                msg = e.reason
            raise RuntimeError(f"MobSF {path}: {msg}") from None

    def run(self, ctx: ScanContext, apk: str, wait: int) -> tuple[list[Finding], list[str]]:
        notes = []
        with open(apk, "rb") as fh:
            up = self.post("/api/v1/upload", files={"file": (os.path.basename(apk), fh.read())})
        h = up.get("hash")
        if not h:
            raise RuntimeError(f"MobSF upload failed: {up}")
        self.post("/api/v1/scan", {"hash": h})                 # dynamic analysis needs the static report first
        ctx.log("  [android-dynamic] MobSF is installing and starting the app on its emulator")
        try:
            self.post("/api/v1/dynamic/start_analysis", {"hash": h})
        except RuntimeError as e:
            if "runtime or device" in str(e) or "ANALYZER_IDENTIFIER" in str(e):
                raise EngineSkipped("MobSF has no Android emulator attached. Start one, then set MOBSF_ANALYZER_IDENTIFIER "
                                    "on the MobSF server (see SETUP.md, Android dynamic testing)") from None
            raise
        try:
            self.post("/api/v1/frida/instrument", {"hash": h, "default_hooks": "api_monitor,ssl_pinning_bypass,root_bypass,debugger_check",
                                                  "auxiliary_hooks": "", "frida_code": ""})
            self.post("/api/v1/android/activity", {"hash": h, "test": "exported"})
        except RuntimeError as e:
            notes.append(f"MobSF exported-screen test didn't run: {e}")
        tls = {}
        try:
            tls = self.post("/api/v1/android/tls_tests", {"hash": h}).get("tls_tests") or {}
        except RuntimeError as e:
            notes.append(f"MobSF TLS tests didn't run: {e}")
        time.sleep(max(0, wait))
        self.post("/api/v1/dynamic/stop_analysis", {"hash": h})
        rep = self.post("/api/v1/dynamic/report_json", {"hash": h})
        return parse_mobsf_dynamic(rep, tls), notes


def parse_mobsf_dynamic(rep: dict, tls: dict | None = None) -> list[Finding]:
    out: list[Finding] = []
    tls = tls or rep.get("tls_tests") or {}
    pkg = rep.get("package") or "app"
    if tls.get("tls_misconfigured"):
        out.append(_F("tls-misconfigured", "App accepts bad TLS certificates", Severity.HIGH, pkg,
                      "MobSF intercepted the app's HTTPS traffic with an untrusted certificate and the app kept talking. "
                      "Anyone on the same network can read and change it.",
                      "Remove custom TrustManagers/HostnameVerifiers that accept everything; use the platform defaults.",
                      "CWE-295", "M5"))
    if tls.get("has_cleartext"):
        out.append(_F("cleartext-connection", "App sends traffic without encryption", Severity.MEDIUM, pkg,
                      "MobSF saw plain HTTP traffic from the app.", "Use HTTPS everywhere and forbid cleartext in the network "
                      "security config.", "CWE-319", "M5"))
    if tls.get("no_tls_pin_or_transparency"):
        out.append(_F("no-pinning", "No certificate pinning or transparency check", Severity.INFO, pkg,
                      "With a user-installed CA certificate, the app's traffic can be read. That matters most for banking and health apps.",
                      "Consider certificate pinning (or Certificate Transparency checks) for your own API hosts.", "CWE-295", "M5",
                      conf="medium"))
    for u in sorted({u for u in rep.get("urls") or [] if str(u).startswith("http://")})[:1]:
        n = len({x for x in rep.get("urls") or [] if str(x).startswith("http://")})
        out.append(_F("cleartext-url", "App requested http:// addresses", Severity.MEDIUM, str(u)[:200],
                      f"MobSF saw {n} unencrypted URL(s) during the run.", "Switch these to HTTPS.", "CWE-319", "M5"))
    acts = rep.get("exported_activity_tester") or []
    if acts:
        names = [str(a.get("name") if isinstance(a, dict) else a).rsplit("/", 1)[-1] for a in acts][:5]
        out.append(_F("exported-activity-opens", f"{len(acts)} exported screen(s) open from any app", Severity.MEDIUM, pkg,
                      "MobSF opened these screens the way another app could, with no permission check.",
                      "Set android:exported=\"false\" or protect them with a signature permission.", "CWE-926", "M8",
                      ev=", ".join(names)))
    for d, v in (rep.get("domains") or {}).items():
        if isinstance(v, dict) and str(v.get("bad", "")).lower() == "yes":
            out.append(_F("bad-domain", f"App contacted a domain flagged as malicious: {d}", Severity.HIGH, d,
                          "The domain is on MobSF's malware domain list.", "Find which library or code calls it and remove it.",
                          "CWE-506", "M8"))
    return out


# ---------------------------------------------------------------- engine

class AndroidDynamic(Engine):
    name = "android-dynamic"
    kinds = ("mobile",)
    binary = "adb"
    opt_in = True
    weight = 4
    description = ("Android dynamic test on an emulator: install, run, open exported screens/providers, watch logs and "
                   "connections, read app storage (opt-in: --android-device or --android-mobsf)")

    def requested(self, ctx: ScanContext | None) -> bool:
        o = (ctx.options if ctx else {}) or {}
        return bool(o.get("android_device") or o.get("android_mobsf"))

    def available(self, ctx: ScanContext | None = None) -> tuple[bool, str]:
        o = (ctx.options if ctx else {}) or {}
        if ctx is not None and ctx.target.platform not in (None, "android"):
            return False, "Android apps only"
        if o.get("android_mobsf"):
            if os.environ.get("MOBSF_URL") and os.environ.get("MOBSF_API_KEY"):
                return True, "MobSF dynamic analyzer " + os.environ["MOBSF_URL"]
            return False, "set MOBSF_URL and MOBSF_API_KEY for a MobSF server with an emulator attached"
        if not o.get("android_device"):
            return False, "opt in with --android-device SERIAL (an emulator) or --android-mobsf"
        if not (os.environ.get("ADB") or shutil.which("adb")):
            return False, "install Android platform-tools (adb) or set ADB=/path/to/adb"
        return True, "adb"

    def run(self, ctx: ScanContext) -> list[Finding]:
        ok, why = self.available(ctx)
        if not ok:
            raise EngineSkipped(why)
        apk = ctx.target.path
        wait = int(ctx.options.get("android_wait", 30))
        notes = ctx.options.setdefault("engine_notes", [])
        if ctx.options.get("android_mobsf"):
            res, n = MobsfDynamic(os.environ["MOBSF_URL"], os.environ["MOBSF_API_KEY"]).run(ctx, apk, wait)
            notes.extend(n)
            notes.append(f"Ran the app on MobSF's emulator for about {wait} seconds.")
            return res
        info = app_info(apk)
        if not info["package"]:
            raise EngineSkipped("couldn't read the package name from the APK")
        serial = ctx.options["android_device"]
        if serial == "auto":
            devs = Adb.devices()
            emus = [d for d in devs if d.startswith("emulator-")] or devs
            if not emus:
                raise EngineSkipped("no device found by `adb devices`; start an emulator first")
            serial = emus[0]
        adb = Adb(serial)
        if not adb.is_emulator() and not ctx.options.get("android_allow_device"):
            raise EngineSkipped(f"{serial} looks like a real phone. Dynamic tests install the app and grant its permissions, "
                                "so they run on emulators only unless you add --android-allow-device")
        r = AdbRun(ctx, adb, apk, info, wait)
        found = r.go()
        notes.append(f"Ran {info['package']} on {serial} for about {wait} seconds: tried {len(info['activities'])} exported "
                     f"screen(s) and {len(info['providers'])} provider(s).")
        notes.extend(r.notes)
        return found
