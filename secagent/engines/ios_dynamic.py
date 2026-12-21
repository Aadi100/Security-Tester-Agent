"""iOS dynamic testing on a Mac: install the app in the iOS Simulator, run it, and look at what it really does.

Opt-in with `--ios-simulator auto` (or a simulator UDID). Needs a Mac with Xcode (`xcrun simctl`). The simulator only
runs *simulator builds* (`xcodebuild -sdk iphonesimulator`, an .app folder or a zip of one); App Store and device
.ipa files can't run there, and secagent says so instead of guessing.

What it checks while the app runs:
* the app's log lines (unified log) for passwords and tokens,
* its network connections (simulator apps are ordinary Mac processes, so `lsof` sees them) for plain HTTP,
* custom URL schemes: each is opened with an odd but harmless link, and a crash is reported,
* afterwards, the app's data folder (UserDefaults plists, Documents, Caches, SQLite databases) for passwords,
  tokens and keys saved in plain text, and the simulator keychain for items readable while the phone is locked.

Safety: only simulators are used, never a real iPhone; the app is uninstalled afterwards unless you keep it.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

from ..models import Finding, Severity
from .base import Engine, EngineSkipped, ScanContext
from .builtin_code import scan_text_for_secrets

SECRET_KEY = re.compile(r"(?i)(pass(word|wd|code)?|pin|secret|token|session|api[_-]?key|auth|credential|private[_-]?key)")
LOG_SECRET = re.compile(r"(?i)\b(pass(word|wd)?|pin|secret|token|session[_-]?id|api[_-]?key|authorization)\b\s*[:=]\s*(\S{4,})")
OWASP = {"M5": "M5: Insecure Communication", "M8": "M8: Security Misconfiguration", "M9": "M9: Insecure Data Storage",
         "M4": "M4: Insufficient Input/Output Validation"}
ALWAYS_CLASSES = {"dk": "kSecAttrAccessibleAlways", "dku": "kSecAttrAccessibleAlwaysThisDeviceOnly"}


def _F(rule, title, sev, loc, why, fix, cwe, m, ev="", conf="high") -> Finding:
    return Finding(rule_id=f"ios-dyn.{rule}", title=title, severity=sev, engine="ios-dynamic", location=loc, description=why,
                   fix=fix, evidence=ev[:200], cwe=[cwe], owasp=[OWASP.get(m, m)], confidence=conf, tags=["dynamic", "ios"])


def _mask(s: str) -> str:
    return re.sub(r"(?<=[=:>])[A-Za-z0-9+/_\-.!@#$%^&*]{4,}", lambda m: m.group(0)[:3] + "*" * max(3, len(m.group(0)) - 3), s)[:200]


def find_app(path: str, work: str, allow_device: bool = False) -> str:
    """Return a simulator .app folder from a .app, a zip holding one, or an .ipa (refused if it is a device build)."""
    p = Path(path)
    if p.is_dir() and p.suffix == ".app":
        app = p
    else:
        if not zipfile.is_zipfile(p):
            raise EngineSkipped("the iOS simulator needs an .app folder, or a .zip/.ipa that holds one")
        dest = Path(tempfile.mkdtemp(prefix="secagent-iosapp-", dir=work))
        with zipfile.ZipFile(p) as z:
            for n in z.namelist():
                if n.startswith("/") or ".." in Path(n).parts:
                    raise EngineSkipped("the archive has unsafe paths")
            z.extractall(dest)
        apps = sorted(dest.glob("*.app")) + sorted(dest.glob("Payload/*.app"))
        if not apps:
            raise EngineSkipped("no .app found in the archive")
        app = apps[0]
    info = plistlib.loads((app / "Info.plist").read_bytes())
    plat = str(info.get("DTPlatformName") or "").lower()
    if not allow_device and plat == "iphoneos" or (not allow_device and not plat and "iphoneos" in [s.lower() for s in info.get("CFBundleSupportedPlatforms", [])]):
        raise EngineSkipped("this is a device build, and the iOS Simulator only runs simulator builds. Build one with "
                            "xcodebuild -sdk iphonesimulator (or Product > Build in Xcode with a simulator selected)")
    return str(app)


class Sim:
    def __init__(self, udid: str, xcrun: str | None = None, timeout: int = 180):
        self.udid, self.timeout = udid, timeout
        self.xcrun = xcrun or os.environ.get("XCRUN") or shutil.which("xcrun")
        if not self.xcrun:
            raise EngineSkipped("xcrun not found: iOS dynamic testing needs a Mac with Xcode")

    def run(self, *args: str, check=True, timeout: int | None = None) -> str:
        p = subprocess.run([self.xcrun, "simctl", *args], capture_output=True, text=True, timeout=timeout or self.timeout)
        if check and p.returncode != 0:
            raise RuntimeError(f"simctl {args[0]} failed: {(p.stderr or p.stdout).strip()[-300:]}")
        return p.stdout

    @staticmethod
    def booted(xcrun: str | None = None) -> list[dict]:
        x = xcrun or os.environ.get("XCRUN") or shutil.which("xcrun")
        if not x:
            return []
        out = subprocess.run([x, "simctl", "list", "devices", "booted", "-j"], capture_output=True, text=True, timeout=60).stdout
        try:
            devs = json.loads(out).get("devices", {})
        except ValueError:
            return []
        return [d for rt, ds in devs.items() for d in ds if d.get("state") == "Booted" and "iOS" in rt]


class SimRun:
    def __init__(self, ctx: ScanContext, sim: Sim, app: str, wait: int):
        self.ctx, self.sim, self.app, self.wait = ctx, sim, app, wait
        self.info = plistlib.loads((Path(app) / "Info.plist").read_bytes())
        self.bundle = self.info.get("CFBundleIdentifier", "")
        self.exe = self.info.get("CFBundleExecutable", "")
        self.findings: list[Finding] = []
        self.notes: list[str] = []
        self.conns: set[tuple[str, int]] = set()

    def go(self) -> list[Finding]:
        s = self.sim
        installed = self.bundle in s.run("listapps", s.udid, check=False)
        self.ctx.log(f"  [ios-dynamic] installing {Path(self.app).name} on simulator {s.udid[:8]}")
        s.run("install", s.udid, self.app, timeout=300)
        log_proc = None
        try:
            logf = tempfile.NamedTemporaryFile("w+", suffix=".log", delete=False, dir=self.ctx.workdir)
            log_proc = subprocess.Popen([s.xcrun, "simctl", "spawn", s.udid, "log", "stream", "--style", "compact", "--level", "debug",
                                         "--predicate", f'process == "{self.exe}"'], stdout=logf, stderr=subprocess.DEVNULL)
            time.sleep(1.5)                      # let the log stream attach before the app starts
            s.run("launch", s.udid, self.bundle)
            self._watch(min(5, self.wait))
            self._schemes()
            self._watch(max(0, self.wait - 5))
        finally:
            if log_proc:
                log_proc.terminate()
                try:
                    log_proc.wait(10)
                except subprocess.TimeoutExpired:
                    log_proc.kill()
            s.run("terminate", s.udid, self.bundle, check=False)
        self._log(Path(logf.name).read_text(errors="replace"))
        self._network()
        self._storage()
        self._keychain()
        if not installed and not self.ctx.options.get("ios_keep_app"):
            s.run("uninstall", s.udid, self.bundle, check=False)
        return self.findings

    # -------------------------------------------------------- while it runs
    def _pid(self) -> str | None:
        out = subprocess.run(["pgrep", "-f", f"{self.sim.udid}.*/{re.escape(self.exe)}"], capture_output=True, text=True).stdout.split()
        return out[0] if out else None

    def _watch(self, seconds: int) -> None:
        end = time.monotonic() + seconds
        while True:
            pid = self._pid()
            if pid and shutil.which("lsof"):
                out = subprocess.run(["lsof", "-nP", "-a", "-p", pid, "-iTCP", "-sTCP:ESTABLISHED"], capture_output=True, text=True).stdout
                for m in re.finditer(r"->\[?([0-9a-fA-F:.]+)\]?:(\d+)", out):
                    self.conns.add((m.group(1), int(m.group(2))))
            if time.monotonic() >= end:
                break
            time.sleep(min(2.0, max(0.0, end - time.monotonic())))

    def _schemes(self) -> None:
        schemes = [s for t in self.info.get("CFBundleURLTypes", []) for s in t.get("CFBundleURLSchemes", [])]
        for sch in schemes[:10]:
            if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]{0,40}$", sch):
                continue
            url = f"{sch}://secagent-check/%27%22%3E%3Cx%3E?id=-1&redirect=https%3A%2F%2Fexample.invalid%2F&{'a' * 600}=1"
            self.sim.run("openurl", self.sim.udid, url, check=False)
            time.sleep(2)
            if not self._pid():
                self.findings.append(_F("url-scheme-crash", f"App crashes on an odd {sch}:// link", Severity.MEDIUM, f"{sch}://",
                                        "Any web page or message can open this link, so anyone can crash the app on demand; "
                                        "a crash on unexpected input often means the input isn't checked at all.",
                                        "Validate every part of incoming URLs (host, path, query) and ignore what you don't expect.",
                                        "CWE-20", "M4", ev=url[:80]))
                self.sim.run("launch", self.sim.udid, self.bundle, check=False)
                time.sleep(2)
        if schemes:
            self.notes.append(f"Opened {len(schemes[:10])} custom URL scheme(s) with an unusual link.")

    # -------------------------------------------------------- afterwards
    def _log(self, text: str) -> None:
        hits = [ln for ln in text.splitlines() if LOG_SECRET.search(ln)]
        hits += [f.evidence for f in scan_text_for_secrets(text, "log", "ios-dynamic") if f.rule_id != "secret.generic"]
        if hits:
            self.findings.append(_F("secret-in-log", "App writes passwords or tokens to the device log", Severity.HIGH, f"unified log ({self.exe})",
                                    f"While it ran, {len(hits)} log line(s) looked like they held a credential. Logs are collected "
                                    "in sysdiagnoses and crash reports, and are readable on a connected Mac.",
                                    "Remove these log calls, or log with os_log and mark values as private (%{private}@).",
                                    "CWE-532", "M9", ev=_mask(hits[0])))

    def _network(self) -> None:
        plain = sorted(c for c in self.conns if c[1] in (80, 8080, 21, 23) and not c[0].startswith(("127.", "::1")))
        if plain:
            self.findings.append(_F("cleartext-connection", "App opened an unencrypted connection", Severity.MEDIUM, f"{plain[0][0]}:{plain[0][1]}",
                                    "While it ran, the app talked to a server on a plain-text port, so others on the network can read it.",
                                    "Use HTTPS only and keep App Transport Security on.", "CWE-319", "M5",
                                    ev=", ".join(f"{a}:{p}" for a, p in plain[:5])))
        if self.conns:
            self.notes.append(f"The app connected to {len({c[0] for c in self.conns})} address(es) while it ran.")

    def _storage(self) -> None:
        data = self.sim.run("get_app_container", self.sim.udid, self.bundle, "data", check=False).strip()
        if not data or not os.path.isdir(data):
            self.notes.append("Couldn't open the app's data folder in the simulator.")
            return
        root = Path(data)
        files = [p for p in root.rglob("*") if p.is_file() and not p.is_symlink() and p.stat().st_size < 5_000_000][:400]
        reported = set()
        for p in files:
            rel = str(p.relative_to(root))
            raw = p.read_bytes()
            if p.suffix == ".plist" or raw.startswith(b"bplist"):
                try:
                    obj = plistlib.loads(raw)
                except Exception:  # noqa: BLE001
                    obj = None
                for key, val in _walk(obj):
                    if isinstance(val, str) and len(val) >= 4 and SECRET_KEY.search(key) and val.lower() not in ("true", "false", "null"):
                        prefs = "Preferences" in rel
                        pw = bool(re.search(r"(?i)pass|pin", key))
                        self._add_once(reported, "plaintext-credential", rel,
                                       _F("plaintext-credential", f"App stores {'a password' if pw else 'a token'} in plain text ({'UserDefaults' if prefs else 'a plist'})",
                                          Severity.HIGH if pw else Severity.MEDIUM, rel,
                                          "Files in the app's container are included in unencrypted iTunes/Finder backups and are readable on a jailbroken phone.",
                                          "Store credentials in the Keychain (with kSecAttrAccessibleWhenUnlockedThisDeviceOnly), never in UserDefaults.",
                                          "CWE-312", "M9", ev=_mask(f"{key}={val}")))
                        break
                continue
            text = _sqlite_text(p) if raw.startswith(b"SQLite format 3") else raw.decode("utf-8", "replace")
            for f in scan_text_for_secrets(text, rel, "ios-dynamic")[:1]:
                if f.rule_id == "secret.generic":
                    continue
                self._add_once(reported, "secret-in-storage", rel,
                               _F("secret-in-storage", f"{f.title.replace('Hardcoded ', '')} saved in the app's files", Severity.MEDIUM, rel,
                                  "The app writes this credential to its container, where backups and jailbroken phones can reach it.",
                                  "Keep keys on the server, or in the Keychain if the phone must hold one.", "CWE-312", "M9", ev=_mask(f.evidence)))
        nsfp = [str(p.relative_to(root)) for p in files if "Library/Caches" in str(p) and p.name in ("Cache.db", "Cache.db-wal")]
        if nsfp:
            text = _sqlite_text(root / nsfp[0])
            if re.search(r"(?i)authorization|set-cookie|\"token\"|access_token", text):
                self.findings.append(_F("http-cache-sensitive", "Responses with tokens are cached on disk", Severity.MEDIUM, nsfp[0],
                                        "URLSession's cache keeps whole responses, including ones that carry tokens or session cookies.",
                                        "Send Cache-Control: no-store on sensitive responses, or use an ephemeral URLSessionConfiguration.",
                                        "CWE-524", "M9", conf="medium"))

    def _add_once(self, seen: set, rule: str, rel: str, f: Finding) -> None:
        if (rule, rel) not in seen:
            seen.add((rule, rel))
            self.findings.append(f)

    def _keychain(self) -> None:
        home = os.environ.get("SECAGENT_SIM_ROOT") or os.path.expanduser("~/Library/Developer/CoreSimulator/Devices")
        db = Path(home, self.sim.udid, "data", "Library", "Keychains", "keychain-2-debug.db")
        if not db.exists():
            return
        team_prefixed = re.compile(rf"(^|\.){re.escape(self.bundle)}$")
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            rows = con.execute("SELECT agrp, pdmn FROM genp UNION ALL SELECT agrp, pdmn FROM inet").fetchall()
            con.close()
        except sqlite3.Error:
            return
        bad = [(g, c) for g, c in rows if g and team_prefixed.search(str(g)) and c in ALWAYS_CLASSES]
        if bad:
            self.findings.append(_F("keychain-always", f"{len(bad)} keychain item(s) are readable while the phone is locked", Severity.MEDIUM,
                                    f"keychain ({self.bundle})",
                                    f"Items use {ALWAYS_CLASSES[bad[0][1]]}, which Apple has deprecated: anyone holding the locked phone can read them.",
                                    "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or AfterFirstUnlockThisDeviceOnly for background use).",
                                    "CWE-311", "M9"))


def _walk(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, str(k))
    elif isinstance(obj, list):
        for v in obj[:200]:
            yield from _walk(v, prefix)
    else:
        yield prefix, obj


def _sqlite_text(p: Path) -> str:
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        out = []
        for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()[:30]:
            for row in con.execute(f'SELECT * FROM "{t}" LIMIT 200').fetchall():
                out.append(" ".join(f"{v}" for v in row if isinstance(v, (str, int, float))))
                out += [v.decode("utf-8", "replace") for v in row if isinstance(v, bytes)]
        con.close()
        return "\n".join(out)
    except sqlite3.Error:
        return ""


class IosDynamic(Engine):
    name = "ios-dynamic"
    kinds = ("mobile",)
    binary = "xcrun"
    opt_in = True
    weight = 4
    description = "iOS dynamic test in the iOS Simulator on a Mac: run the app, watch logs and connections, read its saved data (opt-in: --ios-simulator)"

    def requested(self, ctx: ScanContext | None) -> bool:
        return bool(((ctx.options if ctx else {}) or {}).get("ios_simulator"))

    def available(self, ctx: ScanContext | None = None) -> tuple[bool, str]:
        if ctx is not None and ctx.target.platform not in (None, "ios"):
            return False, "iOS apps only"
        if not self.requested(ctx):
            return False, "opt in with --ios-simulator auto (needs a Mac with Xcode)"
        if not (os.environ.get("XCRUN") or shutil.which("xcrun")):
            return False, "needs a Mac with Xcode (xcrun simctl)"
        return True, "xcrun simctl"

    def run(self, ctx: ScanContext) -> list[Finding]:
        ok, why = self.available(ctx)
        if not ok:
            raise EngineSkipped(why)
        udid = ctx.options["ios_simulator"]
        if udid == "auto":
            booted = Sim.booted()
            if not booted:
                raise EngineSkipped("no booted iOS simulator; open Simulator.app (or xcrun simctl boot <device>) first")
            udid = booted[0]["udid"]
        elif not re.match(r"^[0-9A-Fa-f-]{36}$", udid):
            raise EngineSkipped("give a simulator UDID (xcrun simctl list devices) or 'auto'")
        app = find_app(ctx.target.path, ctx.workdir)
        r = SimRun(ctx, Sim(udid), app, int(ctx.options.get("ios_wait", 30)))
        found = r.go()
        notes = ctx.options.setdefault("engine_notes", [])
        notes.append(f"Ran {r.bundle} in the iOS Simulator for about {r.wait} seconds.")
        notes.extend(r.notes)
        return found
