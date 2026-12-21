"""Built-in mobile checks for Android APKs and iOS IPAs (static, nothing is installed or run).

Android: manifest flags, exported components, permissions, network security config, debug signing,
WebView risk APIs, hardcoded secrets, native library hardening.
iOS: App Transport Security, debug entitlements, URL schemes, binary hardening, hardcoded secrets.
"""
from __future__ import annotations

import plistlib
import os
import re
import zipfile
from pathlib import Path

from ..models import Finding, Severity
from . import axml
from .base import Engine, ScanContext
from .builtin_binary import _strip_line_numbers, analyze_elf, analyze_macho, hardening_findings, printable_strings
from .builtin_code import scan_text_for_secrets

M = {  # OWASP Mobile Top 10 (2024)
    "M1": "M1:2024 Improper Credential Usage", "M5": "M5:2024 Insecure Communication",
    "M7": "M7:2024 Insufficient Binary Protections", "M8": "M8:2024 Security Misconfiguration",
    "M9": "M9:2024 Insecure Data Storage", "M3": "M3:2024 Insecure Authentication/Authorization",
}
DANGEROUS_PERMS = {
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS", "READ_CONTACTS",
    "WRITE_CONTACTS", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS", "CALL_PHONE", "BODY_SENSORS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
    "MANAGE_EXTERNAL_STORAGE", "QUERY_ALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "BIND_DEVICE_ADMIN", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "USE_FULL_SCREEN_INTENT",
}
MAX_DEX_SCAN = 80 * 1024 * 1024


def _F(rule, title, sev, loc, why, fix, cwe, m, engine, ev="", conf="high"):
    return Finding(rule_id=f"mobile.{rule}", title=title, severity=sev, engine=engine, location=loc, description=why,
                   fix=fix, cwe=[cwe] if cwe else [], owasp=[M[m]] if m else [], evidence=ev, confidence=conf, tags=["mobile"])


def _truthy(v: str | None) -> bool | None:
    if v is None:
        return None
    return v.lower() in ("true", "1", "-1", "0xffffffff")


def _int(v: str | None) -> int | None:
    try:
        return int(v, 0) if v and v.startswith("0x") else int(v) if v else None
    except ValueError:
        return None


def analyze_manifest(root, engine: str, loc="AndroidManifest.xml") -> list[Finding]:
    out = []
    app = root.find("application")
    sdk = root.find("uses-sdk")
    min_sdk = _int(sdk.get("minSdkVersion")) if sdk is not None else None
    target_sdk = _int(sdk.get("targetSdkVersion")) if sdk is not None else None
    if app is not None:
        if _truthy(app.get("debuggable")):
            out.append(_F("debuggable", "App is debuggable", Severity.HIGH, loc,
                          "Anyone with the phone can attach a debugger, read memory and run code as the app.",
                          "Remove android:debuggable (release builds set it to false automatically).", "CWE-489", "M8", engine))
        ab = app.get("allowBackup")
        if _truthy(ab) or (ab is None and (target_sdk or 0) < 31):
            out.append(_F("allow-backup", "App data can be copied off the device with backup", Severity.MEDIUM if ab else Severity.LOW, loc,
                          "adb backup / cloud backup can extract the app's private files, including tokens.",
                          "Set android:allowBackup=\"false\" or define dataExtractionRules that exclude sensitive files.",
                          "CWE-530", "M9", engine, conf="high" if ab else "medium"))
        ct = app.get("usesCleartextTraffic")
        if _truthy(ct) or (ct is None and target_sdk is not None and target_sdk < 28 and not app.get("networkSecurityConfig")):
            out.append(_F("cleartext", "Cleartext HTTP traffic is allowed", Severity.MEDIUM, loc,
                          "Data sent over http:// can be read and changed on public Wi-Fi.",
                          "Set usesCleartextTraffic=\"false\" and use HTTPS everywhere.", "CWE-319", "M5", engine))
        for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in app.findall(kind):
                name = comp.get("name", "?")
                exported = _truthy(comp.get("exported"))
                has_filter = comp.find("intent-filter") is not None
                if exported is None:
                    exported = has_filter and (target_sdk or 0) < 31
                if not exported:
                    continue
                if comp.get("permission") or (kind == "provider" and (comp.get("readPermission") or comp.get("writePermission"))):
                    continue
                filt = " ".join(a.get("name", "") for a in comp.iter("action")) + " " + " ".join(c.get("name", "") for c in comp.iter("category"))
                if "android.intent.category.LAUNCHER" in filt or "android.intent.category.BROWSABLE" in filt and kind.startswith("activity"):
                    continue
                sev = Severity.HIGH if kind == "provider" else Severity.MEDIUM if kind in ("service", "receiver") else Severity.LOW
                out.append(_F(f"exported-{kind}", f"Exported {kind} without a permission: {name.split('.')[-1]}", sev, f"{loc} ({name})",
                              f"Any other app on the phone can start or call this {kind}.",
                              f"Set android:exported=\"false\", or protect it with android:permission (signature level).",
                              "CWE-926", "M8", engine, conf="medium"))
    perms = sorted({p.get("name", "").rsplit(".", 1)[-1] for p in root.findall("uses-permission")} & DANGEROUS_PERMS)
    if perms:
        out.append(_F("dangerous-permissions", f"Requests {len(perms)} sensitive permission(s)", Severity.INFO, loc,
                      "Each sensitive permission widens what an attacker gets if the app is compromised, and Play reviews them.",
                      "Remove any the app doesn't truly need.", "CWE-250", "M8", engine, ev=", ".join(perms)))
    if min_sdk is not None and min_sdk < 24:
        out.append(_F("old-min-sdk", f"Supports very old Android (minSdk {min_sdk})", Severity.LOW, loc,
                      "Old Android versions lack modern TLS defaults and security fixes.", "Raise minSdkVersion to 24 or later if you can.",
                      "CWE-1104", "M8", engine))
    if target_sdk is not None and target_sdk < 34:
        out.append(_F("old-target-sdk", f"targetSdk {target_sdk} is out of date", Severity.MEDIUM, loc,
                      "Older targets opt out of newer platform protections, and Google Play requires recent targets for updates.",
                      "Target the latest API level and test the behaviour changes.", "CWE-1104", "M8", engine))
    return out


def analyze_nsc(root, loc: str, engine: str) -> list[Finding]:
    out = []
    if root.tag != "network-security-config":
        return out
    for cfg in [root.find("base-config")] + root.findall("domain-config"):
        if cfg is None:
            continue
        if _truthy(cfg.get("cleartextTrafficPermitted")):
            where = "all domains" if cfg.tag == "base-config" else ", ".join(d.text or d.get("name", "") for d in cfg.findall("domain"))
            out.append(_F("nsc-cleartext", f"Network config allows cleartext for {where or 'some domains'}", Severity.MEDIUM, loc,
                          "HTTP traffic can be intercepted.", "Set cleartextTrafficPermitted=\"false\".", "CWE-319", "M5", engine))
        for cert in cfg.iter("certificates"):
            if cert.get("src") == "user":
                out.append(_F("nsc-user-ca", "App trusts user-installed CA certificates", Severity.MEDIUM, loc,
                              "Anyone who can add a CA to the phone (or trick the user into it) can read the app's HTTPS traffic.",
                              "Trust only system CAs outside <debug-overrides>, and consider certificate pinning.", "CWE-295", "M5", engine))
    return out


def scan_apk(path: str, engine: str, log=print) -> list[Finding]:
    out: list[Finding] = []
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        if "AndroidManifest.xml" not in names:
            inner = [n for n in names if n.endswith(".apk")]
            if inner:   # .xapk / .apks bundle: scan base apk
                import tempfile
                base = next((n for n in inner if "base" in n), inner[0])
                with tempfile.TemporaryDirectory() as td:
                    p = z.extract(base, td)
                    return scan_apk(p, engine, log)
            raise ValueError("no AndroidManifest.xml in package")
        man = axml.decode(z.read("AndroidManifest.xml"))
        out += analyze_manifest(man, engine)
        for n in names:
            if n.startswith("res/xml/") and n.endswith(".xml"):
                try:
                    out += analyze_nsc(axml.decode(z.read(n)), n, engine)
                except Exception:
                    pass
        # debug-key signing
        for n in names:
            if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n) and b"Android Debug" in z.read(n):
                out.append(_F("debug-signed", "APK is signed with the Android debug key", Severity.HIGH, n,
                              "Debug keys are public; anyone can sign a tampered update that looks like yours.",
                              "Sign release builds with your private release key (or Play App Signing).", "CWE-347", "M7", engine))
        # strings in code and assets
        dex_strings = ""
        budget = MAX_DEX_SCAN
        for n in names:
            if n.endswith(".dex") and budget > 0:
                data = z.read(n)[:budget]
                budget -= len(data)
                s = printable_strings(data, 6)
                dex_strings += s + "\n"
                out += [f for f in scan_text_for_secrets(s, f"{n} (strings)", engine) if f.rule_id != "secret.generic"]
            elif n.startswith(("assets/", "res/raw/")) and z.getinfo(n).file_size < 2_000_000 and \
                    n.lower().endswith((".json", ".xml", ".properties", ".txt", ".js", ".html", ".env", ".cfg", ".yml", ".yaml")):
                text = z.read(n).decode("utf-8", "replace")
                out += scan_text_for_secrets(text, n, engine)
            elif n.startswith("lib/") and n.endswith(".so") and z.getinfo(n).file_size < 40_000_000:
                try:
                    h = analyze_elf(z.read(n))
                    out += [f for f in hardening_findings(h, n, engine) if f.rule_id in ("bin.no-nx", "bin.no-canary")]
                except Exception:
                    pass
        if "addJavascriptInterface" in dex_strings:
            out.append(_F("webview-js-bridge", "WebView exposes a JavaScript bridge", Severity.LOW, "classes.dex",
                          "If the WebView ever loads untrusted pages, those pages can call the app's Java methods.",
                          "Only load your own HTTPS content in bridged WebViews and annotate only needed methods with @JavascriptInterface.",
                          "CWE-749", "M8", engine, conf="low"))
        if "setAllowUniversalAccessFromFileURLs" in dex_strings or "setAllowFileAccessFromFileURLs" in dex_strings:
            out.append(_F("webview-file-access", "WebView file-URL access settings are used", Severity.MEDIUM, "classes.dex",
                          "If set to true, a local HTML file can read other app files and send them out.",
                          "Keep these off (false), and prefer WebViewAssetLoader.", "CWE-200", "M9", engine, conf="low"))
        for m_ in set(re.findall(r"https://[a-z0-9-]+\.firebaseio\.com", dex_strings + "\n".join(names))):
            out.append(_F("firebase-db", "Firebase Realtime Database URL in app", Severity.INFO, m_,
                          "If its security rules allow public reads, anyone can download the data.",
                          "Check the database rules deny unauthenticated access.", "CWE-284", "M8", engine, conf="low"))
        if re.search(r"MODE_WORLD_(READABLE|WRITEABLE)", dex_strings):
            out.append(_F("world-readable", "Files created world-readable/writable", Severity.MEDIUM, "classes.dex",
                          "Other apps can read or change these files.", "Use MODE_PRIVATE.", "CWE-732", "M9", engine, conf="low"))
    return out


def scan_ipa(path: str, engine: str, log=print) -> list[Finding]:
    out: list[Finding] = []
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        plist_name = next((n for n in names if re.match(r"Payload/[^/]+\.app/Info\.plist$", n)), None)
        if not plist_name:
            raise ValueError("no Payload/*.app/Info.plist in IPA")
        app_dir = plist_name.rsplit("/", 1)[0]
        info = plistlib.loads(z.read(plist_name))
        ats = info.get("NSAppTransportSecurity") or {}
        if ats.get("NSAllowsArbitraryLoads"):
            out.append(_F("ats-arbitrary-loads", "App Transport Security is turned off", Severity.MEDIUM, plist_name,
                          "The app may connect over plain HTTP or weak TLS.", "Remove NSAllowsArbitraryLoads; add narrow exceptions only where needed.",
                          "CWE-319", "M5", engine))
        for dom, cfg in (ats.get("NSExceptionDomains") or {}).items():
            if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads"):
                out.append(_F("ats-exception-http", f"Plain HTTP allowed for {dom}", Severity.LOW, plist_name,
                              "Traffic to that domain can be read and changed.", "Move that host to HTTPS.", "CWE-319", "M5", engine, ev=dom))
        schemes = [s for t in info.get("CFBundleURLTypes", []) for s in t.get("CFBundleURLSchemes", [])]
        if schemes:
            out.append(_F("url-schemes", f"Registers custom URL schemes: {', '.join(schemes[:5])}", Severity.INFO, plist_name,
                          "Any app or web page can open these links; parameters must be validated.",
                          "Prefer Universal Links, and validate every deep-link parameter.", "CWE-939", "M3", engine))
        prov = f"{app_dir}/embedded.mobileprovision"
        if prov in names:
            blob = z.read(prov)
            if re.search(rb"<key>get-task-allow</key>\s*<true/>", blob):
                out.append(_F("get-task-allow", "Build allows debugger attach (get-task-allow)", Severity.HIGH, prov,
                              "This is a development build; a debugger can attach and read its memory.",
                              "Ship App Store / distribution builds only.", "CWE-489", "M7", engine))
        exe = info.get("CFBundleExecutable")
        if exe and f"{app_dir}/{exe}" in names:
            data = z.read(f"{app_dir}/{exe}")[:MAX_DEX_SCAN]
            try:
                out += hardening_findings(analyze_macho(data), f"{app_dir}/{exe}", engine)
            except Exception:
                pass
            s = printable_strings(data, 6)
            out += [f for f in scan_text_for_secrets(s, f"{app_dir}/{exe} (strings)", engine) if f.rule_id != "secret.generic"]
            if "NSUserDefaults" in s and re.search(r"(?i)(password|token|secret)", s):
                out.append(_F("userdefaults-secrets", "Credentials may be stored in NSUserDefaults", Severity.LOW, f"{app_dir}/{exe}",
                              "NSUserDefaults is an unencrypted plist readable from backups.", "Store secrets in the Keychain.",
                              "CWE-312", "M9", engine, conf="low"))
        for n in names:
            if n.startswith(app_dir) and n.lower().endswith((".plist", ".json", ".js", ".xml", ".strings", ".txt")) and n != plist_name \
                    and z.getinfo(n).file_size < 2_000_000:
                raw = z.read(n)
                try:
                    text = str(plistlib.loads(raw)) if raw[:6] == b"bplist" else raw.decode("utf-8", "replace")
                except Exception:
                    text = raw.decode("utf-8", "replace")
                out += scan_text_for_secrets(text, n, engine)
    return out


def _has_payload(path: str) -> bool:
    try:
        with zipfile.ZipFile(path) as z:
            return any(n.startswith("Payload/") for n in z.namelist())
    except zipfile.BadZipFile:
        return False


class BuiltinMobile(Engine):
    name = "builtin-mobile"
    kinds = ("mobile",)
    builtin = True
    weight = 2
    description = "Android manifest/network config/signing/WebView/secrets and iOS ATS/entitlements/binary/secrets (static)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        p = ctx.target.path
        if ctx.target.platform == "ios":
            if os.path.isdir(p) or not _has_payload(p):     # an .app folder or a zipped simulator build
                from .ios_dynamic import find_app
                import tempfile
                app = p if os.path.isdir(p) else find_app(p, ctx.workdir, allow_device=True)
                tmp = tempfile.NamedTemporaryFile(suffix=".ipa", delete=False, dir=ctx.workdir)
                tmp.close()
                with zipfile.ZipFile(tmp.name, "w") as z:
                    for f in Path(app).rglob("*"):
                        if f.is_file() and not f.is_symlink():
                            z.write(f, f"Payload/{Path(app).name}/{f.relative_to(app)}")
                p = tmp.name
            return _strip_line_numbers(scan_ipa(p, self.name, ctx.log))
        return _strip_line_numbers(scan_apk(p, self.name, ctx.log))
