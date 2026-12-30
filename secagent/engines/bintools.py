"""Round 24: binary-hardening, rule-based and mobile static analysis (read-only).

- checksec:  for each compiled binary, which exploit-mitigations are built in (RELRO, stack canary, NX, PIE, FORTIFY).
- YARA:      matches files against YARA rules — a small high-signal default set, or your own via `--option yara_rules=PATH`.
- APKLeaks:  pulls URLs, endpoints and secrets out of an Android APK (uses jadx under the hood).

All three only read files. checksec and YARA are pure-Python here; APKLeaks needs jadx (Java). Each is skipped (with a
note) when its tool or a matching file is missing.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile

from ..models import Finding, Level, Severity
from .base import Engine, EngineSkipped, ScanContext
from . import recon

A02 = "A02:2025 Security Misconfiguration"
A08 = "A08:2025 Cryptographic Failures"
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "vendor"}


def _root(ctx: ScanContext) -> str:
    return getattr(ctx.target, "path", None) or getattr(ctx.target, "url", None) or "."


def _is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            m = fh.read(4)
        return m[:4] == b"\x7fELF" or m[:2] == b"MZ" or m[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
    except OSError:
        return False


def _walk_files(root: str, pick, limit: int = 4000):
    n = 0
    if os.path.isfile(root):
        if pick(root):
            yield root
        return
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for f in files:
            p = os.path.join(dirpath, f)
            if pick(p):
                yield p
            n += 1
            if n > limit:
                return


# ============================================================ checksec

def parse_checksec(data: dict) -> list[Finding]:
    out = []
    for path, info in (data or {}).items():
        missing = []
        if str(info.get("relro", "")).lower() not in ("full",):
            missing.append(("RELRO", info.get("relro", "None")))
        if not info.get("canary"):
            missing.append(("stack canary", "absent"))
        if not info.get("nx"):
            missing.append(("NX (non-executable stack)", "absent"))
        if str(info.get("pie", "")).upper() not in ("PIE", "DSO"):
            missing.append(("PIE (ASLR)", info.get("pie", "no")))
        if not missing:
            continue
        sev = Severity.MEDIUM if any(m[0].startswith(("NX", "stack")) for m in missing) else Severity.LOW
        names = ", ".join(m[0] for m in missing)
        out.append(Finding(rule_id="binary.hardening", title=f"Binary missing exploit mitigations: {names}"[:160], severity=sev,
                           engine="checksec", location=path,
                           description=f"{os.path.basename(path)} was built without: {names}. These mitigations make memory-corruption "
                                       "bugs much harder to exploit.",
                           fix="Rebuild with full RELRO (-Wl,-z,relro,-z,now), stack canaries (-fstack-protector-strong), "
                               "a non-executable stack, and position-independent code (-fPIE -pie).",
                           cwe=["CWE-1277"], owasp=[A02], confidence="high",
                           evidence="; ".join(f"{m[0]}={m[1]}" for m in missing)[:200], tags=["binary", "hardening"]))
    return out


class CheckSec(Engine):
    name = "checksec"
    kinds = ("desktop", "host", "codebase")
    min_level = Level.PASSIVE
    binary = "checksec"
    weight = 2
    description = "checksec: exploit mitigations (RELRO, stack canary, NX, PIE, FORTIFY) built into each binary"

    def run(self, ctx: ScanContext) -> list[Finding]:
        try:
            import checksec  # noqa: F401
        except Exception:  # noqa: BLE001
            raise EngineSkipped("checksec is not installed; run: pip install checksec.py")
        root = _root(ctx)
        bins = list(_walk_files(root, _is_binary, limit=6000))[:200]
        if not bins:
            raise EngineSkipped("no compiled binaries found in the target; checksec skipped")
        import sys
        try:
            p = subprocess.run([sys.executable, "-m", "checksec", "--json", *bins], capture_output=True, text=True, timeout=300)
            data = json.loads(p.stdout or "{}")
        except (ValueError, subprocess.TimeoutExpired):
            raise RuntimeError("checksec produced no JSON")
        return parse_checksec(data)


# ============================================================ YARA

_YSEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}


class YaraScan(Engine):
    name = "yara"
    kinds = ("codebase", "desktop", "container")
    min_level = Level.PASSIVE
    binary = "yara"
    weight = 3
    description = "YARA: matches files against rules (a built-in high-signal set, or your own via --option yara_rules=PATH)"

    def _rules_path(self, ctx: ScanContext) -> str:
        p = ctx.options.get("yara_rules")
        if p and os.path.exists(p):
            return p
        return os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "yara", "secagent-default.yar")

    def run(self, ctx: ScanContext) -> list[Finding]:
        try:
            import yara
        except Exception:  # noqa: BLE001
            raise EngineSkipped("YARA is not installed; run: pip install yara-python")
        rp = self._rules_path(ctx)
        try:
            rules = yara.compile(rp) if os.path.isfile(rp) else yara.compile(filepaths={
                os.path.splitext(f)[0]: os.path.join(rp, f) for f in os.listdir(rp) if f.endswith((".yar", ".yara"))})
        except yara.Error as e:
            raise RuntimeError(f"could not compile YARA rules at {rp}: {e}")
        root = _root(ctx)
        max_mb = int(ctx.options.get("yara_max_mb") or 25)
        out, seen = [], set()
        for path in _walk_files(root, lambda p: os.path.isfile(p) and os.path.getsize(p) <= max_mb * 1024 * 1024, limit=20000):
            try:
                matches = rules.match(path, timeout=20)
            except yara.Error:
                continue
            for mt in matches:
                meta = mt.meta or {}
                sev = _YSEV.get(str(meta.get("severity", "medium")).lower(), Severity.MEDIUM)
                key = (path, mt.rule)
                if key in seen:
                    continue
                seen.add(key)
                out.append(Finding(rule_id=f"yara.{mt.rule}", title=f"YARA match: {meta.get('description', mt.rule)}"[:160], severity=sev,
                                   engine="yara", location=path, description=meta.get("description", f"Matched YARA rule {mt.rule}."),
                                   fix="Review the file; if it is not expected, treat it as a possible implant or leaked secret and remove it.",
                                   cwe=["CWE-506"], owasp=[A08 if "key" in mt.rule else A02], confidence="medium",
                                   evidence=", ".join(sorted({s.identifier for s in mt.strings}))[:120], tags=["yara", "malware"]))
        return out


# ============================================================ APKLeaks

def parse_apkleaks(data: dict) -> list[Finding]:
    out = []
    pkg = data.get("package", "")
    for res in data.get("results", []) or []:
        name = res.get("name", "finding")
        matches = res.get("matches", []) or []
        if not matches:
            continue
        secret_like = any(k in name.lower() for k in ("key", "secret", "token", "password", "aws", "firebase", "api"))
        sev = Severity.HIGH if secret_like else Severity.LOW
        out.append(Finding(rule_id=f"apkleaks.{name}", title=f"APKLeaks: {name} ({len(matches)} found)"[:160], severity=sev,
                           engine="apkleaks", location=pkg or "apk",
                           description=f"APKLeaks found {len(matches)} {name} value(s) inside the APK.",
                           fix=("Remove the secret from the app, rotate it, and keep it server-side." if secret_like
                                else "Review these endpoints/URLs; make sure none expose internal or unintended services."),
                           cwe=["CWE-798"] if secret_like else ["CWE-200"], owasp=[A08 if secret_like else A02], confidence="medium",
                           evidence="; ".join(str(m) for m in matches[:5])[:200], tags=["mobile", "android"]))
    return out


class ApkLeaks(Engine):
    name = "apkleaks"
    kinds = ("mobile",)
    min_level = Level.PASSIVE
    binary = "apkleaks"
    weight = 3
    description = "APKLeaks: URLs, endpoints and secrets extracted from an Android APK (uses jadx)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        root = _root(ctx)
        apk = root if root.lower().endswith(".apk") else None
        if not apk:
            for p in _walk_files(root, lambda p: p.lower().endswith(".apk"), limit=5000):
                apk = p
                break
        if not apk:
            raise EngineSkipped("no .apk file in the target; apkleaks skipped")
        if recon.available("apkleaks", "apkleaks", False) is None:
            raise EngineSkipped("apkleaks is not installed; run: pip install apkleaks (and have Java/jadx available)")
        out_json = os.path.join(ctx.workdir, "apkleaks.json")
        try:
            p = subprocess.run(["apkleaks", "-f", apk, "-o", out_json, "--json"], capture_output=True, text=True, timeout=600,
                               cwd=ctx.workdir)
        except subprocess.TimeoutExpired:
            raise RuntimeError("apkleaks timed out")
        try:
            data = json.loads(open(out_json).read())
        except (OSError, ValueError):
            if "jadx" in (p.stderr + p.stdout).lower():
                raise EngineSkipped("apkleaks needs jadx (downloaded on first run); not available here")
            raise RuntimeError("apkleaks produced no JSON: " + (p.stderr or p.stdout)[-200:])
        return parse_apkleaks(data)
