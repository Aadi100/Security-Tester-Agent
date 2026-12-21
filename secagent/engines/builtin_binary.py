"""Built-in desktop/binary checks: exploit-mitigation flags in PE, ELF and Mach-O files, code signing,
Electron security settings, and secrets in embedded strings. Pure Python, reads files only."""
from __future__ import annotations

import json
import os
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Finding, Severity
from .base import Engine, ScanContext, rel
from .builtin_code import scan_text_for_secrets

A02, A04, A05, A08 = ("A02:2025 Security Misconfiguration", "A04:2025 Cryptographic Failures",
                      "A05:2025 Injection", "A08:2025 Software or Data Integrity Failures")
MAX_READ = 64 * 1024 * 1024


@dataclass
class Hardening:
    fmt: str
    arch: str = ""
    pie: bool | None = None
    nx: bool | None = None
    canary: bool | None = None
    relro: str | None = None          # none / partial / full
    fortify: bool | None = None
    cfg: bool | None = None           # Windows Control Flow Guard
    high_entropy_aslr: bool | None = None
    signed: bool | None = None
    safeseh_off: bool | None = None
    is_library: bool = False
    notes: list[str] = field(default_factory=list)


def analyze_pe(data: bytes) -> Hardening:
    h = Hardening("PE")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("not a PE file")
    machine, _nsec, _ts, _sym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    h.arch = {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64"}.get(machine, hex(machine))
    h.is_library = bool(chars & 0x2000)
    opt = pe_off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dllchar_off = opt + 70
    dll = struct.unpack_from("<H", data, dllchar_off)[0]
    h.pie = bool(dll & 0x0040)
    h.high_entropy_aslr = bool(dll & 0x0020) if magic == 0x20b else None
    h.nx = bool(dll & 0x0100)
    h.cfg = bool(dll & 0x4000)
    h.safeseh_off = bool(dll & 0x0400)
    dd = opt + (96 if magic == 0x10b else 112)
    try:
        sec_rva, sec_size = struct.unpack_from("<II", data, dd + 4 * 8)
        h.signed = sec_size > 0
    except struct.error:
        h.signed = None
    if b"Microsoft.NETFramework" in data[:4096 * 64] or b"mscoree.dll" in data[:1024 * 1024]:
        h.notes.append(".NET assembly: mitigation flags matter less; check NuGet dependencies with the SBOM engines")
    return h


def analyze_elf(data: bytes) -> Hardening:
    h = Hardening("ELF")
    cls = data[4]
    end = "<" if data[5] == 1 else ">"
    is64 = cls == 2
    e_type, e_machine = struct.unpack_from(end + "HH", data, 16)
    h.arch = {0x3E: "x86_64", 0xB7: "aarch64", 0x03: "x86", 0x28: "arm"}.get(e_machine, hex(e_machine))
    if is64:
        e_phoff = struct.unpack_from(end + "Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(end + "HH", data, 54)
    else:
        e_phoff = struct.unpack_from(end + "I", data, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(end + "HH", data, 42)
    has_interp = has_relro = False
    gnu_stack_x = None
    dyn_off = dyn_size = 0
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type = struct.unpack_from(end + "I", data, o)[0]
        if is64:
            p_flags = struct.unpack_from(end + "I", data, o + 4)[0]
            p_offset, _va, _pa, p_filesz = struct.unpack_from(end + "QQQQ", data, o + 8)
        else:
            p_offset, _va, _pa, p_filesz, _memsz, p_flags = struct.unpack_from(end + "IIIIII", data, o + 4)
        if p_type == 3:
            has_interp = True
        elif p_type == 0x6474E551:
            gnu_stack_x = bool(p_flags & 1)
        elif p_type == 0x6474E552:
            has_relro = True
        elif p_type == 2:
            dyn_off, dyn_size = p_offset, p_filesz
    h.is_library = e_type == 3 and not has_interp
    h.pie = e_type == 3
    h.nx = (gnu_stack_x is False) if gnu_stack_x is not None else False
    bind_now = False
    if dyn_off:
        step = 16 if is64 else 8
        fmt = end + ("qQ" if is64 else "iI")
        for o in range(dyn_off, min(dyn_off + dyn_size, len(data) - step + 1), step):
            tag, val = struct.unpack_from(fmt, data, o)
            if tag == 0:
                break
            if (tag == 30 and val & 0x8) or (tag == 0x6FFFFFFB and val & 0x1) or tag == 24:
                bind_now = True
    h.relro = "full" if has_relro and bind_now else "partial" if has_relro else "none"
    h.canary = b"__stack_chk_fail" in data or b"__stack_chk_guard" in data
    h.fortify = bool(re.search(rb"__\w+_chk\x00", data))
    return h


MACHO_MAGIC = {b"\xfe\xed\xfa\xce": (">", False), b"\xce\xfa\xed\xfe": ("<", False),
               b"\xfe\xed\xfa\xcf": (">", True), b"\xcf\xfa\xed\xfe": ("<", True)}


def analyze_macho(data: bytes) -> Hardening:
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        # universal binary: look at the first slice
        nfat = struct.unpack_from(">I", data, 4)[0]
        if 0 < nfat < 20:
            off = struct.unpack_from(">I", data, 8 + 8)[0]
            return analyze_macho(data[off:])
        raise ValueError("Java class file, not Mach-O")
    end, is64 = MACHO_MAGIC[data[:4]]
    h = Hardening("Mach-O")
    cputype, _sub, filetype, ncmds, _size, flags = struct.unpack_from(end + "iiIIII", data, 4)
    h.arch = {0x01000007: "x86_64", 0x0100000C: "arm64", 7: "x86", 12: "arm"}.get(cputype, hex(cputype & 0xffffffff))
    h.is_library = filetype in (6, 8)
    h.pie = bool(flags & 0x200000) or filetype in (6, 8)
    h.nx = not bool(flags & 0x20000)
    off = 32 if is64 else 28
    h.signed = False
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from(end + "II", data, off)
        if cmd == 0x1D:
            h.signed = True
        off += cmdsize
        if cmdsize == 0 or off >= len(data):
            break
    h.canary = b"___stack_chk_guard" in data or b"___stack_chk_fail" in data
    return h


def analyze(path: Path) -> Hardening | None:
    with open(path, "rb") as fh:
        data = fh.read(MAX_READ)
    try:
        if data[:2] == b"MZ":
            return analyze_pe(data)
        if data[:4] == b"\x7fELF":
            return analyze_elf(data)
        if data[:4] in MACHO_MAGIC or data[:4] in (b"\xca\xfe\xba\xbe",):
            return analyze_macho(data)
    except (struct.error, ValueError, IndexError, KeyError):
        return None
    return None


def hardening_findings(h: Hardening, loc: str, engine: str) -> list[Finding]:
    out = []

    def F(rule, title, sev, why, fix, cwe, owasp=A02):
        out.append(Finding(rule_id=f"bin.{rule}", title=f"{title} ({h.fmt} {h.arch})", severity=sev, engine=engine, location=loc,
                           description=why, fix=fix, cwe=[cwe], owasp=[owasp], confidence="high", tags=["binary"]))

    if h.pie is False:
        F("no-aslr", "Built without ASLR / PIE", Severity.MEDIUM,
          "The program loads at a fixed address, so memory-corruption bugs are much easier to exploit.",
          {"PE": "Link with /DYNAMICBASE.", "ELF": "Build with -fPIE -pie.", "Mach-O": "Link with -pie (default in modern Xcode)."}[h.fmt], "CWE-1188")
    if h.nx is False:
        F("no-nx", "Executable stack / no DEP", Severity.HIGH, "Injected code on the stack can run.",
          {"PE": "Link with /NXCOMPAT.", "ELF": "Link with -z noexecstack.", "Mach-O": "Remove MH_ALLOW_STACK_EXECUTION."}[h.fmt], "CWE-1188")
    if h.fmt == "ELF":
        if h.relro == "none":
            F("no-relro", "No RELRO", Severity.LOW, "The GOT stays writable, a common overwrite target.", "Link with -Wl,-z,relro,-z,now.", "CWE-1188")
        elif h.relro == "partial" and not h.is_library:
            F("partial-relro", "Only partial RELRO", Severity.INFO, "Lazy binding leaves the GOT writable.", "Add -Wl,-z,now.", "CWE-1188")
        if h.canary is False:
            F("no-canary", "No stack canaries", Severity.LOW, "Stack buffer overflows aren't detected.", "Build with -fstack-protector-strong.", "CWE-121")
    if h.fmt == "PE":
        if h.cfg is False and not h.is_library:
            F("no-cfg", "Control Flow Guard not enabled", Severity.LOW, "Indirect-call hijacking is easier.", "Build with /guard:cf.", "CWE-1188")
        if h.high_entropy_aslr is False and h.pie:
            F("low-entropy-aslr", "64-bit binary without high-entropy ASLR", Severity.INFO, "ASLR is weaker than it could be.", "Link with /HIGHENTROPYVA.", "CWE-1188")
        if h.signed is False:
            F("unsigned", "Executable is not Authenticode-signed", Severity.MEDIUM,
              "Users and Windows SmartScreen can't verify it came from you, and tampering goes unnoticed.",
              "Sign releases with a code-signing certificate (signtool sign /fd sha256 /tr <timestamp-url>).", "CWE-347", A08)
    if h.fmt == "Mach-O" and h.signed is False:
        F("unsigned", "Mach-O binary has no code signature", Severity.MEDIUM, "Gatekeeper will block it and tampering is undetectable.",
          "Sign with codesign --options runtime and notarize.", "CWE-347", A08)
    return out


def printable_strings(data: bytes, min_len: int = 8) -> str:
    return "\n".join(m.group().decode("ascii", "ignore") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data))


# ---------------------------------------------------------------- Electron

ELECTRON_RULES = [
    (r"nodeIntegration\s*:\s*true", "electron-node-integration", "nodeIntegration is enabled", Severity.HIGH,
     "Any XSS in the window becomes full code execution on the user's computer.", "Set nodeIntegration: false and use a preload script with contextBridge."),
    (r"contextIsolation\s*:\s*false", "electron-no-context-isolation", "contextIsolation is disabled", Severity.HIGH,
     "Page scripts can tamper with the preload script's privileged APIs.", "Set contextIsolation: true (the default since Electron 12)."),
    (r"webSecurity\s*:\s*false", "electron-websecurity-off", "webSecurity is disabled", Severity.HIGH,
     "Turns off the same-origin policy.", "Remove webSecurity: false."),
    (r"sandbox\s*:\s*false", "electron-no-sandbox", "Renderer sandbox disabled", Severity.MEDIUM,
     "A compromised renderer isn't contained.", "Set sandbox: true."),
    (r"allowRunningInsecureContent\s*:\s*true", "electron-insecure-content", "allowRunningInsecureContent is enabled", Severity.MEDIUM,
     "HTTPS pages can run HTTP scripts.", "Remove it."),
    (r"enableRemoteModule\s*:\s*true", "electron-remote", "The remote module is enabled", Severity.MEDIUM,
     "Gives renderers access to main-process objects.", "Remove remote; use IPC with validated messages."),
    (r"shell\.openExternal\(\s*(?!['\"]https://)", "electron-open-external", "shell.openExternal with a dynamic URL", Severity.MEDIUM,
     "Opening attacker-controlled URLs (file:, smb:, custom schemes) can run programs.", "Allow-list https:// URLs before calling openExternal."),
]


def read_asar(path: Path, max_bytes: int = 40 * 1024 * 1024) -> dict[str, str]:
    """Return {path: text} for .js/.json/.html files inside an Electron .asar archive."""
    out: dict[str, str] = {}
    with open(path, "rb") as fh:
        head = fh.read(16)
        if len(head) < 16:
            return out
        _a, header_size, _b, json_len = struct.unpack("<IIII", head)
        header = json.loads(fh.read(json_len).decode("utf-8", "replace"))
        base = 8 + header_size
        total = 0

        def walk(node, prefix):
            nonlocal total
            for name, info in (node.get("files") or {}).items():
                p = f"{prefix}/{name}" if prefix else name
                if "files" in info:
                    if name != "node_modules":
                        walk(info, p)
                elif name.endswith((".js", ".json", ".html", ".mjs", ".cjs")) and not info.get("unpacked"):
                    size = int(info.get("size", 0))
                    if size > 3_000_000 or total + size > max_bytes:
                        continue
                    fh.seek(base + int(info.get("offset", 0)))
                    out[p] = fh.read(size).decode("utf-8", "replace")
                    total += size
        walk(header, "")
    return out


def electron_findings(files: dict[str, str], loc_prefix: str, engine: str) -> list[Finding]:
    out = []
    for p, text in files.items():
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 4000:
                # minified bundle: search in chunks, report the line only
                pass
            for rx, rid, title, sev, why, fix in ELECTRON_RULES:
                if re.search(rx, line):
                    out.append(Finding(f"desktop.{rid}", title, sev, engine, f"{loc_prefix}/{p}:{i}", why, evidence=line.strip()[:160],
                                       fix=fix, cwe=["CWE-94"], owasp=[A05], confidence="medium", tags=["electron"]))
        out += scan_text_for_secrets(text, f"{loc_prefix}/{p}", engine)
    return out


class BuiltinBinary(Engine):
    name = "builtin-binary"
    kinds = ("desktop",)
    builtin = True
    weight = 2
    description = "PE/ELF/Mach-O hardening (ASLR, DEP/NX, RELRO, canaries, CFG, signing), Electron settings, embedded secrets"

    def run(self, ctx: ScanContext) -> list[Finding]:
        root = Path(ctx.target.path)
        out: list[Finding] = []
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()][:5000]
        checked = 0
        for p in files:
            loc = p.name if root.is_file() else rel(str(p), str(root))
            if p.suffix.lower() == ".asar":
                try:
                    out += electron_findings(read_asar(p), loc, self.name)
                except Exception as e:  # noqa: BLE001
                    ctx.log(f"  [builtin-binary] could not read {loc}: {e}")
                continue
            if checked >= 300:
                continue
            h = analyze(p)
            if h is None:
                if root.is_dir() and p.suffix.lower() in (".js", ".json", ".plist", ".xml", ".config", ".ini", ".env", ".yml", ".yaml"):
                    try:
                        if p.stat().st_size < 2_000_000:
                            out += scan_text_for_secrets(p.read_text("utf-8", "replace"), loc, self.name)
                    except OSError:
                        pass
                continue
            checked += 1
            out += hardening_findings(h, loc, self.name)
            with open(p, "rb") as fh:
                data = fh.read(MAX_READ)
            out += [f for f in scan_text_for_secrets(printable_strings(data), f"{loc} (embedded strings)", self.name)
                    if f.rule_id != "secret.generic"]
        return _strip_line_numbers(out)


def _strip_line_numbers(findings: list[Finding]) -> list[Finding]:
    # line numbers of an extracted strings dump mean nothing to the reader
    for f in findings:
        if "(embedded strings)" in f.location or "(strings)" in f.location:
            f.location = re.sub(r":\d+$", "", f.location)
    return findings
