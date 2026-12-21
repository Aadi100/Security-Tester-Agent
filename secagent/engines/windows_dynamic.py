"""Windows dynamic testing: run a Windows app and look at what it really does.

Opt-in with `--windows-run sandbox` (recommended) or `--windows-run host`.

* sandbox: the app runs inside Windows Sandbox, a throwaway Windows that is wiped when it closes (Windows 10/11 Pro,
  Enterprise or Education with the "Windows Sandbox" feature on). The app and secagent's collector script are shared
  read-only; only the results folder is writable. Nothing the app does reaches your real Windows.
* host: the app runs on this Windows computer itself, under your account. Only for apps you trust (your own builds),
  and only when you also pass --windows-allow-host (or SECAGENT_WINDOWS_ALLOW_HOST=1). Installers (.msi) are refused.

While the app runs (default 30 seconds) the collector records: network connections and listening ports, programs it
starts and their command lines, DLLs it loads, files it writes in the user and app-data folders, and new autostart
entries, scheduled tasks and services. Afterwards secagent checks: plain-text connections, ports open to the whole
network, secrets in files it wrote or in command lines, DLLs loaded from folders ordinary users can write to (DLL
hijacking), unquoted service paths, and app or service files that ordinary users can change (privilege escalation).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from xml.sax.saxutils import escape

from ..models import Finding, Severity, redact
from .base import Engine, EngineSkipped, ScanContext
from .builtin_code import scan_text_for_secrets

COLLECTOR = Path(__file__).resolve().parent.parent / "rules" / "windows" / "collect.ps1"
PLAIN_PORTS = {80: "HTTP", 21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 389: "LDAP", 1883: "MQTT", 5672: "AMQP"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe",
          "certutil.exe"}
USER_WRITABLE = re.compile(r"(?i)\\(appdata|temp|downloads|users\\public|desktop)\\")
SECRET_LINE = re.compile(r"(?i)\b(pass(word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|session[_-]?id|"
                         r"conn(ection)?[_-]?string)\b\s*[\"']?\s*[:=]\s*[\"']?([^\s\"',;<>]{6,})")
A02, A04, A07 = "A02:2025 Security Misconfiguration", "A04:2025 Cryptographic Failures", "A07:2025 Authentication Failures"
SANDBOX_HOME = r"C:\secagent"


def _F(rule, title, sev, loc, why, fix, cwe, owasp, ev="", conf="high") -> Finding:
    return Finding(rule_id=f"win-dyn.{rule}", title=title, severity=sev, engine="windows-dynamic", location=loc, description=why,
                   fix=fix, cwe=[cwe], owasp=[owasp] if owasp else [], evidence=str(ev)[:200], confidence=conf, tags=["windows", "dynamic"])


def safe_name(path: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]", "_", Path(path).name)[:80]
    return base if base and not base.startswith(".") else "app.exe"


def sandbox_config(in_dir: str, out_dir: str, app_name: str, wait: int, network: bool, install: bool) -> str:
    """A .wsb file: app and collector shared read-only, results folder writable, nothing else shared."""
    cmd = (f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File {SANDBOX_HOME}\\in\\collect.ps1 '
           f'-App "{SANDBOX_HOME}\\in\\{app_name}" -Out {SANDBOX_HOME}\\out -Wait {int(wait)}' + (" -Install" if install else ""))
    return f"""<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>{'Enable' if network else 'Disable'}</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{escape(os.path.abspath(in_dir))}</HostFolder>
      <SandboxFolder>{SANDBOX_HOME}\\in</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{escape(os.path.abspath(out_dir))}</HostFolder>
      <SandboxFolder>{SANDBOX_HOME}\\out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{escape(cmd)}</Command>
  </LogonCommand>
</Configuration>
"""


def sandbox_exe() -> str | None:
    if os.environ.get("SECAGENT_WINDOWS_SANDBOX"):
        return os.environ["SECAGENT_WINDOWS_SANDBOX"]
    p = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "WindowsSandbox.exe")
    return p if os.name == "nt" and os.path.exists(p) else None


def powershell() -> str | None:
    return os.environ.get("SECAGENT_POWERSHELL") or shutil.which("powershell") or shutil.which("powershell.exe")


def _host_port(s: str) -> tuple[str, int | None]:
    host, _, port = str(s).rpartition(":")
    try:
        return host.strip("[]"), int(port)
    except ValueError:
        return str(s), None


def unquoted_service_path(path: str) -> bool:
    """C:\\Program Files\\My App\\svc.exe -k x: Windows tries C:\\Program.exe first, so a user who can write C:\\ wins."""
    p = (path or "").strip()
    if not p or p.startswith('"'):
        return False
    m = re.match(r"(?i)^(.+?\.exe)\b", p)
    exe = m.group(1) if m else p.split(" -")[0]
    return " " in exe and not exe.lower().startswith(os.environ.get("WINDIR", r"C:\Windows").lower())


def findings_from(res: dict, out_dir: str, app_label: str) -> list[Finding]:
    out: list[Finding] = []
    where = f"windows:{app_label}"
    # network
    plain = sorted({c for c in res.get("connections") or [] if _host_port(c)[1] in PLAIN_PORTS})
    if plain:
        h, p = _host_port(plain[0])
        out.append(_F("cleartext-connection", f"The app talks to {h} over plain {PLAIN_PORTS[p]}", Severity.MEDIUM, where,
                      "Anyone on the same network (Wi-Fi, office, hotel) can read and change this traffic, including logins and updates.",
                      "Use TLS (HTTPS, FTPS, LDAPS...) for every connection and verify the server's certificate.", "CWE-319", A04,
                      ev=", ".join(plain[:5])))
    wide, local = [], []
    for l in res.get("listening") or []:
        h, p = _host_port(str(l).replace("udp/", ""))
        (wide if h in ("0.0.0.0", "::", "*", "") else local if h in ("127.0.0.1", "::1") else wide).append(str(l))
    if wide:
        out.append(_F("listens-on-network", f"The app opens a port to the whole network ({wide[0]})", Severity.MEDIUM, where,
                      "Other computers on the network can connect to the app directly. If that service has a bug or no login, "
                      "they can use it.", "Listen on 127.0.0.1 unless other machines must connect; then require a login and TLS, "
                      "and say so in the firewall rule.", "CWE-1327", A02, ev=", ".join(wide[:5])))
    if local:
        out.append(_F("local-port", f"The app opens a local port ({local[0]})", Severity.LOW, where,
                      "Any program on this computer, and web pages through the browser in some setups, can talk to this port.",
                      "Require a secret token on local ports and check the Origin header if a browser can reach it.", "CWE-1327",
                      A02, ev=", ".join(local[:5]), conf="medium"))
    # programs it starts
    shells, leaked = [], []
    for c in res.get("children") or []:
        name = str(c.get("name") or "").lower()
        cmd = str(c.get("cmd") or "")
        if name in SHELLS:
            shells.append(name)
        if SECRET_LINE.search(cmd) or scan_text_for_secrets(cmd, "cmdline", "windows"):
            leaked.append(name or "a program")
    if leaked:
        out.append(_F("secret-in-command-line", f"A password or key is passed on the command line ({leaked[0]})", Severity.HIGH, where,
                      "Every program on the computer can read other programs' command lines, and they end up in logs and crash reports.",
                      "Pass secrets through a protected file, a pipe or the Windows Credential Manager instead.", "CWE-214", A04,
                      ev="command line hidden; it contained a secret"))
    if shells:
        out.append(_F("starts-shell", f"The app starts {', '.join(sorted(set(shells))[:3])}", Severity.LOW, where,
                      "Apps that build shell commands are where command injection happens, and attackers watch for these to hide in.",
                      "Call the needed API directly instead of a shell; if a shell is needed, never put user input in the command.",
                      "CWE-78", "A05:2025 Injection", ev=", ".join(sorted(set(shells))), conf="low"))
    # DLLs from places ordinary users can write to
    weak_dirs = [str(a.get("path") or "") for a in res.get("weak_acls") or []]
    risky = sorted({m for m in res.get("modules") or [] if str(m).lower().endswith(".dll") and
                    (USER_WRITABLE.search(str(m)) or any(str(m).lower().startswith(d.lower() + "\\") for d in weak_dirs if d))})
    if risky:
        out.append(_F("dll-from-writable-folder", "The app loads DLLs from a folder ordinary users can write to", Severity.MEDIUM, where,
                      "Someone who can put a file in that folder can replace the DLL and run their code inside the app, with its "
                      "rights (DLL hijacking).", "Install to Program Files, load DLLs by full path from the app's own protected folder "
                      "(SetDefaultDllDirectories / LOAD_LIBRARY_SEARCH_SYSTEM32), and sign them.", "CWE-427", A02,
                      ev=", ".join(Path(x.replace("\\", "/")).name for x in risky[:5])))
    # files ordinary users can change
    for a in (res.get("weak_acls") or [])[:5]:
        out.append(_F("writable-by-users", f"Ordinary users can change {a.get('path')}", Severity.HIGH, where,
                      "If this app or service runs with more rights than the user (as an administrator, as SYSTEM, or for another "
                      "user), anyone can swap its files and get those rights.", "Remove write access for Users, Authenticated Users and "
                      "Everyone on the program folder and its files; install under Program Files.", "CWE-732", A02,
                      ev="; ".join(a.get("who") or [])[:200]))
    # autostart and services
    for s in res.get("services") or []:
        if unquoted_service_path(str(s.get("PathName") or "")):
            out.append(_F("unquoted-service-path", f"Service {s.get('Name')} has an unquoted path with spaces", Severity.HIGH, where,
                          "Windows tries the path piece by piece (C:\\Program.exe first), so anyone who can write one of those "
                          "places gets their program run as the service account" + (", here SYSTEM." if "system" in
                                                                                       str(s.get("StartName") or "").lower() else "."),
                          "Put quotes around the service's executable path.", "CWE-428", A02, ev=str(s.get("PathName"))[:150]))
    auto = [f"Run key {r.get('name')}" for r in res.get("run_keys") or []] + [f"task {t}" for t in res.get("tasks") or []] + \
           [f"service {s.get('Name')}" for s in res.get("services") or []]
    if auto:
        out.append(_F("starts-with-windows", "The app makes itself start with Windows", Severity.INFO, where,
                      "Not a flaw by itself, but users should know, and each autostart entry is one more thing to keep safe.",
                      "Ask the user before adding autostart entries, and remove them on uninstall.", "CWE-1188", None,
                      ev=", ".join(auto[:5]), conf="medium"))
    # secrets in files it wrote
    hits = []
    for c in res.get("files_copied") or []:
        p = Path(out_dir) / "files" / Path(str(c.get("copy") or "")).name
        try:
            text = p.read_bytes()[:262144].decode("utf-8", "replace")
        except OSError:
            continue
        if SECRET_LINE.search(text) or scan_text_for_secrets(text, p.name, "windows"):
            hits.append(str(c.get("source") or p.name))
    if hits:
        out.append(_F("secret-in-file", f"The app saves secrets in plain text ({Path(hits[0].replace(chr(92), '/')).name})", Severity.HIGH,
                      where, "Passwords, tokens or keys sit in a readable file. Malware, other users with access, backups and "
                      "support bundles can all read them.", "Keep secrets in the Windows Credential Manager or protect them with DPAPI "
                      "(ProtectedData) for the current user.", "CWE-312", A04, ev=redact(", ".join(hits[:4]))[:200]))
    if res.get("exit_code") not in (None, 0) and int(res.get("seconds") or 99) < 8 and not res.get("connections"):
        out.append(_F("exited-early", f"The app stopped right away (exit code {res.get('exit_code')})", Severity.INFO, where,
                      "It may need an installer, a missing runtime, arguments or a desktop session, so the run shows little.",
                      "Install it first (try --windows-install in the sandbox) or pass the arguments it needs.", "CWE-248", None,
                      conf="low"))
    return out


class WindowsDynamic(Engine):
    name = "windows-dynamic"
    kinds = ("desktop",)
    opt_in = True
    weight = 4
    description = "Windows dynamic test: run the app in Windows Sandbox (or this PC) and record its network, files, DLLs and autostarts (opt-in: --windows-run)"

    def requested(self, ctx: ScanContext | None) -> bool:
        return ((ctx.options if ctx else {}) or {}).get("windows_run") in ("sandbox", "host")

    def available(self, ctx: ScanContext | None = None) -> tuple[bool, str]:
        if ctx is not None and ctx.target.platform not in (None, "windows"):
            return False, "Windows apps only"
        if not self.requested(ctx):
            return False, "opt in with --windows-run sandbox (Windows Sandbox) or --windows-run host"
        mode = ctx.options.get("windows_run")
        if mode == "sandbox" and not sandbox_exe():
            return False, ("needs Windows Sandbox: on Windows 10/11 Pro, Enterprise or Education, turn on the Windows Sandbox "
                           "feature (Turn Windows features on or off)")
        if mode == "host" and not powershell():
            return False, "needs Windows PowerShell on this computer"
        return True, f"Windows {'Sandbox' if mode == 'sandbox' else 'on this computer'}"

    def run(self, ctx: ScanContext) -> list[Finding]:
        ok, why = self.available(ctx)
        if not ok:
            raise EngineSkipped(why)
        o = ctx.options
        mode, wait = o["windows_run"], max(10, min(int(o.get("windows_wait", 30)), 600))
        app = ctx.target.path
        if not app or not os.path.isfile(app) or Path(app).suffix.lower() not in (".exe", ".msi"):
            raise EngineSkipped("only an .exe or .msi can be run")
        install = bool(o.get("windows_install")) or app.lower().endswith(".msi")
        if mode == "host":
            if not (o.get("windows_allow_host") or os.environ.get("SECAGENT_WINDOWS_ALLOW_HOST") == "1"):
                raise EngineSkipped("running the app on this computer needs --windows-allow-host; use --windows-run sandbox instead")
            if install:
                raise EngineSkipped("installers are only run in Windows Sandbox, never on this computer")
        base = Path(ctx.workdir) / "windows-run"
        in_dir, out_dir = base / "in", base / "out"
        in_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        name = safe_name(app)
        notes = o.setdefault("engine_notes", [])
        if mode == "sandbox":
            shutil.copy2(app, in_dir / name)
            shutil.copy2(COLLECTOR, in_dir / "collect.ps1")
            wsb = base / "secagent.wsb"
            wsb.write_text(sandbox_config(str(in_dir), str(out_dir), name, wait, not o.get("windows_no_network"), install), encoding="utf-8")
            ctx.log(f"  [windows-dynamic] starting Windows Sandbox for {wait}s")
            proc = subprocess.Popen([sandbox_exe(), str(wsb)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.time() + wait + int(o.get("windows_boot_timeout", 240))
            try:
                while time.time() < deadline and not (out_dir / "done.txt").exists():
                    time.sleep(2)
            finally:
                self._close_sandbox(proc)
            if not (out_dir / "done.txt").exists():
                raise RuntimeError("Windows Sandbox didn't finish in time (it may already be open: only one can run at a time)")
        else:
            ctx.log(f"  [windows-dynamic] running {name} on this computer for {wait}s")
            subprocess.run([powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(COLLECTOR), "-App", os.path.abspath(app),
                            "-Out", str(out_dir), "-Wait", str(wait)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=wait + 180)
        try:
            res = json.loads((out_dir / "results.json").read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as e:
            raise RuntimeError(f"the collector left no readable results ({e})") from None
        found = findings_from(res, str(out_dir), Path(app).name)
        where = "in Windows Sandbox" if mode == "sandbox" else "on this computer"
        notes.append(f"Ran {Path(app).name} {where} for about {res.get('seconds', wait)} seconds"
                     + (", with networking off" if mode == "sandbox" and o.get("windows_no_network") else "") + ".")
        notes.extend(str(n) for n in (res.get("notes") or [])[:3])
        if mode == "host" and not (res.get("computer") or {}).get("sandbox"):
            notes.append("The app ran on this computer: files and settings it changed stay unless you uninstall it.")
        return found

    @staticmethod
    def _close_sandbox(proc) -> None:
        try:
            proc.terminate()
        except OSError:
            pass
        if os.name == "nt":                 # the sandbox window belongs to its own client process
            for exe in ("WindowsSandboxRemoteSession.exe", "WindowsSandboxClient.exe", "WindowsSandbox.exe"):
                subprocess.run(["taskkill", "/IM", exe, "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
