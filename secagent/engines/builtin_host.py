"""Server self-check: how well is a Linux server itself locked down?

Target `host://local` checks the machine secagent runs on; `ssh://user@host[:port]` checks another server over SSH with
the keys already set up for that user (no passwords are asked or stored). Both need --i-own-this.

Read-only: it lists listening ports, reads config files and asks package managers what can be upgraded. It never
installs, restarts, changes a setting or uses sudo. Things the account can't read (for example /etc/shadow as a
normal user) are listed in the notes instead of guessed. Run it as root (or with an account in the adm group) for the
most complete picture.

Checks: databases and admin services open to the internet (MongoDB, Redis, PostgreSQL, MySQL, Elasticsearch, the
Docker API...), Docker-published ports that skip the firewall, SSH login settings, firewall on/off, brute-force
protection, pending security updates and reboots, automatic updates, extra root accounts, readable password and key
files, sudo without a password, world-writable system files, unexpected setuid programs, and .env files any user on
the server can read.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import PurePosixPath

from ..models import Finding, Level, Severity
from .base import Engine, EngineSkipped, ScanContext

A02, A04, A07 = "A02:2025 Security Misconfiguration", "A04:2025 Cryptographic Failures", "A07:2025 Authentication Failures"
A03 = "A03:2025 Software Supply Chain Failures"
# port -> (service, severity when open to everyone, why)
RISKY_PORTS = {
    2375: ("Docker API (no TLS)", Severity.CRITICAL, "Anyone who reaches it can start a container that owns the whole server."),
    2376: ("Docker API", Severity.HIGH, "Anyone with a client certificate, or a bad TLS setup, controls the server."),
    27017: ("MongoDB", Severity.HIGH, "Databases left open are found by bots within hours; many are wiped and held for ransom."),
    6379: ("Redis", Severity.HIGH, "Redis has no login by default, and an open Redis is a known way to take over a server."),
    5432: ("PostgreSQL", Severity.HIGH, "Bots try common passwords on open databases all day."),
    3306: ("MySQL/MariaDB", Severity.HIGH, "Bots try common passwords on open databases all day."),
    1433: ("SQL Server", Severity.HIGH, "Bots try common passwords on open databases all day."),
    9200: ("Elasticsearch", Severity.HIGH, "Open Elasticsearch clusters are a common source of data leaks."),
    5984: ("CouchDB", Severity.HIGH, "Open CouchDB admin access has led to full server takeovers."),
    11211: ("Memcached", Severity.MEDIUM, "Open memcached leaks cached data and is abused for DDoS attacks."),
    8086: ("InfluxDB", Severity.MEDIUM, "Open time-series databases often have no login."),
    9090: ("Prometheus / admin panel", Severity.MEDIUM, "Monitoring panels show internal hosts and can be abused."),
    5601: ("Kibana", Severity.MEDIUM, "Kibana shows all the data in Elasticsearch."),
    15672: ("RabbitMQ admin", Severity.MEDIUM, "The admin page has a well-known default login."),
    10250: ("Kubernetes kubelet", Severity.HIGH, "An open kubelet can run commands in every pod on the node."),
    2379: ("etcd", Severity.CRITICAL, "etcd holds every Kubernetes secret."),
    111: ("rpcbind", Severity.MEDIUM, "Old RPC services leak information and are abused for DDoS attacks."),
    23: ("Telnet", Severity.HIGH, "Telnet sends passwords in plain text."),
    21: ("FTP", Severity.MEDIUM, "FTP sends passwords in plain text."),
    445: ("SMB", Severity.HIGH, "SMB open to the internet has been behind several worms."),
    3389: ("Remote Desktop", Severity.HIGH, "RDP is one of the most attacked services on the internet."),
    5900: ("VNC", Severity.HIGH, "VNC often has a weak or no password."),
}
NORMAL_SUID = {
    "/usr/bin/sudo", "/usr/bin/su", "/bin/su", "/usr/bin/passwd", "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/gpasswd",
    "/usr/bin/newgrp", "/usr/bin/mount", "/usr/bin/umount", "/bin/mount", "/bin/umount", "/usr/bin/pkexec", "/usr/bin/fusermount",
    "/usr/bin/fusermount3", "/usr/bin/crontab", "/usr/bin/at", "/usr/lib/openssh/ssh-keysign", "/usr/libexec/openssh/ssh-keysign",
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "/usr/lib/policykit-1/polkit-agent-helper-1", "/usr/libexec/polkit-agent-helper-1", "/usr/lib/polkit-1/polkit-agent-helper-1",
    "/usr/bin/ping", "/bin/ping", "/usr/sbin/unix_chkpwd", "/usr/bin/expiry", "/usr/bin/chage", "/usr/sbin/pam_timestamp_check",
    "/usr/lib/snapd/snap-confine", "/usr/bin/newuidmap", "/usr/bin/newgidmap", "/usr/lib/eject/dmcrypt-get-device",
    "/usr/bin/sudoedit", "/usr/sbin/mount.nfs", "/usr/bin/staprun", "/usr/lib/xorg/Xorg.wrap", "/usr/bin/ntfs-3g",
}
SSH_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "permitemptypasswords": "no",
                "x11forwarding": "no", "maxauthtries": "6", "pubkeyauthentication": "yes"}


def _F(rule, title, sev, loc, why, fix, cwe, owasp=A02, ev="", conf="high") -> Finding:
    return Finding(rule_id=f"host.{rule}", title=title, severity=sev, engine="builtin-host", location=loc, description=why, fix=fix,
                   cwe=[cwe], owasp=[owasp] if owasp else [], evidence=str(ev)[:200], confidence=conf, tags=["host"])


class Shell:
    """Runs read-only commands and reads files on the target server: here, or over SSH (keys only, no prompts).

    SECAGENT_HOST_ROOT (tests) puts a fake filesystem under a folder for file reads."""

    def __init__(self, ssh: dict | None = None, timeout: int = 60, key: str | None = None):
        self.ssh = ssh
        self.key = key or os.environ.get("SECAGENT_SSH_KEY")
        self.timeout = timeout
        self.root = os.environ.get("SECAGENT_HOST_ROOT", "")
        self.unreadable: list[str] = []

    def run(self, cmd: str) -> tuple[int, str]:
        if self.ssh:
            argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
                    *(["-i", self.key, "-o", "IdentitiesOnly=yes"] if self.key else []),
                    "-p", str(self.ssh.get("port") or 22), f"{self.ssh['user']}@{self.ssh['host']}" if self.ssh.get("user")
                    else self.ssh["host"], "export LC_ALL=C; " + cmd]
        else:
            argv = ["sh", "-c", cmd]
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout,
                               env={**os.environ, "LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            return 127, ""
        return p.returncode, p.stdout

    def has(self, prog: str) -> bool:
        return self.run(f"command -v {shlex.quote(prog)} >/dev/null 2>&1")[0] == 0

    def read(self, path: str, what: str | None = None) -> str | None:
        if self.root and not self.ssh:
            try:
                with open(self.root + path, encoding="utf-8", errors="replace") as fh:
                    return fh.read(2_000_000)
            except FileNotFoundError:
                return None
            except OSError:
                if what:
                    self.unreadable.append(what)
                return None
        code, out = self.run(f"if [ -e {shlex.quote(path)} ]; then cat {shlex.quote(path)} 2>/dev/null || echo __SECAGENT_DENIED__; fi")
        if "__SECAGENT_DENIED__" in out[-40:]:
            if what:
                self.unreadable.append(what)
            return None
        return out if out else None

    def mode(self, path: str) -> int | None:
        if self.root and not self.ssh:
            try:
                return os.stat(self.root + path).st_mode & 0o7777
            except OSError:
                return None
        code, out = self.run(f"stat -c %a {shlex.quote(path)} 2>/dev/null")
        try:
            return int(out.strip(), 8) if code == 0 and out.strip() else None
        except ValueError:
            return None

    def listdir(self, path: str) -> list[str]:
        if self.root and not self.ssh:
            try:
                return sorted(os.listdir(self.root + path))
            except OSError:
                return []
        code, out = self.run(f"ls -1 {shlex.quote(path)} 2>/dev/null")
        return [x for x in out.splitlines() if x]


def parse_listeners(text: str) -> list[dict]:
    """Rows from `ss -H -tulpn`: proto, address, port, process."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        local = parts[4] if parts[1] in ("LISTEN", "UNCONN") else parts[3]
        m = re.match(r"^(.*):(\d+|\*)$", local)
        if not m or m.group(2) == "*":
            continue
        addr = m.group(1).strip("[]").split("%")[0]
        proc = re.search(r'users:\(\("([^"]+)"', line)
        if proto.startswith("udp") and parts[1] not in ("UNCONN", "LISTEN"):
            continue
        out.append({"proto": "udp" if proto.startswith("udp") else "tcp", "addr": addr, "port": int(m.group(2)),
                    "process": proc.group(1) if proc else ""})
    return out


def parse_proc_net(text: str, v6: bool = False) -> list[dict]:
    """Listening TCP sockets from /proc/net/tcp(6) when `ss` isn't there."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 4 or f[3] != "0A":           # 0A = LISTEN
            continue
        ip_hex, port_hex = f[1].split(":")
        port = int(port_hex, 16)
        if v6:
            addr = "::" if set(ip_hex) == {"0"} else ("::1" if ip_hex.endswith("01000000") and set(ip_hex[:24]) == {"0"} else "v6")
        else:
            b = bytes.fromhex(ip_hex)[::-1]
            addr = ".".join(str(x) for x in b)
        out.append({"proto": "tcp", "addr": addr, "port": port, "process": ""})
    return out


def is_public(addr: str) -> bool:
    return addr in ("0.0.0.0", "::", "*", "") or not (addr.startswith("127.") or addr in ("::1", "localhost") or addr == "v6"
                                                       or addr.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                                                                           "172.19.", "172.2", "172.30.", "172.31.", "fe80", "fd", "fc")))


def parse_sshd(text: str) -> dict:
    """Effective-ish sshd settings: first value wins, like sshd (Match blocks ignored)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower().startswith("match "):
            break
        k, _, v = line.partition(" ")
        if "=" in k:
            k, _, v = line.partition("=")
        k, v = k.strip().lower(), v.strip().lower()
        if k and k not in out:
            out[k] = v
    return out


def parse_ufw(text: str) -> tuple[bool, set[int]]:
    """(active, ports allowed from anywhere) from `ufw status`."""
    if "Status: active" not in text:
        return False, set()
    allowed = set()
    for line in text.splitlines():
        m = re.match(r"^([\d,:]+)(?:/(tcp|udp))?(?:\s+\(v6\))?\s+ALLOW(?: IN)?\s+Anywhere", line.strip())
        if m:
            for part in m.group(1).split(","):
                lo, _, hi = part.partition(":")
                if lo.isdigit():
                    allowed |= set(range(int(lo), int(hi or lo) + 1)) if int(hi or lo) - int(lo) < 70000 else set()
        m = re.match(r"^(OpenSSH|Nginx Full|Nginx HTTP|Nginx HTTPS|Apache Full|WWW Full)\b.*ALLOW", line.strip())
        if m:
            allowed |= {"OpenSSH": {22}, "Nginx Full": {80, 443}, "Nginx HTTP": {80}, "Nginx HTTPS": {443},
                        "Apache Full": {80, 443}, "WWW Full": {80, 443}}[m.group(1)]
    return True, allowed


class BuiltinHost(Engine):
    name = "builtin-host"
    kinds = ("host",)
    builtin = True
    weight = 1
    description = "Server self-check: open databases and ports, SSH, firewall, updates, accounts and file permissions (read-only)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        t = ctx.target
        sh = Shell(t.meta.get("ssh"), timeout=60, key=ctx.options.get("ssh_key"))
        code, uname = sh.run("uname -s -r")
        if code != 0 and not sh.root:
            raise EngineSkipped("couldn't run commands on the server" + (" over SSH: check the address and that your SSH key works"
                                                                         if t.meta.get("ssh") else ""))
        if uname and not uname.startswith("Linux") and not sh.root:
            raise EngineSkipped(f"the server self-check supports Linux servers (this is {uname.split()[0]})")
        self.where = t.meta.get("label") or "this server"
        notes = ctx.options.setdefault("engine_notes", [])
        out: list[Finding] = []
        fw = self.firewall(sh, out)
        out += self.ports(sh, fw)
        out += self.ssh(sh)
        out += self.brute_force(sh, out)
        out += self.updates(sh)
        out += self.accounts(sh)
        out += self.files(sh)
        _, who = sh.run("id -u")
        if who.strip() not in ("0", ""):
            notes.append("The server self-check ran as a normal user, so some files couldn't be read. Run it as root for the full check.")
        if sh.unreadable:
            notes.append("Couldn't read on the server: " + ", ".join(sorted(set(sh.unreadable))) + ".")
        notes.append("The server self-check only read settings; nothing on the server was changed.")
        return out

    # ------------------------------------------------------------ firewall + ports
    def firewall(self, sh: Shell, out: list[Finding]) -> dict:
        info = {"active": False, "allowed": set(), "tool": None, "known": True}
        txt = None
        if sh.has("ufw"):
            code, txt = sh.run("ufw status 2>/dev/null")
            if code == 0 and txt.strip():
                info["active"], info["allowed"] = parse_ufw(txt)
                info["tool"] = "ufw"
        if not info["active"]:
            code, nft = sh.run("nft list ruleset 2>/dev/null")
            if code == 0 and re.search(r"hook input[^;]*;\s*policy drop", nft):
                info.update(active=True, tool="nftables", known=False)
            else:
                code, ipt = sh.run("iptables -S INPUT 2>/dev/null")
                if code == 0 and re.search(r"^-P INPUT (DROP|REJECT)", ipt, re.M):
                    info.update(active=True, tool="iptables", known=False)
                elif any(sh.has(x) for x in ("ufw", "nft", "iptables")):
                    _, me = sh.run("id -u")
                    if me.strip() != "0":
                        info["known"] = False              # a firewall tool is there but a normal user can't ask it
        if not info["active"] and info["known"]:
            out.append(_F("no-firewall", "No firewall is blocking incoming connections", Severity.MEDIUM, self.where,
                          "Every service that listens on a public address can be reached from the internet, including ones you "
                          "meant only for this server.", "Turn on a firewall that allows only what you need, for example: "
                          "ufw default deny incoming; ufw allow OpenSSH; ufw allow 80,443/tcp; ufw enable.", "CWE-284"))
        return info

    def ports(self, sh: Shell, fw: dict) -> list[Finding]:
        rows: list[dict] = []
        code, txt = sh.run("ss -H -tulpn 2>/dev/null")
        if code == 0 and txt.strip():
            rows = parse_listeners(txt)
        else:
            rows = parse_proc_net(sh.read("/proc/net/tcp") or "") + parse_proc_net(sh.read("/proc/net/tcp6") or "", v6=True)
        if not rows:
            return []
        out, seen, other = [], set(), set()
        for r in rows:
            if not is_public(r["addr"]) or r["port"] in seen:
                continue
            seen.add(r["port"])
            svc = RISKY_PORTS.get(r["port"])
            docker = r["process"] in ("docker-proxy", "dockerd")
            if not svc:
                if r["port"] not in (22, 80, 443) and r["proto"] == "tcp":
                    other.add(r["port"])
                continue
            name, sev, why = svc
            blocked = fw["active"] and fw["tool"] == "ufw" and r["port"] not in fw["allowed"] and not docker
            if blocked:
                sev, why = Severity.LOW, why + " The firewall (ufw) blocks it from outside today, so one rule change would expose it."
            elif docker and fw["tool"] == "ufw":
                why += " It's published by Docker, and Docker's own firewall rules go around ufw, so ufw doesn't protect it."
            out.append(_F("open-service", f"{name} listens on all addresses (port {r['port']})", sev, f"{self.where}:{r['port']}",
                          why, f"Bind {name} to 127.0.0.1 (or a private network) in its config"
                          + (", or publish the container port as 127.0.0.1:" + str(r['port']) + ":" + str(r['port']) if docker else "")
                          + ", and turn on its login if it has one.", "CWE-1327",
                          ev=f"{r['proto']} {r['addr']}:{r['port']} {r['process']}".strip(), conf="high" if not blocked else "medium"))
        if other:
            out.append(_F("public-ports", f"{len(other)} more port(s) listen on all addresses", Severity.INFO, self.where,
                          "Each open port is a door. Check that every one is meant to be reachable from outside.",
                          "Close what you don't need, or bind it to 127.0.0.1.", "CWE-1327",
                          ev=", ".join(str(p) for p in sorted(other)[:20]), conf="medium"))
        return out

    # ------------------------------------------------------------ SSH
    def ssh(self, sh: Shell) -> list[Finding]:
        text = sh.read("/etc/ssh/sshd_config", "the SSH server settings")
        if text is None:
            return []
        for inc in re.findall(r"(?im)^\s*Include\s+(\S+)", text):
            folder = str(PurePosixPath(inc).parent) if "*" in inc else None
            files = [f"{folder}/{n}" for n in sh.listdir(folder) if n.endswith(".conf")] if folder else [inc]
            extra = "".join((sh.read(f) or "") + "\n" for f in files)
            text = text.replace(f"Include {inc}", extra, 1) if extra else text
        cfg = {**SSH_DEFAULTS, **parse_sshd(text)}
        loc, out = f"{self.where}:/etc/ssh/sshd_config", []
        if cfg["permitemptypasswords"] == "yes":
            out.append(_F("ssh-empty-passwords", "SSH allows accounts with empty passwords", Severity.CRITICAL, loc,
                          "Anyone can log in to an account that has no password.", "Set PermitEmptyPasswords no.", "CWE-258", A07))
        if cfg["permitrootlogin"] == "yes":
            out.append(_F("ssh-root-password", "SSH lets root log in with a password", Severity.HIGH, loc,
                          "root is the first account every bot guesses, and one right guess owns the whole server.",
                          "Set PermitRootLogin no (or prohibit-password) and log in as a normal user with sudo.", "CWE-250", A07))
        if cfg["passwordauthentication"] == "yes":
            out.append(_F("ssh-passwords", "SSH accepts passwords", Severity.MEDIUM, loc,
                          "Bots try millions of passwords against SSH. Keys can't be guessed.",
                          "Set up an SSH key for each person, then set PasswordAuthentication no and reload SSH (keep one "
                          "session open while you test).", "CWE-307", A07))
        try:
            tries = int(cfg.get("maxauthtries", "6"))
        except ValueError:
            tries = 6
        if tries > 6:
            out.append(_F("ssh-max-tries", f"SSH allows {tries} password tries per connection", Severity.LOW, loc,
                          "More tries per connection make guessing faster.", "Set MaxAuthTries 3.", "CWE-307", A07))
        if cfg["x11forwarding"] == "yes":
            out.append(_F("ssh-x11", "SSH X11 forwarding is on", Severity.LOW, loc,
                          "Rarely needed on a server, and it lets a compromised server reach the user's desktop.",
                          "Set X11Forwarding no unless someone needs it.", "CWE-1188", conf="medium"))
        self.ssh_passwords = cfg["passwordauthentication"] == "yes"
        return out

    def brute_force(self, sh: Shell, so_far: list[Finding]) -> list[Finding]:
        if not getattr(self, "ssh_passwords", False):
            return []
        for prog in ("fail2ban-server", "crowdsec", "sshguard"):
            if sh.has(prog):
                return []
        return [_F("no-brute-force-protection", "Nothing blocks repeated wrong SSH passwords", Severity.MEDIUM, self.where,
                   "SSH accepts passwords and no tool (Fail2ban, CrowdSec, sshguard) bans addresses that keep guessing.",
                   "Install Fail2ban or CrowdSec (apt install fail2ban), or turn off SSH passwords.", "CWE-307", A07)]

    # ------------------------------------------------------------ updates
    def updates(self, sh: Shell) -> list[Finding]:
        out = []
        if sh.has("apt"):
            code, txt = sh.run("apt list --upgradable 2>/dev/null")
            pkgs = [l.split("/")[0] for l in txt.splitlines() if "/" in l and "upgradable" in l]
            sec = [l.split("/")[0] for l in txt.splitlines() if "-security" in l]
            if sec:
                out.append(_F("security-updates", f"{len(sec)} security update(s) waiting", Severity.HIGH if len(sec) >= 5 else Severity.MEDIUM,
                              self.where, "These packages have known holes with fixes already published.",
                              "Run apt update && apt upgrade (then reboot if asked).", "CWE-1104", A03, ev=", ".join(sec[:12])))
            elif len(pkgs) >= 20:
                out.append(_F("updates", f"{len(pkgs)} package update(s) waiting", Severity.LOW, self.where,
                              "Old packages collect known holes over time.", "Run apt update && apt upgrade regularly.",
                              "CWE-1104", A03, conf="medium"))
            auto = (sh.read("/etc/apt/apt.conf.d/20auto-upgrades") or "") + (sh.read("/etc/apt/apt.conf.d/50unattended-upgrades") or "")
            if not re.search(r'Unattended-Upgrade\s+"1"', auto):
                out.append(_F("no-auto-updates", "Security updates aren't installed automatically", Severity.LOW, self.where,
                              "Fixes wait until someone logs in and updates by hand, sometimes for months.",
                              "apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades", "CWE-1104", A03))
        elif sh.has("dnf"):
            code, txt = sh.run("dnf -q updateinfo list --security 2>/dev/null")
            sec = [l for l in txt.splitlines() if l.strip() and not l.startswith(("Last metadata", "Updating"))]
            if sec:
                out.append(_F("security-updates", f"{len(sec)} security update(s) waiting", Severity.MEDIUM, self.where,
                              "These packages have known holes with fixes already published.", "Run dnf upgrade --security.",
                              "CWE-1104", A03, ev=", ".join(x.split()[-1] for x in sec[:12])))
        if sh.read("/var/run/reboot-required") is not None:
            pk = (sh.read("/var/run/reboot-required.pkgs") or "").split()
            out.append(_F("reboot-required", "The server needs a reboot to finish updates", Severity.MEDIUM if any(
                p.startswith("linux-") for p in pk) else Severity.LOW, self.where,
                "Updated code (often the kernel) isn't running until the server restarts.", "Reboot at a quiet time.", "CWE-1104", A03,
                ev=", ".join(pk[:6])))
        return out

    # ------------------------------------------------------------ accounts
    def accounts(self, sh: Shell) -> list[Finding]:
        out = []
        passwd = sh.read("/etc/passwd") or ""
        roots = [l.split(":")[0] for l in passwd.splitlines() if l.count(":") >= 6 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
        if roots:
            out.append(_F("extra-root", f"Account(s) besides root have full root rights ({', '.join(roots[:3])})", Severity.CRITICAL,
                          f"{self.where}:/etc/passwd", "An account with user id 0 is root under another name, a classic backdoor.",
                          "Check who created it; give it a normal user id or remove it.", "CWE-250"))
        mode = sh.mode("/etc/shadow")
        if mode is not None and mode & 0o004:
            out.append(_F("shadow-readable", "Any user can read the password hashes (/etc/shadow)", Severity.CRITICAL,
                          f"{self.where}:/etc/shadow", "Password hashes can be cracked offline.", "chmod 640 /etc/shadow (owner root, group shadow).",
                          "CWE-732", A04))
        shadow = sh.read("/etc/shadow", "/etc/shadow (password hashes)")
        if shadow:
            empty = [l.split(":")[0] for l in shadow.splitlines() if l.count(":") >= 2 and l.split(":")[1] == ""]
            if empty:
                out.append(_F("empty-password", f"Account(s) with no password ({', '.join(empty[:3])})", Severity.HIGH,
                              f"{self.where}:/etc/shadow", "Anyone can log in as these accounts where passwords are accepted.",
                              "Lock them (passwd -l NAME) or set a password.", "CWE-258", A07))
        sudo = (sh.read("/etc/sudoers", "the sudo rules") or "")
        for n in sh.listdir("/etc/sudoers.d"):
            sudo += "\n" + (sh.read(f"/etc/sudoers.d/{n}") or "")
        nopw = sorted({l.split()[0] for l in sudo.splitlines() if re.search(r"NOPASSWD:\s*ALL\s*$", l) and not l.strip().startswith("#")})
        if nopw:
            out.append(_F("sudo-nopasswd", f"sudo without a password for {', '.join(nopw[:3])}", Severity.LOW, f"{self.where}:/etc/sudoers",
                          "Anything running as that user (a web app bug, a stolen SSH key) becomes root with no extra step.",
                          "Require the password for sudo, or limit NOPASSWD to the exact commands needed.", "CWE-250", conf="medium"))
        return out

    # ------------------------------------------------------------ file permissions
    def files(self, sh: Shell) -> list[Finding]:
        out = []
        for key in sh.listdir("/etc/ssh"):
            if key.startswith("ssh_host_") and key.endswith("_key"):
                m = sh.mode(f"/etc/ssh/{key}")
                if m is not None and m & 0o044:
                    out.append(_F("host-key-readable", "The server's SSH private keys can be read by other users", Severity.HIGH,
                                  f"{self.where}:/etc/ssh/{key}", "With the key, an attacker can pretend to be this server.",
                                  "chmod 600 /etc/ssh/ssh_host_*_key", "CWE-732", A04))
                    break
        if sh.root:
            return out                                   # the rest uses find, which the fake filesystem in tests doesn't have
        code, ww = sh.run("find /etc /usr/local/bin /usr/local/sbin /usr/bin /usr/sbin -xdev -type f -perm -0002 2>/dev/null | head -20")
        ww = [x for x in ww.splitlines() if x]
        if ww:
            out.append(_F("world-writable", "System files any user can change", Severity.HIGH, self.where,
                          "Any user or hacked web app can edit them, and many run as root.", "chmod o-w on each file.",
                          "CWE-732", ev=", ".join(ww[:6])))
        code, suid = sh.run("find /usr /bin /sbin /opt -xdev -type f -perm -4000 2>/dev/null | head -200")
        odd = [x for x in suid.splitlines() if x and x not in NORMAL_SUID and not x.startswith(("/snap/", "/usr/lib/snapd"))]
        if odd:
            out.append(_F("unusual-suid", f"{len(odd)} unusual program(s) run with root rights (setuid)", Severity.MEDIUM, self.where,
                          "Setuid programs run as root for anyone. An unexpected one may be a backdoor or an easy way to become root.",
                          "Check each one; remove the setuid bit (chmod u-s) where it isn't needed.", "CWE-250", ev=", ".join(odd[:6]),
                          conf="low"))
        code, envs = sh.run("find /srv /var/www /opt /home -maxdepth 5 -type f -name '.env*' -perm -0004 2>/dev/null | head -20")
        envs = [x for x in envs.splitlines() if x and not x.endswith((".example", ".sample", ".template"))]
        if envs:
            out.append(_F("env-readable", f"{len(envs)} .env file(s) any user on the server can read", Severity.HIGH, self.where,
                          ".env files hold database passwords and API keys. Any account, or any hacked app on the server, can read them.",
                          "chmod 600 each .env file and make the app's own user its owner.", "CWE-732", A04, ev=", ".join(envs[:5])))
        return out


def parse_target(raw: str) -> dict:
    """host://local or ssh://user@host[:port] -> meta."""
    if re.match(r"^host://(local|localhost)?/?$", raw):
        return {"label": "this server"}
    m = re.match(r"^ssh://(?:([a-z_][a-z0-9_.-]{0,31})@)?([A-Za-z0-9.-]{1,253}|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?/?$", raw)
    if not m:
        raise ValueError("servers look like host://local (this machine) or ssh://user@server.example.com[:port]")
    host = m.group(2).strip("[]")
    if host.startswith("-"):
        raise ValueError("not a valid server name")
    return {"ssh": {"user": m.group(1), "host": host, "port": int(m.group(3) or 22)},
            "label": f"{m.group(1) + '@' if m.group(1) else ''}{host}"}
