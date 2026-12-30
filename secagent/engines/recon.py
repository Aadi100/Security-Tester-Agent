"""Professional reconnaissance tools, used to make the domain attack-surface scan deeper.

These wrap well-known tools (local binary or the pinned Docker image) and return plain data that
`builtin_surface` folds in. None of them attacks anything: they look up names and knock on ports.

- subfinder, amass: find subdomains from public sources (certificate logs, DNS datasets, search engines).
- dnsx:   resolve a lot of names quickly, following CNAMEs.
- httpx:  for each live name, the page title, the web server, and the technologies it runs (Wappalyzer-style).
- naabu:  a fast SYN/connect port scan of more ports than the built-in check.

Each returns nothing (and the scan falls back to its built-in Python checks) when the tool isn't installed,
Docker is off, or the run fails. Subfinder and Amass need outbound internet and, for some sources, API keys.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile

from ..versions import DOCKER_IMAGES

RESOLVERS = "1.1.1.1,8.8.8.8,9.9.9.9"
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")


def _docker_ref(key: str) -> str:
    img = DOCKER_IMAGES[key]
    return f"{img['image']}@{img['digest']}" if img.get("digest") else f"{img['image']}:{img['tag']}"


_verified: dict[str, bool] = {}
# names that also belong to a different, unrelated program; only these need an identity check
COLLIDES = {"httpx"}


def _is_real_tool(binary: str) -> bool:
    """`httpx` is also a popular Python HTTP client, so confirm the ProjectDiscovery tool by asking for its version:
    the real tool supports -version and exits 0; the impostor prints a usage error. Other names are trusted as-is."""
    if binary not in COLLIDES:
        return True
    if binary in _verified:
        return _verified[binary]
    try:
        p = subprocess.run([binary, "-version"], capture_output=True, text=True, timeout=20)
        ok = p.returncode == 0 and "No such option" not in (p.stderr + p.stdout) and "Usage:" not in (p.stdout[:40])
    except (OSError, subprocess.SubprocessError):
        ok = False
    _verified[binary] = ok
    return ok


def available(key: str, binary: str, use_docker: bool = True) -> str | None:
    """'local', 'docker' or None."""
    if shutil.which(binary) and _is_real_tool(binary):
        return "local"
    if use_docker and shutil.which("docker"):
        from .base import docker_available
        if docker_available() and key in DOCKER_IMAGES:
            return "docker"
    return None


def run_tool(key: str, binary: str, args: list[str], ctx, stdin: str | None = None, timeout: int = 300,
             network: bool = True) -> tuple[int, str]:
    """Run the tool locally or in its hardened container. Containers use the host network so they can
    reach DNS and the target; nothing is mounted and no capabilities are added."""
    how = available(key, binary, ctx.use_docker)
    if how is None:
        return 127, ""
    if how == "local":
        argv = [binary, *args]
    else:
        argv = ["docker", "run", "--rm", "-i", "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
                "--network", "host" if network else "none", _docker_ref(key), *args]
    try:
        p = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout,
                           cwd=ctx.workdir, env={**os.environ, "NO_COLOR": "1"})
        return p.returncode, p.stdout or ""
    except subprocess.TimeoutExpired:
        return 124, ""
    except OSError:
        return 127, ""


# ---------------------------------------------------------------- parsers (output stays stable across versions)

def parse_subfinder(out: str, domain: str) -> set[str]:
    names = set()
    for line in out.splitlines():
        line = line.strip().lower()
        if not line:
            continue
        if line.startswith("{"):
            try:
                line = str(json.loads(line).get("host", "")).strip().lower()
            except ValueError:
                continue
        if line == domain or line.endswith("." + domain):
            if HOST_RE.match(line):
                names.add(line)
    return names


def parse_amass(out: str, domain: str) -> set[str]:
    names = set()
    for line in out.splitlines():
        line = line.strip().lower()
        if line.startswith("{"):
            try:
                line = str(json.loads(line).get("name", "")).strip().lower()
            except ValueError:
                continue
        else:                       # amass text: "name (FQDN) --> ... " ; take the first token
            line = line.split()[0] if line else ""
        if (line == domain or line.endswith("." + domain)) and HOST_RE.match(line):
            names.add(line)
    return names


def parse_dnsx(out: str) -> dict[str, dict]:
    res: dict[str, dict] = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        host = str(d.get("host", "")).strip(".").lower()
        if not host:
            continue
        cname = (d.get("cname") or [None])
        res[host] = {"ips": list(d.get("a") or []), "cname": (cname[0].strip(".").lower() if cname and cname[0] else None),
                     "nxdomain": str(d.get("status_code", "")).upper() == "NXDOMAIN"}
    return res


def parse_httpx(out: str) -> dict[str, dict]:
    res: dict[str, dict] = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        host = str(d.get("input") or d.get("url") or "").lower()
        host = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0]
        if not host:
            continue
        res[host] = {"title": (d.get("title") or "")[:120], "webserver": d.get("webserver") or "",
                     "tech": [str(t) for t in (d.get("tech") or [])][:30], "status": d.get("status_code"),
                     "url": d.get("url") or "", "scheme": d.get("scheme") or ""}
    return res


def parse_naabu(out: str) -> dict[str, list[int]]:
    res: dict[str, list[int]] = {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                d = json.loads(line)
                host, port = str(d.get("host") or d.get("ip") or ""), int(d.get("port") or 0)
            except (ValueError, TypeError):
                continue
        elif ":" in line:                       # "host:port" text form
            host, _, port = line.rpartition(":")
            port = int(port) if port.isdigit() else 0
        else:
            continue
        if host and port:
            res.setdefault(host.lower(), []).append(port)
    return res


# ---------------------------------------------------------------- callable wrappers

def subfinder(domain: str, ctx, timeout: int = 180) -> set[str]:
    code, out = run_tool("subfinder", "subfinder", ["-d", domain, "-silent", "-all", "-timeout", "20"], ctx, timeout=timeout)
    return parse_subfinder(out, domain) if code in (0,) else set()


def amass(domain: str, ctx, timeout: int = 240) -> set[str]:
    code, out = run_tool("amass", "amass", ["enum", "-passive", "-d", domain, "-timeout", "3", "-silent"], ctx, timeout=timeout)
    if code not in (0,):   # older amass has no -silent; try again without it
        code, out = run_tool("amass", "amass", ["enum", "-passive", "-d", domain, "-timeout", "3"], ctx, timeout=timeout)
    return parse_amass(out, domain) if code in (0,) else set()


def dnsx(names: list[str], ctx, timeout: int = 180) -> dict[str, dict]:
    if not names:
        return {}
    code, out = run_tool("dnsx", "dnsx", ["-silent", "-json", "-a", "-cname", "-re", "-r", RESOLVERS, "-t", "100"],
                         ctx, stdin="\n".join(names) + "\n", timeout=timeout)
    return parse_dnsx(out) if code in (0,) else {}


def httpx(hosts: list[str], ctx, timeout: int = 180) -> dict[str, dict]:
    if not hosts:
        return {}
    code, out = run_tool("httpx", "httpx", ["-silent", "-json", "-title", "-tech-detect", "-web-server", "-status-code",
                                            "-timeout", "8", "-retries", "1", "-rate-limit", str(max(5, int(ctx.rate * 10)))],
                         ctx, stdin="\n".join(hosts) + "\n", timeout=timeout)
    return parse_httpx(out) if code in (0,) else {}


def naabu(host: str, ctx, top: int = 1000, timeout: int = 240) -> list[int]:
    rate = str(max(100, min(int(ctx.rate * 300), 2000)))
    code, out = run_tool("naabu", "naabu", ["-host", host, "-top-ports", str(top), "-silent", "-json", "-rate", rate,
                                            "-warm-up-time", "1", "-c", "25"], ctx, timeout=timeout)
    return sorted(parse_naabu(out).get(host.lower(), [])) if code in (0,) else []


TOOLS = {"subfinder": "subfinder", "amass": "amass", "dnsx": "dnsx", "httpx": "httpx", "naabu": "naabu"}


def which_available(ctx) -> dict[str, str]:
    return {k: how for k, b in TOOLS.items() if (how := available(k, b, ctx.use_docker))}
