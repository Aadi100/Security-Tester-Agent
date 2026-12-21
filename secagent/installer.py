"""`secagent setup`: install the scanning engines in one command.

native: downloads each tool's official release for this OS/CPU from GitHub, checks it against the SHA-256
        pinned in engine_pins.json (taken from the project's own checksum list for that exact version), and
        extracts only the tool's executable into ~/.secagent/bin. Semgrep and Checkov come from PyPI at pinned
        versions. OSV-Scanner is built with `go install` when Go is present.
docker: pulls every pinned image by digest (ZAP and MobSF are Docker-only).
auto:   native where possible, plus Docker images when Docker is running.

Nothing is installed system-wide and nothing needs admin rights. Nmap and testssl.sh come from your OS
package manager; setup prints the command instead of running it with sudo.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from .engines.base import TOOLS_DIR, docker_available, find_binary
from .versions import DOCKER_IMAGES

PINS = json.loads((Path(__file__).parent / "engine_pins.json").read_text())
PIP_PINS = {"semgrep": "semgrep==1.189.0", "checkov": "checkov==3.4.15"}
GO_PINS = {"osv-scanner": "github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.8.0"}
DOCKER_ONLY = {"zap": "zap", "mobsf": "mobsf"}
MAX_DOWNLOAD = 400 * 1024 * 1024


class InstallError(Exception):
    pass


def platform_key() -> str:
    osname = {"linux": "linux", "darwin": "darwin", "win32": "windows"}.get(sys.platform, sys.platform)
    arch = platform.machine().lower()
    arch = {"amd64": "x86_64", "x64": "x86_64", "aarch64": "arm64", "armv8": "arm64"}.get(arch, arch)
    return f"{osname}-{arch}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "secagent-setup"})
    with urllib.request.urlopen(req, timeout=300) as r:
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise InstallError(f"download from {url} is unexpectedly large")
    return data


def extract_binary(archive: bytes, asset: str, name: str) -> bytes:
    """Return the bytes of the tool's executable from a release archive (reads only that one member)."""
    want = {name, f"{name}.exe"}
    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            for info in z.infolist():
                if os.path.basename(info.filename) in want and not info.is_dir():
                    return z.read(info)
    elif asset.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as t:
            for m in t.getmembers():
                if os.path.basename(m.name) in want and m.isfile():
                    return t.extractfile(m).read()
    else:
        return archive
    raise InstallError(f"{name} executable not found inside {asset}")


def install_release(name: str, log=print, fetch=download) -> str:
    pin = PINS[name]
    key = platform_key()
    plat = pin["platforms"].get(key)
    if not plat:
        raise InstallError(f"no pinned {name} build for {key}; install it with your package manager or use Docker")
    url = pin["url"].format(v=pin["version"], a=plat["asset"])
    log(f"  downloading {name} {pin['version']} ({plat['asset']})")
    data = fetch(url)
    got = sha256(data)
    if got != plat["sha256"]:
        raise InstallError(f"{name}: checksum mismatch (expected {plat['sha256'][:16]}…, got {got[:16]}…). Not installed.")
    exe = extract_binary(data, plat["asset"], name)
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    dest = TOOLS_DIR / (f"{name}.exe" if key.startswith("windows") else name)
    tmp = dest.with_suffix(".part")
    tmp.write_bytes(exe)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dest)
    log(f"  installed {dest} (sha256 verified)")
    return str(dest)


def install_pip(name: str, log=print) -> None:
    log(f"  pip install {PIP_PINS[name]}")
    r = subprocess.run([sys.executable, "-m", "pip", "install", "-q", PIP_PINS[name]], capture_output=True, text=True, timeout=1800)
    if r.returncode != 0:
        raise InstallError(f"pip install {PIP_PINS[name]} failed: {r.stderr.strip()[-300:]}")


def install_go(name: str, log=print) -> None:
    if not shutil.which("go"):
        raise InstallError(f"{name} needs Go to build (https://go.dev/dl), or use the release from its GitHub page")
    log(f"  go install {GO_PINS[name]}")
    r = subprocess.run(["go", "install", GO_PINS[name]], capture_output=True, text=True, timeout=3600,
                       cwd=tempfile.gettempdir())
    if r.returncode != 0:
        raise InstallError(f"go install failed: {r.stderr.strip()[-300:]}")


def pull_image(key: str, log=print) -> None:
    img = DOCKER_IMAGES[key]
    ref = f"{img['image']}@{img['digest']}"
    log(f"  docker pull {img['image']}:{img['tag']} (pinned digest)")
    r = subprocess.run(["docker", "pull", "-q", ref], capture_output=True, text=True, timeout=3600)
    if r.returncode != 0:
        raise InstallError(f"docker pull {ref} failed: {r.stderr.strip()[-300:]}")


SYSTEM_HINTS = {
    "nmap": {"linux": "sudo apt install nmap   (or dnf/pacman)", "darwin": "brew install nmap",
             "windows": "winget install Insecure.Nmap"},
    "testssl": {"linux": "sudo apt install testssl.sh", "darwin": "brew install testssl",
                "windows": "use WSL: sudo apt install testssl.sh"},
}


def run_setup(mode: str = "auto", only: set[str] | None = None, dry_run: bool = False, log=print) -> int:
    key = platform_key()
    docker = docker_available()
    want = lambda n: not only or n in only
    log(f"secagent setup: platform {key}, Docker {'running' if docker else 'not available'}, mode {mode}")
    if mode == "docker" and not docker:
        log("Docker is not running. Start Docker Desktop / dockerd, or use --mode native.")
        return 2
    plan: list[tuple[str, str]] = []
    if mode in ("auto", "native"):
        plan += [(n, "pip") for n in PIP_PINS if want(n) and not find_binary(n)]
        plan += [(n, "release") for n in PINS if want(n) and not find_binary(n)]
        plan += [(n, "go") for n in GO_PINS if want(n) and not find_binary(n)]
    if mode == "docker" or (mode == "auto" and docker):
        plan += [(k, "docker") for k in DOCKER_IMAGES if want(k) and (mode == "docker" or k in DOCKER_ONLY or not find_binary(k))]
    if not plan:
        log("Everything requested is already installed.")
    failures = []
    for name, how in plan:
        if dry_run:
            log(f"  would install {name} via {how}")
            continue
        try:
            {"pip": install_pip, "release": install_release, "go": install_go, "docker": pull_image}[how](name, log=log)
        except (InstallError, OSError, subprocess.TimeoutExpired, urllib.error.URLError) as e:
            failures.append(f"{name}: {e}")
            log(f"  ! {name}: {e}")
    osname = key.split("-")[0]
    for tool, hints in SYSTEM_HINTS.items():
        if want(tool) and not (find_binary(tool) or find_binary(f"{tool}.sh")):
            log(f"  {tool}: install with your package manager: {hints.get(osname, hints['linux'])}")
    if not docker and want("zap"):
        log("  zap, zap-api and mobsf run from Docker; install Docker to enable them.")
    if str(TOOLS_DIR) not in os.environ.get("PATH", ""):
        log(f"Tools are in {TOOLS_DIR}; secagent finds them there automatically.")
    log("Next: `secagent selftest` checks that every installed engine finds real issues.")
    return 1 if failures else 0
