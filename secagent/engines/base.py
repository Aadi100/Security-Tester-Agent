"""Engine interface plus helpers to run external scanners safely (fixed argv, timeouts, no shell)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..models import Finding, Level, Target
from ..versions import DOCKER_IMAGES, check_known_bad


@dataclass
class ScanContext:
    target: Target
    level: Level
    workdir: str
    offline: bool = False
    timeout: int = 900
    rate: float = 4.0
    allowed_hosts: set[str] = field(default_factory=set)
    use_docker: bool = True
    log: Callable[[str], None] = print
    options: dict = field(default_factory=dict)


class EngineSkipped(Exception):
    """Raised when an engine cannot run here (missing binary, no Docker...)."""


class Engine:
    name = "base"
    kinds: tuple[str, ...] = ()           # target kinds it handles
    min_level = Level.PASSIVE             # lowest level at which it may run
    description = ""
    binary: str | None = None             # local executable name, if any
    docker_image: str | None = None       # key into versions.DOCKER_IMAGES
    builtin = False                       # pure-Python, always available
    docker_cache: str | None = None       # folder inside the image worth keeping between runs (vulnerability DBs, templates)
    weight = 1                            # rough cost (1 fast .. 5 slow) used by the planner

    def applies(self, target: Target, level: Level) -> bool:
        return target.kind in self.kinds and level >= self.min_level

    def configured(self, ctx: "ScanContext") -> bool:
        """False when the engine needs input the operator didn't give (auth profiles, an API spec...)."""
        return True

    # ---- availability ----
    def local_path(self) -> str | None:
        return find_binary(self.binary) if self.binary else None

    def docker_ok(self, ctx: ScanContext | None = None) -> bool:
        if ctx is not None and not ctx.use_docker:
            return False
        return bool(self.docker_image and docker_available())

    def available(self, ctx: ScanContext | None = None) -> tuple[bool, str]:
        if self.builtin:
            return True, "built-in"
        if self.local_path():
            return True, f"local {self.binary}"
        if self.docker_ok(ctx):
            return True, f"docker {DOCKER_IMAGES[self.docker_image]['image']}"
        need = [x for x in (self.binary and f"install `{self.binary}`", self.docker_image and "or Docker") if x]
        return False, " ".join(need) or "unavailable"

    def run(self, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError

    # ---- helpers for wrappers ----
    def exec(self, ctx: ScanContext, args: list[str], *, mounts: dict[str, str] | None = None,
             ok_codes=(0,), network: bool = False, timeout: int | None = None, docker_args: list[str] | None = None,
             env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        """Run the local binary if present, otherwise the pinned Docker image.

        `args` excludes the program name. `mounts` maps host paths to container paths; callers pass
        container paths in `args` when Docker is used, so wrappers call `self.path_for()` to build args.
        """
        timeout = timeout or ctx.timeout
        local = self.local_path()
        if local:
            argv = [local, *args]
        elif self.docker_ok(ctx):
            # secrets go to the container by variable name only, so they never appear in the process list
            extra = list(docker_args or []) + [x for k in (env or {}) for x in ("-e", k)]
            if self.docker_cache:
                cache = CACHE_DIR / self.name
                cache.mkdir(parents=True, exist_ok=True)
                extra += ["-v", f"{cache}:{self.docker_cache}"]
            argv = docker_argv(self.docker_image, args, mounts or {}, network=network, extra=extra)
        else:
            raise EngineSkipped(self.available(ctx)[1])
        ctx.log(f"  [{self.name}] $ {' '.join(argv[:6])}{' ...' if len(argv) > 6 else ''}")
        # run inside the scan's scratch folder: some tools write (or clean up) files in their working directory
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=ctx.workdir,
                              env={**os.environ, **QUIET_ENV, **(env or {})})
        if proc.returncode not in ok_codes:
            raise RuntimeError(f"{self.name} exited {proc.returncode}: {(proc.stderr or proc.stdout)[-400:]}")
        return proc

    def using_docker(self) -> bool:
        return not self.local_path()

    def version(self) -> str | None:
        local = self.local_path()
        if not local:
            img = DOCKER_IMAGES.get(self.docker_image or "")
            return img["tag"] if img else None
        try:
            out = subprocess.run([local, "--version"], capture_output=True, text=True, timeout=30, cwd=tempfile.gettempdir(),
                                 env={**os.environ, **QUIET_ENV})
            text = (out.stdout or out.stderr).strip().splitlines()
            return text[0][:80] if text else None
        except Exception:
            return None

    def bad_version_warning(self) -> str | None:
        from ..versions import KNOWN_BAD
        if self.name not in KNOWN_BAD:
            return None
        v = self.version()
        return check_known_bad(self.name, v) if v else None


# no colour codes, no "new version available" calls home
QUIET_ENV = {"NO_COLOR": "1", "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off",
             "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false", "BC_SKIP_MAPPING": "TRUE"}

TOOLS_DIR = Path(os.environ.get("SECAGENT_HOME", Path.home() / ".secagent")) / "bin"
CACHE_DIR = Path(os.environ.get("SECAGENT_HOME", Path.home() / ".secagent")) / "cache"


def find_binary(name: str) -> str | None:
    """PATH first, then the folder `secagent setup` installs into."""
    found = shutil.which(name)
    if found:
        return found
    gobin = Path(os.environ.get("GOBIN") or Path(os.environ.get("GOPATH") or Path.home() / "go") / "bin")
    for cand in (TOOLS_DIR / name, TOOLS_DIR / f"{name}.exe", gobin / name, gobin / f"{name}.exe"):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


_DOCKER: bool | None = None


def docker_available() -> bool:
    global _DOCKER
    if _DOCKER is None:
        if os.environ.get("SECAGENT_NO_DOCKER") == "1" or not shutil.which("docker"):
            _DOCKER = False
        else:
            try:
                _DOCKER = subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
            except Exception:
                _DOCKER = False
    return _DOCKER


def docker_argv(key: str, args: list[str], mounts: dict[str, str], network: bool = False,
                extra: list[str] | None = None) -> list[str]:
    img = DOCKER_IMAGES[key]
    ref = f"{img['image']}@{img['digest']}" if img.get("digest") else f"{img['image']}:{img['tag']}"
    argv = ["docker", "run", "--rm", "--security-opt", "no-new-privileges", "--cap-drop", "ALL"]
    if not network:
        argv += ["--network", "none"]
    else:
        # behind a TLS-inspecting company proxy, containers need that proxy's CA to download databases/templates
        ca = os.environ.get("SECAGENT_DOCKER_CA_BUNDLE")
        if ca and os.path.isfile(ca):
            argv += ["-v", f"{os.path.abspath(ca)}:/etc/ssl/certs/ca-certificates.crt:ro",
                     "-e", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"]
    for host, cont in mounts.items():
        argv += ["-v", f"{os.path.abspath(host)}:{cont}"]
    argv += list(extra or [])
    argv += [ref, *args]
    return argv


def load_json(text: str, default=None):
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return default


def rel(path: str, root: str | None) -> str:
    if not root:
        return path
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except (ValueError, OSError):
        return path.removeprefix("/src/").removeprefix("/target/")
