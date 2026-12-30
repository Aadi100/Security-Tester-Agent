"""Work out what kind of thing the operator pointed us at, and get it ready to scan."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import urlparse

from .models import Target

GIT_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "dev.azure.com")
MOBILE_EXT = {".apk": "android", ".aab": "android", ".xapk": "android", ".apks": "android", ".ipa": "ios"}
DESKTOP_EXT = {
    ".exe": "windows", ".dll": "windows", ".msi": "windows", ".sys": "windows",
    ".dmg": "macos", ".pkg": "macos", ".dylib": "macos",
    ".appimage": "linux", ".deb": "linux", ".rpm": "linux", ".so": "linux", ".snap": "linux",
    ".jar": "java", ".asar": "electron",
}
MAX_EXTRACT_BYTES = 2 * 1024**3   # 2 GB guard against zip bombs


def _magic(path: Path) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(8)
    except OSError:
        return b""


def _binary_platform(path: Path) -> str | None:
    m = _magic(path)
    if m[:2] == b"MZ":
        return "windows"
    if m[:4] == b"\x7fELF":
        return "linux"
    if m[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macos"
    return None


def is_git_url(raw: str) -> bool:
    if raw.startswith("git@") or raw.endswith(".git"):
        return True
    p = urlparse(raw)
    if p.scheme in ("http", "https") and p.hostname and p.hostname.lower() in GIT_HOSTS:
        parts = [x for x in p.path.split("/") if x]
        return len(parts) >= 2
    return False


def detect(raw: str, forced_kind: str | None = None) -> Target:
    raw = raw.strip()
    m = re.match(r"^(aws|gcp|azure|k8s)://([A-Za-z0-9._:@/-]{0,120}?)/?$", raw, re.I)
    if m or forced_kind == "cloud":
        if not m:
            raise ValueError("cloud targets look like aws://, aws://PROFILE, gcp://PROJECT_ID, azure://SUBSCRIPTION_ID or k8s://CONTEXT")
        return Target(raw=raw, kind="cloud", platform=m.group(1).lower(), meta={"account": m.group(2)})
    if re.match(r"^domain://", raw, re.I) or forced_kind == "domain":
        from .engines.builtin_surface import parse_target as parse_domain
        d = parse_domain(raw if raw.lower().startswith("domain://") else "domain://" + raw)
        return Target(raw=f"domain://{d}", kind="domain", host=d)
    if re.match(r"^(host|ssh)://", raw, re.I) or forced_kind == "host":
        from .engines.builtin_host import parse_target
        meta = parse_target(raw)
        return Target(raw=raw, kind="host", platform="linux", host=(meta.get("ssh") or {}).get("host"), meta=meta)
    if raw.startswith("docker://") or forced_kind == "container":
        image = raw.removeprefix("docker://")
        return Target(raw=raw, kind="container", meta={"image": image})

    if re.match(r"^https?://", raw, re.I) and not is_git_url(raw) and forced_kind in (None, "url"):
        p = urlparse(raw)
        if not p.hostname:
            raise ValueError(f"not a valid URL: {raw}")
        return Target(raw=raw, kind="url", url=raw, host=p.hostname.lower())

    if is_git_url(raw) and forced_kind in (None, "codebase"):
        return Target(raw=raw, kind="codebase", meta={"git_url": raw})

    looks_like_file = Path(raw).suffix.lower() in {*MOBILE_EXT, *DESKTOP_EXT, ".zip", ".py", ".js", ".txt", ".json"}
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(/.*)?$", raw, re.I) and not os.path.exists(raw) and not looks_like_file:
        # bare domain like example.com
        url = "https://" + raw
        return Target(raw=raw, kind="url", url=url, host=urlparse(url).hostname)

    path = Path(raw).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"target not found: {raw}")
    path = path.resolve()

    if path.is_dir():
        if path.suffix.lower() == ".app":
            if (path / "Info.plist").is_file() and not (path / "Contents").exists():      # iOS bundles are flat
                return Target(raw=raw, kind="mobile", path=str(path), platform="ios")
            return Target(raw=raw, kind="desktop", path=str(path), platform="macos")
        kind = forced_kind or "codebase"
        platform = "electron" if (path / "resources" / "app.asar").exists() else None
        return Target(raw=raw, kind=kind, path=str(path), platform=platform)

    ext = path.suffix.lower()
    if ext in MOBILE_EXT:
        return Target(raw=raw, kind="mobile", path=str(path), platform=MOBILE_EXT[ext])
    if ext in DESKTOP_EXT:
        return Target(raw=raw, kind="desktop", path=str(path), platform=DESKTOP_EXT[ext])
    if ext == ".zip" and forced_kind == "mobile":           # a zipped iOS Simulator build (Shop.app inside)
        with zipfile.ZipFile(path) as z:
            ios = any(re.match(r"^(Payload/)?[^/]+\.app/Info\.plist$", n) for n in z.namelist())
        return Target(raw=raw, kind="mobile", path=str(path), platform="ios" if ios else "android")
    if ext == ".zip" and forced_kind in (None, "codebase"):
        return Target(raw=raw, kind="codebase", path=str(path), meta={"archive": True})
    plat = _binary_platform(path)
    if plat:
        return Target(raw=raw, kind="desktop", path=str(path), platform=plat)
    # a single source file
    return Target(raw=raw, kind=forced_kind or "codebase", path=str(path))


def safe_extract(archive: str, dest: str) -> None:
    """Extract a zip without letting entries escape the folder or explode in size."""
    total = 0
    dest_root = Path(dest).resolve()
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            total += info.file_size
            if total > MAX_EXTRACT_BYTES:
                raise ValueError("archive is too large to extract safely")
            out = (dest_root / info.filename).resolve()
            if not str(out).startswith(str(dest_root) + os.sep) and out != dest_root:
                raise ValueError(f"unsafe path in archive: {info.filename}")
            if info.is_dir():
                out.mkdir(parents=True, exist_ok=True)
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)


def prepare(target: Target, workdir: str | None = None) -> Target:
    """Clone git repos and unpack archives into a temp folder. Never runs code from the target."""
    if target.kind == "codebase" and target.meta.get("git_url"):
        dest = tempfile.mkdtemp(prefix="secagent-repo-", dir=workdir)
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        # hooks never run on clone; disable submodule recursion and LFS smudge filters too
        cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=",
               "clone", "--depth", "1", "--no-recurse-submodules", target.meta["git_url"], dest]
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=600)
        if proc.returncode != 0:
            raise RuntimeError(f"git clone failed: {proc.stderr.strip()[:300]}")
        target.path = dest
        target.meta["temp"] = dest
    elif target.kind == "codebase" and target.meta.get("archive"):
        dest = tempfile.mkdtemp(prefix="secagent-src-", dir=workdir)
        safe_extract(target.path, dest)
        target.meta["archive_path"] = target.path
        target.path = dest
        target.meta["temp"] = dest
    return target


def cleanup(target: Target) -> None:
    tmp = target.meta.get("temp")
    if tmp and os.path.basename(tmp).startswith("secagent-"):
        shutil.rmtree(tmp, ignore_errors=True)
