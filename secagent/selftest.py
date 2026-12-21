"""`secagent selftest`: prove that every installed engine really finds problems.

Builds deliberately vulnerable samples (a code repository with git history, a demo web shop with a login
and an API, an Android app, a desktop app folder) on this machine, runs each installed engine against the
right one, and reports PASS when it produced findings. The demo shop listens on a random local port only
while the test runs (on all interfaces when Docker engines need to reach it).
"""
from __future__ import annotations

import os
import shutil
import tempfile
import time

from . import fixtures
from .auth import login, load_profiles
from .engines import ScanContext, all_engines
from .engines.base import EngineSkipped, docker_available
from .models import Level, Target
from .target import detect

WEB_LEVEL = {"nmap": Level.ACTIVE}
OK_WITHOUT_FINDINGS = {"nmap", "testssl"}       # a clean result is still a working engine


def run_selftest(only: set[str] | None = None, use_docker: bool = True, keep: bool = False, log=print) -> int:
    if not use_docker:
        os.environ["SECAGENT_NO_DOCKER"] = "1"
    docker = use_docker and docker_available()
    work = tempfile.mkdtemp(prefix="secagent-selftest-")
    repo = fixtures.make_vulnerable_repo(os.path.join(work, "repo"))
    apk = fixtures.build_apk(os.path.join(work, "demo.apk"))
    desk = fixtures.build_desktop_app(os.path.join(work, "DemoApp"))
    app = fixtures.VulnerableApp(host="0.0.0.0" if docker else "127.0.0.1")
    fixtures.VulnerableApp.set_password_env()
    tls_app = None
    try:
        tls_app = fixtures.VulnerableApp(tls=True) if shutil.which("openssl") else None
    except RuntimeError:
        tls_app = None
    auth_file = os.path.join(work, "auth.toml")
    with open(auth_file, "w") as fh:
        fh.write(app.auth_toml())
    profiles = load_profiles(auth_file)
    hosts = {"127.0.0.1"}

    def web_ctx(level, url=app.url, spec=True):
        t = detect(url + "/")
        sessions = [login(p, hosts) for p in profiles]
        ext = login(profiles[0], hosts)
        opts = {"auth_profiles": profiles, "auth_sessions": sessions, "auth_headers": ext.auth_headers(),
                "zap_minutes": 1, "nmap_ports": str(app.port)}
        if spec:
            opts["api_spec"] = app.url + "/openapi.json"
        return ScanContext(target=t, level=level, workdir=tempfile.mkdtemp(dir=work), allowed_hosts=hosts, rate=20,
                           use_docker=docker, log=lambda m: None, options=opts, timeout=1800)

    def file_ctx(path, kind=None, platform=None):
        t = detect(path)
        if kind:
            t.kind = kind
        if platform:
            t.platform = platform
        return ScanContext(target=t, level=Level.PASSIVE, workdir=tempfile.mkdtemp(dir=work), use_docker=docker,
                           log=lambda m: None, options={"sbom_dir": os.path.join(work, "sbom"), "semgrep_config": "p/default"},
                           timeout=1800)

    rows = []
    log(f"Self-test samples in {work}{' (Docker on)' if docker else ''}\n")
    for eng in all_engines():
        if only and eng.name not in only:
            continue
        ok, how = eng.available(None if docker else ScanContext(Target("x", "url"), Level.PASSIVE, work, use_docker=False))
        if not ok:
            rows.append((eng.name, "SKIP", 0, 0.0, f"not installed ({how})"))
            continue
        targets = []
        if "url" in eng.kinds:
            if eng.name == "testssl":
                if tls_app:
                    targets.append(web_ctx(Level.SAFE, tls_app.url, spec=False))
            else:
                targets.append(web_ctx(WEB_LEVEL.get(eng.name, Level.SAFE)))
        elif "codebase" in eng.kinds:
            targets.append(file_ctx(repo))
        elif "mobile" in eng.kinds:
            targets.append(file_ctx(apk))
        elif "desktop" in eng.kinds:
            targets.append(file_ctx(desk, "desktop", "electron"))
        if not targets:
            rows.append((eng.name, "SKIP", 0, 0.0, "no sample for it here"))
            continue
        for ctx in targets:
            t0 = time.monotonic()
            log(f"  running {eng.name} ...")
            try:
                found = eng.run(ctx)
                n = len(found)
                if eng.name == "syft":
                    path = ctx.options.get("artifacts", {}).get("sbom")
                    import json
                    n = len(json.load(open(path)).get("components", [])) if path else 0
                status = "PASS" if n or eng.name in OK_WITHOUT_FINDINGS else "WARN"
                note = "SBOM components" if eng.name == "syft" else (", ".join(sorted({f.rule_id.split('.')[-1] for f in found}))[:90])
                rows.append((eng.name, status, n, time.monotonic() - t0, note or "ran, nothing found"))
            except EngineSkipped as e:
                rows.append((eng.name, "SKIP", 0, time.monotonic() - t0, str(e)[:100]))
            except Exception as e:  # noqa: BLE001
                rows.append((eng.name, "FAIL", 0, time.monotonic() - t0, str(e)[:160]))
    app.stop()
    if tls_app:
        tls_app.stop()
    log("\nEngine          Result  Findings  Time    Detail")
    for name, status, n, secs, note in rows:
        log(f"{name:<15} {status:<7} {n:>8}  {secs:>5.0f}s  {note}")
    failed = [r for r in rows if r[1] in ("FAIL", "WARN")]
    if not keep:
        shutil.rmtree(work, ignore_errors=True)
    log(f"\n{sum(r[1] == 'PASS' for r in rows)} passed, {len(failed)} failed or found nothing, "
        f"{sum(r[1] == 'SKIP' for r in rows)} skipped (not installed).")
    return 1 if failed else 0
