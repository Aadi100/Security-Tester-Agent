"""The scan loop: detect target -> authorize -> plan -> run engines -> follow up -> triage -> report."""
from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import os
import re
from urllib.parse import urlparse
import subprocess
import tempfile
import time
from dataclasses import dataclass, field

from . import auth as auth_mod
from . import scope as scope_mod
from . import target as target_mod
from .brain import Brain, eligible
from .engines import EngineSkipped, ScanContext, all_engines
from .models import EngineRun, Finding, Level, ScanResult
from . import owasp
from .triage import apply_ignores, compare_baseline, merge, sort_key


@dataclass
class ScanOptions:
    level: Level = Level.PASSIVE
    profile: str = "standard"
    confirmed: bool = False
    scope_file: str | None = None
    ai: bool = False
    ai_effort: str = "medium"
    offline: bool = False
    use_docker: bool = True
    only: set[str] = field(default_factory=set)
    skip: set[str] = field(default_factory=set)
    rate: float = 4.0
    timeout: int = 900
    parallel: int = 3
    kind: str | None = None
    ignore_file: str | None = None
    baseline: str | None = None
    auth_file: str | None = None
    api_spec: str | None = None
    sbom_dir: str | None = None
    verify_secrets: bool = False
    engine_options: dict = field(default_factory=dict)


def hide_secrets(findings: list[Finding], secrets: set[str]) -> None:
    """Session cookies, tokens and passwords must never reach a report, even if an engine echoes them."""
    ordered = sorted(secrets, key=len, reverse=True)
    for f in findings:
        for attr in ("evidence", "description", "location", "title"):
            val = getattr(f, attr) or ""
            for sec in ordered:
                if sec in val:
                    val = val.replace(sec, "[session secret]")
            setattr(f, attr, val)


def run_scan(raw_target: str, opts: ScanOptions, log=print, engines=None, brain: Brain | None = None) -> ScanResult:
    started = dt.datetime.now(dt.timezone.utc)
    notes: list[str] = []
    target = target_mod.detect(raw_target, opts.kind)
    level = opts.level

    # ---------- authorization gate (web targets) ----------
    allowed_hosts: set[str] = set()
    scope = []
    if target.kind == "url":
        scope = scope_mod.load_scope(scope_mod.find_scope_file(opts.scope_file))
        decision = scope_mod.authorize(target.host, level, scope, opts.confirmed)
        level = decision.level
        allowed_hosts = {target.host}
        for e in scope:   # hosts the operator listed may be followed on redirects
            if not e.host.startswith("*.") and level > Level.PASSIVE:
                allowed_hosts.add(e.host)
        log(f"Authorization: {level.name.lower()} — " + "; ".join(decision.reasons))
    elif target.kind == "cloud":
        if not opts.confirmed:
            raise scope_mod.AuthorizationError(
                "cloud checks read your account's settings with the credentials on this machine; confirm it's your account "
                "(or you're authorized to audit it) with --i-own-this")
        notes.append("Cloud checks only read settings (list and describe calls); nothing in the account was changed.")
    elif target.kind == "host":
        if not opts.confirmed:
            raise scope_mod.AuthorizationError(
                "the server self-check reads a server's settings (this machine, or another one over SSH); confirm it's your "
                "server (or you're authorized to audit it) with --i-own-this")
    elif target.kind == "domain":
        if not opts.confirmed:
            raise scope_mod.AuthorizationError(
                "the attack surface check looks up every name under a domain and knocks once on a few ports of each; "
                "confirm the domain is yours (or you're authorized to test it) with --i-own-this")
        notes.append("Attack surface: only names under the domain you gave were touched; ports got a plain connect, nothing was sent.")
    elif level > Level.PASSIVE:
        notes.append("Levels only change web scans; local files are always analyzed statically.")

    attack_paths: list[dict] = []
    secrets_to_hide: set[str] = set()
    opt = dict(opts.engine_options)
    opt.update({"verify_secrets": opts.verify_secrets, "profile": opts.profile})
    if opts.sbom_dir:
        opt["sbom_dir"] = opts.sbom_dir
    if target.kind == "url":
        profiles = auth_mod.load_profiles(opts.auth_file)
        if profiles:
            if level < Level.SAFE:
                raise scope_mod.AuthorizationError(
                    "logged-in scans sign in and crawl as a user, so they need --level safe (or active), "
                    "the host in your scope file, and --i-own-this")
            for host in sorted({p.host for p in profiles}):
                scope_mod.authorize(host, level, scope, opts.confirmed)
                allowed_hosts.add(host)
            log(f"Logging in as {', '.join(p.name for p in profiles)} ...")
            sessions = [auth_mod.login(p, allowed_hosts, opts.rate) for p in profiles]
            # a separate session for ZAP/Nuclei, so a crawler that hits 'logout' can't end the one our checks use
            ext = auth_mod.login(profiles[0], allowed_hosts, opts.rate)
            opt.update(auth_profiles=profiles, auth_sessions=sessions, auth_headers=ext.auth_headers(),
                       auth_ext_session=ext, auth_ext_profile=profiles[0],
                       auth_exclude=sorted({x for p in profiles for x in (p.exclude or [])}))
            for sess in sessions + [ext]:
                secrets_to_hide.update(v for v in sess.http.cookies.values() if len(v) >= 6)
                secrets_to_hide.update(v.split()[-1] for v in sess.http.headers.values() if len(v) >= 8)
            for p in profiles:
                for env_name in (p.password_env, p.token_env):
                    if env_name and os.environ.get(env_name):
                        secrets_to_hide.add(os.environ[env_name])
            notes.append(f"Logged-in scan as: {', '.join(p.name for p in profiles)}.")
        if opts.api_spec:
            spec_host = urlparse(opts.api_spec).hostname if re.match(r"^https?://", opts.api_spec) else None
            if spec_host and spec_host.lower() not in allowed_hosts:
                scope_mod.authorize(spec_host.lower(), max(level, Level.SAFE), scope, opts.confirmed)
                allowed_hosts.add(spec_host.lower())
            opt["api_spec"] = opts.api_spec
    elif opts.api_spec or (opts.auth_file and os.path.exists(opts.auth_file) and os.path.getsize(opts.auth_file) > 0):
        notes.append("--auth and --api-spec apply to web targets only; ignored.")

    if target.kind in ("codebase",) and (target.meta.get("git_url") or target.meta.get("archive")):
        log(f"Preparing {target.raw} ...")
    target = target_mod.prepare(target)
    workdir = tempfile.mkdtemp(prefix="secagent-work-")
    ctx = ScanContext(target=target, level=level, workdir=workdir, offline=opts.offline, timeout=opts.timeout,
                      rate=opts.rate, allowed_hosts=allowed_hosts, use_docker=opts.use_docker, log=log,
                      options=opt)

    engines = engines if engines is not None else all_engines()
    brain = brain or Brain(use_ai=opts.ai, effort=opts.ai_effort, log=log)
    if opts.ai and not brain.ai:
        notes.append(f"AI triage was requested but is off: {brain.ai_error}")
    cands = eligible(engines, target, level, ctx)
    for e, ok, how in cands:
        if getattr(e, "opt_in", False) and not e.requested(ctx):
            continue
        if not ok and (not opts.only or e.name in opts.only) and e.name not in opts.skip:
            notes.append(f"{e.name} not available ({how}); install it for deeper coverage.")
        w = e.bad_version_warning() if ok and not e.builtin else None
        if w:
            notes.append(f"WARNING {e.name}: {w}")
    plan = brain.plan(target, level, cands, opts.profile, opts.only or None, opts.skip)
    log(f"Plan ({plan.source}): " + ", ".join(plan.engines))

    by = {e.name: e for e, _, _ in cands}
    runs: list[EngineRun] = []
    findings: list[Finding] = []

    def run_one(name: str) -> tuple[EngineRun, list[Finding]]:
        eng = by[name]
        t0 = time.monotonic()
        try:
            res = eng.run(ctx)
            return EngineRun(name, "ok", time.monotonic() - t0, len(res), version=eng.version() if not eng.builtin else None), res
        except EngineSkipped as e:
            return EngineRun(name, "skipped", time.monotonic() - t0, 0, str(e)), []
        except subprocess.TimeoutExpired:
            return EngineRun(name, "timeout", time.monotonic() - t0, 0, f"stopped after {opts.timeout}s"), []
        except Exception as e:  # noqa: BLE001  one engine failing must not sink the scan
            return EngineRun(name, "error", time.monotonic() - t0, 0, str(e)[:300]), []

    def run_batch(names: list[str]) -> None:
        with cf.ThreadPoolExecutor(max_workers=max(1, opts.parallel)) as pool:
            for run, res in pool.map(run_one, names):
                runs.append(run)
                findings.extend(res)
                log(f"  {run.engine}: {run.status}, {run.findings} finding(s) in {run.seconds:.1f}s" + (f" — {run.message}" if run.message else ""))

    try:
        log(f"Scanning {target.describe()} at level '{level.name.lower()}' ...")
        run_batch(plan.engines)
        # ---------- agentic follow-up pass ----------
        follow = brain.followups(target, findings, {r.engine for r in runs}, cands)
        follow = {k: v for k, v in follow.items() if k in by and k not in opts.skip}
        if follow:
            log("Follow-up: " + "; ".join(f"{k} ({v})" for k, v in follow.items()))
            for k, v in follow.items():
                plan.engines.append(k)
                plan.reasons[k] = "follow-up: " + v
            run_batch(list(follow))

        if secrets_to_hide:
            hide_secrets(findings, secrets_to_hide)
        merged = merge(findings)
        owasp.normalize(merged, target.kind)
        root = target.path if target.kind == "codebase" else None
        merged, n_ignored = apply_ignores(merged, root, opts.ignore_file)
        if n_ignored:
            notes.append(f"{n_ignored} finding(s) suppressed by .secagentignore or inline secagent:ignore markers.")
        if opts.baseline:
            new_only, fixed = compare_baseline(merged, opts.baseline)
            notes.append(f"Compared with baseline: {len(new_only)} new, {fixed} fixed since then.")
        from . import risk as risk_mod
        attack_paths, risk_notes = risk_mod.rank(merged, target.kind, opts.offline)
        notes.extend(risk_notes)
        merged.sort(key=sort_key)
        if brain.ai:
            log(f"AI triage of {min(len(merged), 60)} finding(s) ...")
            brain.triage(merged, root, plan.focus)
            merged.sort(key=sort_key)
        if brain.ai_error and opts.ai:
            notes.append(brain.ai_error)
    finally:
        target_mod.cleanup(target)
        import shutil
        shutil.rmtree(workdir, ignore_errors=True)

    # Engines the user picked by name must work: no quiet substitute, no grade if one of them failed.
    required_failures = []
    for name in sorted(opts.only):
        ran = [r for r in runs if r.engine == name]
        if ran and ran[-1].status == "ok":
            continue
        if ran:
            why = ran[-1].message or ran[-1].status
        elif name in by:
            why = next((how for e, ok, how in cands if e.name == name and not ok), "it did not run")
        else:
            why = "it does not apply to this target"
        required_failures.append(f"{name} ({why})")

    notes.extend(n for n in ctx.options.get("engine_notes", []) if n not in notes)
    if ctx.options.get("artifacts", {}).get("sbom"):
        notes.append(f"Software bill of materials (CycloneDX): {ctx.options['artifacts']['sbom']}")
    result = ScanResult(target=target, level=level, findings=merged, runs=runs, plan=plan.to_list(),
                        started=started.isoformat(timespec="seconds"),
                        finished=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                        ai_used=brain.ai, notes=notes, chains=attack_paths,
                        required_failures=required_failures)
    if result.incomplete:
        result.notes.insert(0, f"Could not scan: {result.incomplete}")
    result.summary = brain.summary(target, merged, result.score(), result.grade())
    if result.incomplete:
        result.summary = f"Could not scan {target.describe()}: {result.incomplete}"
    return result
