"""Command line interface.

    secagent scan <target>            scan a URL, repo, folder, APK/IPA, desktop app or docker://image
    secagent plan <target>            show what would run, without scanning
    secagent engines                  list engines and whether they're installed
    secagent scope init|show          create or show the scope file
    secagent verify init|check <host> prove you own a domain (needed for --level active)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile

from . import __version__
from . import scope as scope_mod
from .auth import AuthError
from .models import Level, Severity

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_UNAUTHORIZED = 0, 1, 2, 3
COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}

BANNER = "secagent {v} - use only on systems you own or are authorized to test"


def _c(s: str, sev: str, on: bool) -> str:
    return f"{COLORS.get(sev, '')}{s}\033[0m" if on else s


def _csv(v: str | None) -> set[str]:
    return {x.strip() for x in (v or "").split(",") if x.strip()}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secagent", description="AI-orchestrated security scanner (authorized use only).")
    p.add_argument("--version", action="version", version=f"secagent {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def scan_args(sp):
        sp.add_argument("target", help="URL, git URL, folder, file, .apk/.ipa, .exe/.app/.dmg, docker://image, aws:// gcp:// azure:// k8s://, host://local or ssh://user@server")
        sp.add_argument("--level", default="passive", choices=["passive", "safe", "active"],
                        help="passive (default): read-only; safe: non-destructive probes (scope file); active: DAST (scope + ownership proof)")
        sp.add_argument("--i-own-this", "--authorized", dest="confirmed", action="store_true",
                        help="confirm you own or are authorized to test the target (required above passive)")
        sp.add_argument("--scope", help="path to scope file (default ./secagent-scope.toml or ~/.secagent/scope.toml)")
        sp.add_argument("--profile", default="standard", choices=["quick", "standard", "deep"])
        sp.add_argument("--type", dest="kind", choices=["url", "codebase", "desktop", "mobile", "container"], help="override target detection")
        sp.add_argument("--ai", action="store_true", help="use DeepSeek to plan and triage (sends redacted findings and code excerpts to the DeepSeek API)")
        sp.add_argument("--ai-effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
        sp.add_argument("--offline", action="store_true", help="no internet lookups (OSV, rule registries)")
        sp.add_argument("--no-docker", action="store_true", help="never use Docker images; only local binaries and built-ins")
        sp.add_argument("--only", help="comma-separated engines to run")
        sp.add_argument("--skip", help="comma-separated engines to skip")
        sp.add_argument("--rate", type=float, default=4.0, help="max requests/second for web engines (default 4)")
        sp.add_argument("--timeout", type=int, default=900, help="per-engine timeout in seconds")
        sp.add_argument("--parallel", type=int, default=3)
        sp.add_argument("--semgrep-config", default="p/default", help="Semgrep/Opengrep rules (registry id or local path)")
        sp.add_argument("--zap-minutes", type=int, default=2, help="ZAP spider minutes")
        sp.add_argument("--zap-active-minutes", type=int, default=30,
                        help="time limit for ZAP's active (attack) scan at level 'active' (default 30)")
        sp.add_argument("--auth", dest="auth_file", help="auth profiles for logged-in scans (default ./secagent-auth.toml if present)")
        sp.add_argument("--api-spec", help="OpenAPI/Swagger spec (file or URL) to test an API")
        sp.add_argument("--graphql", help="GraphQL endpoint URL (default: look for /graphql and other common paths)")
        sp.add_argument("--max-pages", type=int, default=40, help="pages the logged-in crawler may visit per user")
        sp.add_argument("--android-device", metavar="SERIAL",
                        help="run an Android app on this emulator (adb serial, or 'auto') and test what it does while running")
        sp.add_argument("--android-mobsf", action="store_true",
                        help="run the Android dynamic test on a MobSF server with an emulator attached (MOBSF_URL + MOBSF_API_KEY)")
        sp.add_argument("--android-wait", type=int, default=30, help="seconds to keep the app running during the dynamic test")
        sp.add_argument("--android-allow-device", action="store_true",
                        help="allow the dynamic test on a real phone (it installs the app and grants its permissions)")
        sp.add_argument("--android-keep-app", action="store_true", help="leave the app installed after the dynamic test")
        sp.add_argument("--ios-simulator", metavar="UDID",
                        help="run an iOS simulator build in this simulator (UDID, or 'auto' for the booted one); needs a Mac with Xcode")
        sp.add_argument("--ios-wait", type=int, default=30, help="seconds to keep the iOS app running")
        sp.add_argument("--ios-keep-app", action="store_true", help="leave the app installed in the simulator")
        sp.add_argument("--windows-run", choices=("sandbox", "host"),
                        help="run a Windows .exe/.msi and watch it: 'sandbox' uses Windows Sandbox (recommended), 'host' this PC")
        sp.add_argument("--windows-wait", type=int, default=30, help="seconds to keep the Windows app running")
        sp.add_argument("--windows-install", action="store_true", help="treat the .exe as an installer (Windows Sandbox only)")
        sp.add_argument("--windows-no-network", action="store_true", help="turn networking off inside Windows Sandbox")
        sp.add_argument("--windows-allow-host", action="store_true",
                        help="allow --windows-run host: the app runs on this computer under your account (trusted apps only)")
        sp.add_argument("--ssh-key", help="server self-check over SSH: private key file to use (default: your SSH setup)")
        sp.add_argument("--log-days", type=int, default=7, help="server self-check: how many days of SSH and web logs to check for attacks (default 7)")
        sp.add_argument("--cloud-region", help="cloud targets: region to check (default: the CLI's configured region)")
        sp.add_argument("--cloud-services", help="cloud targets: Prowler services to check, comma-separated (e.g. s3,iam,ec2); default all")
        sp.add_argument("--verify-secrets", action="store_true",
                        help="let TruffleHog check found secrets with their providers (sends each secret to that provider)")

    s = sub.add_parser("scan", help="run a scan")
    scan_args(s)
    s.add_argument("--out", default="secagent-report", help="report folder")
    s.add_argument("--format", default="json,sarif,html,md")
    s.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "info", "never"],
                   help="exit 1 if a finding at or above this severity remains (for CI)")
    s.add_argument("--ignore-file", help="extra ignore file (fingerprints, rule ids, path:glob)")
    s.add_argument("--baseline", help="previous report.json; marks new findings and counts fixed ones")
    s.add_argument("--quiet", action="store_true")
    s.add_argument("--sbom", action="store_true", help="also write a CycloneDX SBOM (needs Syft) into the report folder")

    pr = sub.add_parser("pr", help="scan a pull request: report only the issues it adds (git folder; works in GitHub Actions)")
    scan_args(pr)
    pr.add_argument("--base", help="base branch or commit (default: from the GitHub event, else origin/main)")
    pr.add_argument("--head", help="PR commit (default: from the GitHub event, else HEAD)")
    pr.add_argument("--out", default="secagent-pr", help="report folder")
    pr.add_argument("--min-severity", default="high", choices=["critical", "high", "medium", "low", "info"],
                    help="lowest severity shown in the PR comment (default high)")
    pr.add_argument("--fail-on-new", default="high", choices=["critical", "high", "medium", "low", "info", "never"],
                    help="exit 1 (and set a failing status) if the PR adds an issue at least this severe")
    pr.add_argument("--github", action="store_true", help="post the result on the PR (needs GITHUB_TOKEN)")
    pr.add_argument("--repo", help="owner/name (default: from the GitHub event)")
    pr.add_argument("--pr", type=int, dest="number", help="PR number (default: from the GitHub event)")
    pr.add_argument("--no-comment", action="store_true", help="don't post or update the summary comment")
    pr.add_argument("--no-inline", action="store_true", help="don't add inline notes on changed lines")
    pr.add_argument("--no-status", action="store_true", help="don't set the secagent commit status")
    pr.add_argument("--link", help="https link to the full report, shown in the comment")

    fx = sub.add_parser("fix", help="write checked fixes for findings onto a new git branch (optionally a draft PR)")
    scan_args(fx)
    fx.add_argument("--report", help="use findings from this report.json instead of scanning again")
    fx.add_argument("--out", default="secagent-fixes", help="folder for fixes.json and fixes.patch")
    fx.add_argument("--max", type=int, default=25, dest="max_fixes", help="most fixes to make (default 25)")
    fx.add_argument("--min-severity", default="low", choices=["critical", "high", "medium", "low", "info"])
    fx.add_argument("--branch", help="branch name (default secagent/fixes-<time>)")
    fx.add_argument("--base", default="HEAD", help="commit the branch starts from (default HEAD)")
    fx.add_argument("--dry-run", action="store_true", help="only write fixes.patch; make no branch")
    fx.add_argument("--open-pr", action="store_true", help="push the branch to GitHub and open a draft PR (needs --repo and GITHUB_TOKEN)")
    fx.add_argument("--repo", help="owner/name on GitHub, for --open-pr")
    fx.add_argument("--pr-base", help="branch the PR targets (default: the repository's default branch)")

    pl = sub.add_parser("plan", help="show the plan without scanning")
    scan_args(pl)

    en = sub.add_parser("engines", help="list engines")
    en.add_argument("--check-updates", action="store_true", help="look up newer Docker image tags (prints only; changes nothing)")

    sc = sub.add_parser("scope", help="scope file helpers")
    sc.add_argument("action", choices=["init", "show", "add"])
    sc.add_argument("host", nargs="?", help="with add: the host you own or may test, e.g. shop.example.com")
    sc.add_argument("--path", default="secagent-scope.toml")
    sc.add_argument("--level", default="safe", choices=["safe", "active"], help="with add: highest level allowed")
    sc.add_argument("--expires", help="with add: last day of permission, YYYY-MM-DD")
    sc.add_argument("--note", default="", help="with add: who approved it")
    sc.add_argument("--yes", action="store_true", help="with add: confirm ownership/permission without the question")

    au = sub.add_parser("auth", help="logged-in scan helpers")
    au.add_argument("action", choices=["init", "test"])
    au.add_argument("--path", default="secagent-auth.toml")
    au.add_argument("--scope", help="scope file")

    st = sub.add_parser("setup", help="install the scanning engines (checksum-verified)")
    st.add_argument("--mode", choices=["auto", "native", "docker"], default="auto",
                    help="native: download release binaries + pip packages; docker: pull pinned images; auto: both where possible")
    st.add_argument("--only", help="comma-separated engines to install")
    st.add_argument("--dry-run", action="store_true", help="show what would be installed")

    sf = sub.add_parser("selftest", help="run every installed engine against built-in vulnerable samples")
    sf.add_argument("--only", help="comma-separated engines")
    sf.add_argument("--no-docker", action="store_true")
    sf.add_argument("--keep", action="store_true", help="keep the sample files")

    sv = sub.add_parser("serve", help="run the web app (dashboard + API)")
    sv.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this machine only)")
    sv.add_argument("--port", type=int, default=8088)
    sv.add_argument("--scan-workers", type=int, default=2, help="scans that may run at the same time")
    sv.add_argument("--data-dir", help="where scans and the database live (default ~/.secagent/web)")
    sv.add_argument("--secure-cookie", action="store_true", help="mark the login cookie Secure (use when served over HTTPS)")

    df = sub.add_parser("diff", help="compare two report.json files: what is new, what was fixed")
    df.add_argument("old", help="earlier report.json")
    df.add_argument("new", help="later report.json")
    df.add_argument("--fail-on-new", choices=["critical", "high", "medium", "low", "info", "none"], default="none",
                    help="exit 1 if a new finding is at least this severe (for cron or CI)")
    df.add_argument("--json", action="store_true", help="print the comparison as JSON")
    df.add_argument("--webhook-env", help="also post new findings to the webhook URL held in this environment variable")
    df.add_argument("--min-severity", default="high", choices=["critical", "high", "medium", "low", "info"],
                    help="lowest severity that goes into the webhook alert (default high)")

    tk = sub.add_parser("tickets", help="turn a report's findings into GitHub issues or Jira tickets (one per finding, no duplicates)")
    tk.add_argument("report", help="report.json from a scan")
    tk.add_argument("--github", metavar="OWNER/REPO", help="create GitHub issues here (token in SECAGENT_GITHUB_TOKEN or --token-env)")
    tk.add_argument("--jira", metavar="URL", help="Jira site, like https://yourteam.atlassian.net (with --project)")
    tk.add_argument("--project", help="Jira project key, like SEC")
    tk.add_argument("--issue-type", default="Bug", help="Jira issue type (default Bug)")
    tk.add_argument("--token-env", help="environment variable with the token (default SECAGENT_GITHUB_TOKEN or SECAGENT_JIRA_TOKEN)")
    tk.add_argument("--email-env", default="SECAGENT_JIRA_EMAIL", help="Jira Cloud: variable with the account email (empty for a Data Center token)")
    tk.add_argument("--min-severity", default="high", choices=["critical", "high", "medium", "low", "info"])
    tk.add_argument("--link", help="a link to put in each ticket, like the CI run")
    tk.add_argument("--dry-run", action="store_true", help="list what would be created")

    v = sub.add_parser("verify", help="prove ownership of a domain")
    v.add_argument("action", choices=["init", "check"])
    v.add_argument("host")
    return p


def _opts(a, level: Level):
    from .agent import ScanOptions
    return ScanOptions(level=level, profile=a.profile, confirmed=a.confirmed, scope_file=a.scope, ai=a.ai, ai_effort=a.ai_effort,
                       offline=a.offline, use_docker=not a.no_docker, only=_csv(a.only), skip=_csv(a.skip), rate=min(max(a.rate, 0.2), 50),
                       timeout=a.timeout, parallel=a.parallel, kind=a.kind,
                       ignore_file=getattr(a, "ignore_file", None), baseline=getattr(a, "baseline", None),
                       auth_file=a.auth_file, api_spec=a.api_spec, verify_secrets=a.verify_secrets,
                       sbom_dir=(a.out if getattr(a, "sbom", False) else None),
                       engine_options={"semgrep_config": a.semgrep_config, "zap_minutes": a.zap_minutes, "zap_active_minutes": a.zap_active_minutes,
                                       "auth_max_pages": a.max_pages, "android_device": a.android_device,
                                       "android_mobsf": a.android_mobsf, "android_wait": a.android_wait,
                                       "android_allow_device": a.android_allow_device, "android_keep_app": a.android_keep_app,
                                       "cloud_region": a.cloud_region, "cloud_services": _csv(a.cloud_services),
                                       "graphql_url": a.graphql, "ios_simulator": a.ios_simulator, "ios_wait": a.ios_wait,
                                       "ios_keep_app": a.ios_keep_app, "windows_run": a.windows_run, "windows_wait": a.windows_wait,
                                       "windows_install": a.windows_install, "windows_no_network": a.windows_no_network,
                                       "windows_allow_host": a.windows_allow_host, "ssh_key": a.ssh_key, "log_days": a.log_days})


def cmd_scan(a) -> int:
    from .agent import run_scan
    from .report.writers import write_all
    tty = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    log = (lambda *_: None) if a.quiet else (lambda m: print(m, file=sys.stderr))
    log(BANNER.format(v=__version__))
    try:
        res = run_scan(a.target, _opts(a, Level.parse(a.level)), log=log)
    except scope_mod.AuthorizationError as e:
        print(f"Not authorized: {e}", file=sys.stderr)
        return EXIT_UNAUTHORIZED
    except AuthError as e:
        print(f"Login failed: {e}", file=sys.stderr)
        return EXIT_ERROR
    except (FileNotFoundError, ValueError, RuntimeError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return EXIT_ERROR
    paths = write_all(res, a.out, tuple(_csv(a.format)))
    c = res.counts()
    print()
    if res.incomplete:
        print(res.summary)
        print("Reports: " + ", ".join(paths.values()))
        return EXIT_ERROR
    print(f"Grade {res.grade()}  ({res.score()}/100)   " + "  ".join(_c(f"{c[k]} {k}", k, tty) for k in c))
    print(res.summary)
    for f in res.findings[:15]:
        tag = " (likely false positive)" if f.verdict == "likely_false_positive" else ""
        print(f"  {_c(f.severity.label.upper().ljust(8), f.severity.label, tty)} {f.title}{tag}\n           {f.location}")
    if len(res.findings) > 15:
        print(f"  ... {len(res.findings) - 15} more in the report")
    for n in res.notes:
        print(f"note: {n}")
    print("Reports: " + ", ".join(paths.values()))
    if res.target.kind == "url" and res.level == Level.PASSIVE:
        print(f"\nThat was a passive check: it only read what any visitor can see. If you own {res.target.host} or have written\n"
              f"permission to test it, a deeper scan looks for exposed files, crawls the site and can test logins:\n"
              f"  secagent scope add {res.target.host}      # records your permission\n"
              f"  secagent scan {res.target.url} --level safe --i-own-this")
    if a.fail_on == "never":
        return EXIT_OK
    bar = Severity.parse(a.fail_on)
    blocking = [f for f in res.findings if f.severity >= bar and f.verdict != "likely_false_positive"
                and (not a.baseline or "new" in f.tags)]   # with a baseline, only new findings fail the build
    return EXIT_FINDINGS if blocking else EXIT_OK


def cmd_plan(a) -> int:
    from .brain import Brain, eligible
    from .engines import ScanContext, all_engines
    from .target import detect
    t = detect(a.target, a.kind)
    level = Level.parse(a.level)
    if t.kind == "url":
        try:
            level = scope_mod.authorize(t.host, level, scope_mod.load_scope(scope_mod.find_scope_file(a.scope)), a.confirmed).level
        except scope_mod.AuthorizationError as e:
            print(f"Not authorized at '{a.level}': {e}\nShowing the passive plan instead.\n")
            level = Level.PASSIVE
    ctx = ScanContext(target=t, level=level, workdir=tempfile.gettempdir(), use_docker=not a.no_docker, offline=a.offline)
    cands = eligible(all_engines(), t, level, ctx)
    plan = Brain(use_ai=a.ai, effort=a.ai_effort).plan(t, level, cands, a.profile, _csv(a.only) or None, _csv(a.skip))
    print(f"Target: {t.describe()}\nLevel: {level.name.lower()}   Profile: {a.profile}   Planner: {plan.source}\n")
    for e, ok, how in cands:
        mark = "RUN " if e.name in plan.engines else ("skip" if ok else "n/a ")
        print(f"  [{mark}] {e.name:<14} {how}")
    if plan.focus:
        print("\nFocus: " + "; ".join(plan.focus))
    return EXIT_OK


def cmd_engines(a) -> int:
    from .engines import all_engines
    from .versions import DOCKER_IMAGES
    for e in all_engines():
        ok, how = e.available()
        warn = e.bad_version_warning() if ok and not e.builtin else None
        print(f"{'OK ' if ok else '-- '} {e.name:<14} {', '.join(e.kinds):<28} min level {e.min_level.name.lower():<8} {how}")
        if warn:
            print(f"     WARNING: {warn}")
    if a.check_updates:
        import urllib.request
        print("\nPinned image -> newest tags on Docker Hub (review release notes before updating versions.py):")
        for key, img in DOCKER_IMAGES.items():
            try:
                url = f"https://hub.docker.com/v2/repositories/{img['image']}/tags?page_size=5&ordering=last_updated"
                with urllib.request.urlopen(url, timeout=15) as r:
                    tags = [t["name"] for t in json.loads(r.read())["results"] if not t["name"].startswith("sha256")]
                print(f"  {key:<9} pinned {img['tag']:<10} recent: {', '.join(tags[:4])}")
            except Exception as ex:  # noqa: BLE001
                print(f"  {key:<9} pinned {img['tag']:<10} (lookup failed: {ex})")
    return EXIT_OK


def cmd_scope(a) -> int:
    if a.action == "init":
        if os.path.exists(a.path):
            print(f"{a.path} already exists")
            return EXIT_ERROR
        with open(a.path, "w") as fh:
            fh.write(scope_mod.SCOPE_TEMPLATE)
        print(f"Wrote {a.path}. List only hosts you own or have written permission to test.")
        return EXIT_OK
    if a.action == "add":
        return _scope_add(a)
    path = scope_mod.find_scope_file()
    if not path:
        print("No scope file found. Run: secagent scope init")
        return EXIT_ERROR
    for e in scope_mod.load_scope(path):
        state = "expired" if e.expired() else "active"
        ver = "verified" if scope_mod.is_verified(e.host) else "not verified"
        print(f"{e.host:<30} max {e.max_level.name.lower():<8} {state:<8} {ver:<13} {e.note}")
    return EXIT_OK


def _scope_add(a) -> int:
    import datetime as _dt
    import re as _re
    from urllib.parse import urlparse
    raw = (a.host or "").strip()
    host = (urlparse(raw if "://" in raw else "https://" + raw).hostname or "").lower()
    if not host or not _re.match(r"^(\*\.)?[a-z0-9.-]+$|^[0-9a-f:.]+$", host) or (host.startswith("*.") and "." not in host[2:]):
        print("Give one host, like shop.example.com or *.example.com")
        return EXIT_ERROR
    if a.expires:
        try:
            _dt.date.fromisoformat(a.expires)
        except ValueError:
            print("--expires must look like 2027-03-31")
            return EXIT_ERROR
    if not a.yes:
        if not sys.stdin.isatty():
            print("Add --yes to confirm you own this host or have written permission to test it.")
            return EXIT_UNAUTHORIZED
        ans = input(f"Do you own {host}, or have written permission to test it? [y/N] ").strip().lower()
        if ans not in ("y", "yes"):
            print("Not added.")
            return EXIT_UNAUTHORIZED
    existing = scope_mod.load_scope(scope_mod.Path(a.path)) if os.path.exists(a.path) else []
    if any(e.host.lower() == host for e in existing):
        print(f"{host} is already in {a.path}")
        return EXIT_OK
    note = a.note or f"added with `secagent scope add` on {_dt.date.today()}"
    entry = f'\n[[target]]\nhost = {json.dumps(host)}\nmax_level = {json.dumps(a.level)}\nnote = {json.dumps(note)}\n'
    if a.expires:
        entry += f"expires = {json.dumps(a.expires)}\n"
    new_file = not os.path.exists(a.path)
    with open(a.path, "a", encoding="utf-8") as fh:
        if new_file:
            fh.write("# secagent scope file. Only list systems you own or have written permission to test.\n")
        fh.write(entry)
    print(f"Added {host} (up to {a.level}) to {a.path}.")
    if a.level == "active" and not scope_mod.is_private_host(host):
        print(f"Active scans also need ownership proof: secagent verify init {host}")
    return EXIT_OK


def cmd_verify(a) -> int:
    host = a.host.lower().strip().removeprefix("https://").removeprefix("http://").split("/")[0]
    if a.action == "init":
        print(scope_mod.verification_instructions(host))
        return EXIT_OK
    ok, how = scope_mod.check_ownership(host)
    if ok:
        scope_mod.record_verified(host, how)
        print(f"Verified {host} via {how}. Valid for {scope_mod.VERIFY_VALID_DAYS} days.")
        return EXIT_OK
    print(f"Not verified: {how}.\n\n" + scope_mod.verification_instructions(host))
    return EXIT_UNAUTHORIZED


def cmd_auth(a) -> int:
    from . import auth as auth_mod
    if a.action == "init":
        if os.path.exists(a.path):
            print(f"{a.path} already exists")
            return EXIT_ERROR
        with open(a.path, "w") as fh:
            fh.write(auth_mod.AUTH_TEMPLATE)
        print(f"Wrote {a.path}. Put passwords in the environment variables it names, never in the file.")
        return EXIT_OK
    try:
        profiles = auth_mod.load_profiles(a.path if os.path.exists(a.path) else None)
        if not profiles:
            print("No auth profiles found. Run: secagent auth init")
            return EXIT_ERROR
        scope = scope_mod.load_scope(scope_mod.find_scope_file(a.scope))
        code = EXIT_OK
        for p in profiles:
            try:
                scope_mod.authorize(p.host, Level.SAFE, scope, True)
                s = auth_mod.login(p, {p.host})
                kind = "token" if s.token else f"{len(s.http.cookies)} cookie(s)"
                print(f"OK   {p.name}: logged in on {p.host} ({kind})")
            except (AuthError, scope_mod.AuthorizationError) as e:
                print(f"FAIL {p.name}: {e}")
                code = EXIT_ERROR
        return code
    except AuthError as e:
        print(f"Error: {e}")
        return EXIT_ERROR


def cmd_serve(a) -> int:
    try:
        import uvicorn
        from .web.app import create_app
    except ImportError:
        print("The web app needs: pip install 'secagent[web]'   (fastapi, uvicorn, python-multipart)")
        return EXIT_ERROR
    if a.host not in ("127.0.0.1", "localhost", "::1"):
        print("Note: listening beyond this machine. Put secagent behind HTTPS (Caddy or nginx) and use --secure-cookie.")
    app = create_app(a.data_dir, a.scan_workers, a.secure_cookie)
    print(f"secagent web app on http://{a.host}:{a.port}")
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning", proxy_headers=True)
    return EXIT_OK


def cmd_pr(a) -> int:
    from . import github as gh_mod
    from .prscan import PrScanError, comment_body, scan_pr
    from .report.writers import write_all
    event = {}
    if os.environ.get("GITHUB_EVENT_PATH") and os.path.exists(os.environ["GITHUB_EVENT_PATH"]):
        with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
            event = json.load(fh)
    pull = event.get("pull_request") or {}
    base = a.base or (pull.get("base") or {}).get("sha") or "origin/main"
    head = a.head or (pull.get("head") or {}).get("sha") or "HEAD"
    repo = a.repo or (event.get("repository") or {}).get("full_name")
    number = a.number or pull.get("number")
    if not os.path.isdir(os.path.join(a.target, ".git")) and not os.path.isfile(os.path.join(a.target, ".git")):
        print(f"{a.target} is not a git checkout. In GitHub Actions use actions/checkout with fetch-depth: 0.")
        return EXIT_ERROR
    try:
        r = scan_pr(a.target, base, head, _opts(a, Level.PASSIVE), log=print)
    except PrScanError as e:
        print(f"Error: {e}")
        if "merge-base" in str(e) or "unknown revision" in str(e):
            print("Hint: the base commit isn't in this checkout. Use actions/checkout with fetch-depth: 0, or git fetch origin.")
        return EXIT_ERROR
    os.makedirs(a.out, exist_ok=True)
    write_all(r.head, a.out)
    with open(os.path.join(a.out, "pr.json"), "w", encoding="utf-8") as fh:
        json.dump(r.as_dict(), fh, indent=2)
    body = comment_body(r, a.min_severity, a.link, __version__)
    with open(os.path.join(a.out, "pr-comment.md"), "w", encoding="utf-8") as fh:
        fh.write(body)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(body + "\n")
    print()
    print(f"This PR adds {len(r.new)} finding(s), fixes {len(r.fixed)}, and {r.still_open} older one(s) remain.")
    for x in r.new[:20]:
        where = f"{x['path']}:{x['line']}" if x.get("line") else x["location"]
        print(f"  {x['severity'].upper():<8} {x['title']}\n           {where}{'  (changed line)' if x.get('in_diff') else ''}")
    fail = None if a.fail_on_new == "never" else a.fail_on_new
    if a.github:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if not (repo and number and token):
            print("Not posted to GitHub: need --repo, --pr (or a pull_request event) and GITHUB_TOKEN.")
        elif not gh_mod.REPO_RE.match(repo):
            print(f"Not posted: {repo!r} is not owner/name")
        else:
            for line in gh_mod.publish(gh_mod.GitHub(token), repo, int(number), r, a.min_severity, fail,
                                       comment=not a.no_comment, inline=not a.no_inline, status=not a.no_status,
                                       link=a.link, version=__version__):
                print(f"GitHub: {line}")
                if "403" in line and (pull.get("head") or {}).get("repo", {}).get("full_name") not in (None, repo):
                    print("GitHub: this PR comes from a fork, whose token can't write to your repo; the job summary has the result.")
    if fail and r.at_least(fail):
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_fix(a) -> int:
    from . import fixer
    from .agent import run_scan
    from .brain import Brain
    from .models import Finding as _F
    root = os.path.abspath(a.target)
    if not os.path.isdir(root):
        print(f"{a.target} is not a folder. Fixes need a local git checkout of your code.")
        return EXIT_ERROR
    if not a.dry_run and not os.path.exists(os.path.join(root, ".git")):
        print(f"{a.target} is not a git checkout. Use --dry-run to only write a patch file.")
        return EXIT_ERROR
    if a.report:
        from .diffing import load_report
        data = load_report(a.report)
        keys = set(_F.__dataclass_fields__)
        findings = [_F(**{k: v for k, v in f.items() if k in keys}) for f in data.get("findings", [])]
    else:
        res = run_scan(root, _opts(a, Level.PASSIVE), log=lambda m: print(m, file=sys.stderr))
        findings = res.findings
    brain = Brain(use_ai=a.ai, effort=a.ai_effort, log=print) if a.ai else None
    if a.ai and brain and not brain.ai:
        print(f"AI fixes are off: {brain.ai_error}")
    fixes = fixer.propose(root, findings, brain, a.max_fixes, a.min_severity, log=print)
    os.makedirs(a.out, exist_ok=True)
    if not fixes:
        fixer.save([], a.out, "")
        print(f"No automatic fixes for these {len(findings)} finding(s). The report's fix advice still applies.")
        return EXIT_OK
    print(f"\n{len(fixes)} fix(es), each checked by re-scanning the changed file:")
    for f in fixes:
        print(f"  {f.severity.upper():<8} {f.title}  [{'DeepSeek' if f.kind == 'ai' else f.kind}]")
    patch = fixer.combined_patch(fixes)
    if a.dry_run:
        fixer.save(fixes, a.out, patch)
        print(f"\nPatch written to {os.path.join(a.out, 'fixes.patch')} (apply with: git apply fixes.patch)")
        return EXIT_OK
    try:
        branch, patch = fixer.commit_fixes(root, fixes, a.branch, a.base)
    except fixer.FixError as e:
        print(f"Error: {e}")
        return EXIT_ERROR
    fixer.save(fixes, a.out, patch)
    print(f"\nCommitted on branch {branch} (your working tree is unchanged). Review with: git log -p {a.base}..{branch}")
    if a.open_pr:
        from . import github as gh_mod
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if not (a.repo and token):
            print("No pull request opened: need --repo owner/name and GITHUB_TOKEN.")
            return EXIT_ERROR
        try:
            gh = gh_mod.GitHub(token)
            base = a.pr_base or gh_mod.default_branch(gh, a.repo)
            url = gh_mod.open_fix_pr(gh, root, a.repo, branch, base, f"Security fixes from secagent ({len(fixes)})",
                                     fixer.pr_body(fixes), token)
        except (gh_mod.GitHubError, fixer.FixError) as e:
            print(f"Pull request not opened: {e}")
            return EXIT_ERROR
        print(f"Opened draft pull request: {url}")
    return EXIT_OK


def cmd_diff(a) -> int:
    import json as _json
    from . import diffing, notify
    from pathlib import Path as _P
    if not _P(a.old).exists() and _P(a.new).is_file():
        print(f"No earlier report at {a.old} yet, so {a.new} becomes the starting point for the next comparison.")
        return EXIT_OK
    try:
        old, new = diffing.load_report(a.old), diffing.load_report(a.new)
    except (OSError, ValueError) as e:
        print(f"Can't read reports: {e}")
        return EXIT_ERROR
    d = diffing.diff_findings(old["findings"], new["findings"])
    print(_json.dumps(d, indent=2) if a.json else diffing.format_text(d))
    if a.webhook_env:
        worth = diffing.at_least(d["new"], a.min_severity)
        if worth:
            target = (new.get("target") or {}).get("raw") if isinstance(new.get("target"), dict) else new.get("target")
            subj = f"secagent: {len(worth)} new issue(s) on {target or 'your target'}"
            _, body = notify.compose(subj, d, None, show=worth, min_severity=a.min_severity)
            try:
                print(notify.send_webhook(a.webhook_env, subj, body, {"new": worth}))
            except notify.NotifyError as e:
                print(f"Alert not sent: {e}")
    if a.fail_on_new != "none" and diffing.at_least(d["new"], a.fail_on_new):
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_tickets(a) -> int:
    import json as _json
    import os as _os
    from . import tickets as tk
    try:
        data = _json.load(open(a.report))
    except (OSError, ValueError) as e:
        print(f"Can't read the report: {e}")
        return EXIT_ERROR
    chosen = tk.pick(data.get("findings", []), a.min_severity)
    target = (data.get("target") or {}).get("raw")
    print(f"{len(chosen)} finding(s) at {a.min_severity} or worse.")
    if a.dry_run or not chosen:
        for f in chosen:
            print(f"  {tk.title(f)}  ({f.get('location')})")
        return EXIT_OK
    try:
        if a.github:
            dest = tk.GitHubIssues(a.github, _os.environ.get(a.token_env or "SECAGENT_GITHUB_TOKEN", ""))
        elif a.jira:
            dest = tk.JiraIssues(a.jira, (a.project or "").upper(), a.issue_type, _os.environ.get(a.email_env or "", "") or None,
                                 _os.environ.get(a.token_env or "SECAGENT_JIRA_TOKEN", ""))
        else:
            print("Choose --github OWNER/REPO or --jira URL --project KEY.")
            return EXIT_ERROR
        made = 0
        for f in chosen:
            url, created = dest.create(f, a.link, target)
            made += created
            print(f"  {'created' if created else 'exists '} {url}  {f.get('title')}")
    except tk.TicketError as e:
        print(f"Stopped: {e}")
        return EXIT_ERROR
    print(f"{made} new, {len(chosen) - made} already had a ticket.")
    return EXIT_OK


def cmd_setup(a) -> int:
    from .installer import run_setup
    return run_setup(a.mode, _csv(a.only), a.dry_run)


def cmd_selftest(a) -> int:
    from .selftest import run_selftest
    return run_selftest(_csv(a.only), use_docker=not a.no_docker, keep=a.keep)


COMMANDS = {"pr", "scan", "plan", "engines", "scope", "verify", "auth", "setup", "selftest", "serve", "diff", "fix", "tickets"}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and not argv[0].startswith("-") and argv[0] not in COMMANDS:
        argv.insert(0, "scan")          # `secagent myshop.com` is the same as `secagent scan myshop.com`
    a = build_parser().parse_args(argv)
    return {"scan": cmd_scan, "plan": cmd_plan, "engines": cmd_engines, "scope": cmd_scope, "verify": cmd_verify,
            "auth": cmd_auth, "setup": cmd_setup, "selftest": cmd_selftest, "serve": cmd_serve, "diff": cmd_diff, "pr": cmd_pr, "fix": cmd_fix, "tickets": cmd_tickets}[a.cmd](a)
