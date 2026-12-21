"""Runs scans for the web app in background threads, using the same agent and safety gates as the CLI."""
from __future__ import annotations

import concurrent.futures as cf
import json
import os
import tempfile
import traceback

from ..agent import ScanOptions, run_scan
from ..auth import AuthError
from ..models import Level
from ..report.writers import write_all
from ..scope import AuthorizationError
from .store import Store, now


def scope_toml(rows: list[dict]) -> str:
    out = []
    for r in rows:
        out.append("[[target]]")
        out.append(f"host = {json.dumps(r['host'])}")
        out.append(f"max_level = {json.dumps(r['max_level'])}")
        if r.get("expires"):
            out.append(f"expires = {json.dumps(r['expires'])}")
        out.append(f"note = {json.dumps(r.get('note') or '')}\n")
    return "\n".join(out)


def auth_toml(rows: list[dict]) -> str:
    out = []
    for r in rows:
        cfg = json.loads(r["config"])
        out.append("[[auth]]")
        out.append(f"name = {json.dumps(r['name'])}")
        for k, v in cfg.items():
            if v in (None, "", []):
                continue
            out.append(f"{k} = {json.dumps(v)}")
        out.append("")
    return "\n".join(out)


def _gh_token(env_name: str | None) -> str:
    return os.environ.get(env_name or "", "") if env_name else ""


class Runner:
    def __init__(self, store: Store, workers: int = 2):
        self.store = store
        self.pool = cf.ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="scan")
        self.after_scan = None          # set by the scheduler: compares runs and sends alerts

    def _run_pr(self, scan_id: str, o: dict, opts: ScanOptions, out_dir: str, tmp: str, log) -> None:
        """Scan a GitHub pull request: fetch base and head, compare, post the result on the PR."""
        from .. import __version__
        from .. import github as gh_mod
        from ..prscan import scan_pr
        from .scheduler import public_link
        st = self.store
        pr = o["pr"]
        token = _gh_token(o.get("token_env"))
        gh = gh_mod.GitHub(token) if token else None
        link = public_link(scan_id)
        if gh and o.get("status", True):
            try:
                gh.status(pr["repo"], pr["head_sha"], "pending", "secagent is scanning this PR", link)
            except gh_mod.GitHubError as e:
                log(f"could not set the pending status: {e}")
        repo_dir = os.path.join(tmp, "repo")
        os.makedirs(repo_dir)
        log(f"Fetching {pr['repo']} pull request #{pr['number']} ...")
        try:
            head = gh_mod.fetch_pr(repo_dir, pr["clone_url"], pr["number"], pr["base_sha"], pr["head_sha"], token or None)
            r = scan_pr(repo_dir, pr["base_sha"], head, opts, log=log)
        except Exception as e:
            if gh and o.get("status", True):
                try:
                    gh.status(pr["repo"], pr["head_sha"], "error", f"secagent could not scan: {e}"[:140], link)
                except gh_mod.GitHubError:
                    pass
            raise
        write_all(r.head, out_dir)
        d = r.as_dict()
        fail = o.get("fail_on") or None
        if gh:
            for line in gh_mod.publish(gh, pr["repo"], pr["number"], r, o.get("min_severity", "high"),
                                       None if fail == "never" else fail, comment=o.get("comment", True),
                                       inline=o.get("inline", True), status=o.get("status", True), link=link,
                                       version=__version__):
                log(f"GitHub: {line}")
            d["github"] = "posted"
        else:
            log("No GitHub token set for this repository, so nothing was posted on the PR.")
        st.update_scan(scan_id, status="done", finished=now(), kind="codebase", score=r.head.score(), grade=r.head.grade(),
                       counts=r.head.counts(), diff=d,
                       summary=f"Pull request #{pr['number']} adds {len(r.new)} finding(s) and fixes {len(r.fixed)}; "
                               f"{r.still_open} older one(s) remain.")

    def submit(self, scan_id: str) -> None:
        self.pool.submit(self._run, scan_id)

    def _run(self, scan_id: str) -> None:
        st = self.store
        scan = st.get_scan(scan_id)
        o = scan["options"] or {}
        st.update_scan(scan_id, status="running", started=now())
        log = lambda m: st.append_log(scan_id, str(m))
        tmp = tempfile.mkdtemp(prefix="secagent-web-")
        try:
            scope_path = os.path.join(tmp, "scope.toml")
            with open(scope_path, "w") as fh:
                fh.write(scope_toml(st.q("SELECT * FROM scope")))
            auth_path = None
            ids = [int(x) for x in o.get("auth_profiles", [])]
            if ids:
                rows = st.q(f"SELECT * FROM auth_profiles WHERE id IN ({','.join('?' * len(ids))})", ids)
                auth_path = os.path.join(tmp, "auth.toml")
                with open(auth_path, "w") as fh:
                    fh.write(auth_toml(rows))
            out_dir = str(st.scan_dir(scan_id))
            opts = ScanOptions(
                level=Level.parse(scan["level"]), profile=o.get("profile", "standard"), confirmed=bool(o.get("confirmed")),
                scope_file=scope_path, ai=bool(o.get("ai")), offline=bool(o.get("offline")), kind=o.get("kind"),
                auth_file=auth_path or os.path.join(tmp, "none.toml"), api_spec=o.get("api_spec"),
                sbom_dir=out_dir if o.get("sbom") else None, only=set(o.get("only") or []), skip=set(o.get("skip") or []),
                rate=float(o.get("rate", 4.0)),
                engine_options={"semgrep_config": "p/default", "zap_minutes": 2, "auth_max_pages": 40,
                                "zap_active_minutes": int(o.get("zap_active_minutes", 30)),
                                "android_device": o.get("android_device") if o.get("android") == "adb" else None,
                                "android_mobsf": o.get("android") == "mobsf", "android_wait": int(o.get("android_wait", 30)),
                                "graphql_url": o.get("graphql_url"), "ios_simulator": o.get("ios_simulator"),
                                "ios_wait": int(o.get("ios_wait", 30)), "windows_run": o.get("windows_run"),
                                "windows_wait": int(o.get("windows_wait", 30)), "windows_install": bool(o.get("windows_install")),
                                "windows_no_network": bool(o.get("windows_no_network")),
                                # host runs were checked against SECAGENT_WINDOWS_ALLOW_HOST when the scan was created
                                "windows_allow_host": o.get("windows_run") == "host" and os.environ.get("SECAGENT_WINDOWS_ALLOW_HOST") == "1"})
            if not auth_path:
                with open(opts.auth_file, "w") as fh:
                    fh.write("")
            if scan["target_type"] == "github-pr":
                self._run_pr(scan_id, o, opts, out_dir, tmp, log)
                return
            res = run_scan(o["target_path"] if o.get("target_path") else scan["target"], opts, log=log)
            write_all(res, out_dir)
            if res.incomplete:
                st.update_scan(scan_id, status="failed", finished=now(), kind=res.target.kind, error=f"Could not scan: {res.incomplete}")
                return
            summary = res.summary
            if o.get("target_path"):            # show the uploaded file's name, not where the server keeps it
                summary = summary.replace(str(o["target_path"]), scan["target"])
            st.update_scan(scan_id, status="done", finished=now(), kind=res.target.kind, score=res.score(), grade=res.grade(),
                           counts=res.counts(), summary=summary)
        except AuthorizationError as e:
            st.update_scan(scan_id, status="unauthorized", finished=now(), error=str(e))
        except AuthError as e:
            st.update_scan(scan_id, status="failed", finished=now(), error=f"Login failed: {e}")
        except Exception as e:  # noqa: BLE001
            log(traceback.format_exc(limit=3))
            st.update_scan(scan_id, status="failed", finished=now(), error=str(e)[:500])
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)
            up = st.scan_dir(scan_id) / "upload"
            if up.is_dir() and not o.get("keep_upload"):
                shutil.rmtree(up, ignore_errors=True)   # uploaded apps/code are deleted once scanned
            if self.after_scan:
                try:
                    self.after_scan(scan_id)
                except Exception:  # noqa: BLE001
                    log("comparing with the previous run failed:\n" + traceback.format_exc(limit=3))
