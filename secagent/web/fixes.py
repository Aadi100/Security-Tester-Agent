"""Fixes in the web app: write checked fixes for a finished code scan, then download them or open a draft PR.

Works for scans of a git repository (cloned again, read-only, into the scan's folder). The fixes are committed on a
new branch in that private copy; nothing reaches GitHub until someone presses "Open draft pull request", and that
only works for a repository added on the Pull requests page (its token comes from the server's environment).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import traceback
from pathlib import Path

from .. import fixer
from ..models import Finding

GITHUB_URL = re.compile(r"^https://([^/]+)/([A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$")


def github_repo_of(url: str) -> str | None:
    from ..github import web_host
    m = GITHUB_URL.match(url or "")
    return m.group(2) if m and m.group(1).lower() == web_host() else None


class FixJobs:
    def __init__(self, store, pool):
        self.store, self.pool = store, pool
        self.lock = threading.Lock()

    # ---------------------------------------------------------------- state on disk
    def dir(self, sid: str) -> Path:
        return self.store.scan_dir(sid) / "fixes"

    def state(self, sid: str) -> dict:
        p = self.dir(sid) / "state.json"
        st = json.loads(p.read_text()) if p.exists() else {"status": "none"}
        f = self.dir(sid) / "fixes.json"
        st["fixes"] = json.loads(f.read_text()) if f.exists() else []
        return st

    def _set(self, sid: str, **kw) -> None:
        d = self.dir(sid)
        d.mkdir(parents=True, exist_ok=True)
        p = d / "state.json"
        with self.lock:
            st = json.loads(p.read_text()) if p.exists() else {}
            st.update(kw)
            p.write_text(json.dumps(st))

    # ---------------------------------------------------------------- jobs
    def repo_row(self, url: str) -> dict | None:
        name = github_repo_of(url)
        if not name:
            return None
        rows = self.store.q("SELECT * FROM github_repos WHERE lower(full_name)=lower(?)", [name])
        return rows[0] if rows else None

    def can_fix(self, scan: dict) -> str | None:
        """None if fixes can be made for this scan, else the reason they can't."""
        if scan["status"] != "done":
            return "the scan hasn't finished"
        if scan["target_type"] != "git":
            return "fixes need a scan of a git repository (uploads are deleted after scanning, so there is no copy to change)"
        if not (self.store.scan_dir(scan["id"]) / "report.json").exists():
            return "the scan has no report"
        return None

    def start(self, scan: dict, ai: bool) -> None:
        if self.state(scan["id"]).get("status") == "running":
            raise RuntimeError("fixes are already being written for this scan")
        self._set(scan["id"], status="running", error=None, branch=None, pr_url=None, ai=ai, log=[])
        self.pool.submit(self._run, scan, ai)

    def _log(self, sid: str, msg: str) -> None:
        st = self.state(sid)
        self._set(sid, log=(st.get("log") or [])[-60:] + [str(msg)[:300]])

    def _token(self, row: dict | None) -> str | None:
        return os.environ.get(row["token_env"]) if row and row.get("token_env") else None

    def _run(self, scan: dict, ai: bool) -> None:
        from .. import github as gh_mod
        from ..brain import Brain
        sid = scan["id"]
        d = self.dir(sid)
        src = d / "src"
        try:
            shutil.rmtree(src, ignore_errors=True)
            token = self._token(self.repo_row(scan["target"]))
            env = dict(os.environ, GIT_TERMINAL_PROMPT="0", **(gh_mod.git_auth_env(token) if token else {}))
            self._log(sid, "Getting a fresh copy of the repository")
            p = subprocess.run(["git", *fixer.GIT_SAFE, "clone", "-q", "--depth", "1", "--no-recurse-submodules", scan["target"], str(src)],
                               capture_output=True, text=True, env=env, timeout=900, cwd=str(d))
            if p.returncode != 0:
                raise fixer.FixError(f"git clone failed: {p.stderr.strip()[-200:]}")
            data = json.loads((self.store.scan_dir(sid) / "report.json").read_text())
            keys = set(Finding.__dataclass_fields__)
            findings = [Finding(**{k: v for k, v in f.items() if k in keys}) for f in data.get("findings", [])]
            brain = Brain(use_ai=True, log=lambda m: None) if ai else None
            if ai and brain and not brain.ai:
                self._log(sid, f"AI fixes are off: {brain.ai_error}")
                brain = None
            fixes = fixer.propose(str(src), findings, brain, 25, "low", log=lambda m: self._log(sid, m.strip()))
            if not fixes:
                fixer.save([], str(d), "")
                self._set(sid, status="done", count=0)
                return
            branch, patch = fixer.commit_fixes(str(src), fixes)
            fixer.save(fixes, str(d), patch)
            self._set(sid, status="done", count=len(fixes), branch=branch)
        except Exception as e:  # noqa: BLE001
            self._log(sid, traceback.format_exc(limit=2))
            self._set(sid, status="failed", error=str(e)[:400])

    def open_pr(self, scan: dict, link: str | None) -> str:
        from .. import github as gh_mod
        st = self.state(scan["id"])
        if st.get("status") != "done" or not st.get("branch"):
            raise RuntimeError("write the fixes first")
        if st.get("pr_url"):
            return st["pr_url"]
        row = self.repo_row(scan["target"])
        if not row:
            raise RuntimeError("add this repository on the Pull requests page first, with a token that can push branches")
        token = self._token(row)
        if not token:
            raise RuntimeError(f"the server has no value for {row['token_env']}")
        gh = gh_mod.GitHub(token)
        fixes = [fixer.Fix(**{k: v for k, v in f.items() if k in fixer.Fix.__dataclass_fields__}) for f in st["fixes"]]
        url = gh_mod.open_fix_pr(gh, str(self.dir(scan["id"]) / "src"), row["full_name"], st["branch"],
                                 gh_mod.default_branch(gh, row["full_name"]),
                                 f"Security fixes from secagent ({len(fixes)})", fixer.pr_body(fixes, link), token)
        self._set(scan["id"], pr_url=url)
        return url
