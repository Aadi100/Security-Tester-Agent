"""A small GitHub REST client for pull request scans: one summary comment kept up to date, inline notes on changed
lines, and a commit status. Works with github.com and GitHub Enterprise Server (set the API base URL).

Tokens come from environment variables and are only ever sent to the configured API host.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from .prscan import MARKER, PrResult, comment_body, inline_body

REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
API = "https://api.github.com"


class GitHubError(Exception):
    def __init__(self, msg: str, status: int = 0):
        super().__init__(msg)
        self.status = status


def api_base() -> str:
    return (os.environ.get("SECAGENT_GITHUB_API") or os.environ.get("GITHUB_API_URL") or API).rstrip("/")


def web_host() -> str:
    """Host that clone URLs must point at (github.com, or your GitHub Enterprise Server host)."""
    b = api_base()
    host = urllib.parse.urlparse(b).hostname or "github.com"
    return "github.com" if host == "api.github.com" else host


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not secret or not header or not header.startswith("sha256="):
        return False
    want = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, header[7:])


class GitHub:
    def __init__(self, token: str, api: str | None = None, opener=None):
        if not token:
            raise GitHubError("no GitHub token: set one in an environment variable on the server")
        self.token, self.api = token, (api or api_base()).rstrip("/")
        self.opener = opener or urllib.request.urlopen

    def req(self, method: str, path: str, body: dict | None = None):
        url = self.api + path
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "secagent", **({"Content-Type": "application/json"} if data else {})})
        try:
            with self.opener(r, timeout=30) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = json.loads(e.read() or b"{}").get("message", "")
            except Exception:  # noqa: BLE001
                pass
            raise GitHubError(f"GitHub said {e.code} for {method} {path.split('?')[0]}: {detail}"[:300], e.code) from None
        except (urllib.error.URLError, OSError) as e:
            raise GitHubError(f"could not reach GitHub: {e}"[:300]) from None

    # ---------------------------------------------------------------- reading
    def pull(self, repo: str, number: int) -> dict:
        return self.req("GET", f"/repos/{repo}/pulls/{int(number)}")

    def _all(self, path: str, limit_pages: int = 10) -> list:
        out = []
        for page in range(1, limit_pages + 1):
            sep = "&" if "?" in path else "?"
            items = self.req("GET", f"{path}{sep}per_page=100&page={page}") or []
            out += items
            if len(items) < 100:
                break
        return out

    # ---------------------------------------------------------------- writing
    def upsert_comment(self, repo: str, number: int, body: str) -> str:
        for c in self._all(f"/repos/{repo}/issues/{int(number)}/comments"):
            if MARKER in (c.get("body") or ""):
                self.req("PATCH", f"/repos/{repo}/issues/comments/{c['id']}", {"body": body})
                return "updated the PR comment"
        self.req("POST", f"/repos/{repo}/issues/{int(number)}/comments", {"body": body})
        return "posted a PR comment"

    def inline(self, repo: str, number: int, head_sha: str, findings: list[dict], limit: int = 20) -> str:
        """Review comments on changed lines, once per finding (a later push doesn't repeat them)."""
        done = set()
        for c in self._all(f"/repos/{repo}/pulls/{int(number)}/comments"):
            m = re.search(r"secagent:fp=([^ >]+)", c.get("body") or "")
            if m:
                done.add(m.group(1))
        todo = [x for x in findings if x.get("in_diff") and x["fingerprint"] not in done][:limit]
        if not todo:
            return "no new inline notes"
        self.req("POST", f"/repos/{repo}/pulls/{int(number)}/reviews", {
            "commit_id": head_sha, "event": "COMMENT",
            "comments": [{"path": x["path"], "line": x["line"], "side": "RIGHT", "body": inline_body(x)} for x in todo]})
        return f"added {len(todo)} inline note(s)"

    def status(self, repo: str, sha: str, state: str, description: str, target_url: str | None = None) -> None:
        body = {"state": state, "context": "secagent", "description": description[:140]}
        if target_url and target_url.startswith("https://"):
            body["target_url"] = target_url
        self.req("POST", f"/repos/{repo}/statuses/{sha}", body)


def publish(gh: GitHub, repo: str, number: int, r: PrResult, min_sev: str = "high", fail_on: str | None = "high",
            comment: bool = True, inline: bool = True, status: bool = True, link: str | None = None,
            version: str = "") -> list[str]:
    """Post the results. Each step is tried even if an earlier one fails (for example, no write access on a fork PR)."""
    out = []
    if comment:
        try:
            out.append(gh.upsert_comment(repo, number, comment_body(r, min_sev, link, version)))
        except GitHubError as e:
            out.append(f"comment not posted: {e}")
    if inline:
        try:
            out.append(gh.inline(repo, number, r.head_sha, r.at_least(min_sev)))
        except GitHubError as e:
            out.append(f"inline notes not posted: {e}")
    if status:
        blocking = r.at_least(fail_on) if fail_on else []
        state = "failure" if blocking else "success"
        desc = (f"{len(blocking)} new {fail_on}+ issue(s)" if blocking else
                f"no new {fail_on}+ issues" if fail_on else f"{len(r.new)} new finding(s)")
        try:
            gh.status(repo, r.head_sha, state, desc, link)
            out.append(f"set status: {state}")
        except GitHubError as e:
            out.append(f"status not set: {e}")
    return out


def open_fix_pr(gh: "GitHub", repo_dir: str, repo: str, branch: str, base_branch: str, title: str, body: str,
                token: str) -> str:
    """Push a fix branch to github.com/<repo> and open it as a draft pull request. Returns the PR's web link."""
    from .fixer import _git
    if not REPO_RE.match(repo):
        raise GitHubError(f"{repo!r} is not owner/name")
    url = f"https://{web_host()}/{repo}.git"
    _git(["push", "-q", url, f"refs/heads/{branch}:refs/heads/{branch}"], repo_dir, env=git_auth_env(token), timeout=600)
    pr = gh.req("POST", f"/repos/{repo}/pulls", {"title": title[:240], "head": branch, "base": base_branch, "body": body,
                                                 "draft": True, "maintainer_can_modify": True})
    return (pr or {}).get("html_url", "")


def default_branch(gh: "GitHub", repo: str) -> str:
    return (gh.req("GET", f"/repos/{repo}") or {}).get("default_branch") or "main"


def git_auth_env(token: str) -> dict:
    """Pass the token to git as an HTTP header through the environment, so it never appears in a command line or URL."""
    import base64
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"}


def fetch_pr(dest: str, clone_url: str, number: int, base_sha: str, head_sha: str, token: str | None) -> str:
    """Get what's needed to compare a PR (its base commit and its head) without running anything.
    Returns the commit to scan as the head."""
    from .prscan import git
    p = urllib.parse.urlparse(clone_url)
    if p.scheme != "https" or (p.hostname or "").lower() != web_host():
        raise GitHubError(f"refusing to clone from {p.hostname}: only {web_host()} is allowed")
    env = git_auth_env(token) if token else {}
    git(["init", "-q"], dest)
    git(["remote", "add", "origin", clone_url], dest)
    git(["fetch", "-q", "--no-tags", "origin", f"+refs/pull/{int(number)}/head:refs/remotes/pr/head", base_sha],
        dest, env=env, timeout=900)
    got = git(["rev-parse", "refs/remotes/pr/head"], dest).strip()
    if head_sha and got != head_sha:
        # the PR moved on since the event: a newer event will cover the newer commits, so scan the newest head now
        return got
    return got
