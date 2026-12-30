"""Turn findings into tickets: GitHub issues or Jira issues.

Each finding becomes at most one ticket per destination: the finding's fingerprint is written into the ticket
(a `secagent-<fingerprint>` label on GitHub, a label of the same name on Jira), and existing tickets are looked up
before a new one is made, so running it again (or on every scheduled scan) never makes duplicates.

Secrets never go into tickets: findings about secrets get no evidence, and tokens come from environment variables
named in the settings, never stored.

GitHub: a token with "Issues: read and write" on the repository (SECAGENT_GITHUB_TOKEN by default).
Jira:   the site URL, an account email and an API token (Jira Cloud), or a personal access token (Jira Data Center).
"""
from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .models import Severity

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
JIRA_PRIORITY = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"}
ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


class TicketError(Exception):
    pass


def label(fp: str) -> str:
    return f"secagent-{fp}"


def _sev(f: dict) -> str:
    s = f.get("severity")
    return s.label if isinstance(s, Severity) else str(s or "info").lower()


def title(f: dict) -> str:
    return f"[secagent] {_sev(f).capitalize()}: {f.get('title', '')}"[:240]


def body(f: dict, link: str | None = None, target: str | None = None, markup: str = "md") -> str:
    """Ticket text. markup md (GitHub) or jira (Jira wiki markup)."""
    h = (lambda t: f"### {t}") if markup == "md" else (lambda t: f"h3. {t}")
    code = (lambda t: f"```\n{t}\n```") if markup == "md" else (lambda t: "{noformat}\n" + t + "\n{noformat}")
    secret = "secret" in (f.get("tags") or []) or str(f.get("rule_id", "")).startswith(("secret.", "gitleaks.", "trufflehog."))
    parts = [f"**{_sev(f).capitalize()}** found by secagent" if markup == "md" else f"*{_sev(f).capitalize()}* found by secagent"]
    if target:
        parts[0] += f" in {target}"
    parts += ["", h("Where"), code(str(f.get("location", "")))]
    if f.get("description"):
        parts += ["", h("What it means"), str(f["description"])]
    if f.get("fix"):
        parts += ["", h("How to fix"), str(f["fix"])]
    if f.get("evidence") and not secret:
        parts += ["", h("Evidence"), code(str(f["evidence"])[:1500])]
    if secret:
        parts += ["", "_The secret itself is left out of this ticket on purpose. Change it, then remove it from the code and its history._"
                  if markup == "md" else "_The secret itself is left out of this ticket on purpose._"]
    if f.get("risk_why"):
        parts += ["", h("Why it ranks high"), *[f"- {w}" if markup == "md" else f"* {w}" for w in f["risk_why"]]]
    meta = [x for x in (f.get("rule_id"), f.get("cve"), *(f.get("cwe") or []), *(f.get("owasp") or [])) if x]
    parts += ["", "Rule: " + ", ".join(str(m) for m in meta)]
    if link:
        parts += ["", f"[Open the scan in secagent]({link})" if markup == "md" else f"[Open the scan in secagent|{link}]"]
    parts += ["", f"_secagent {__version__} · {label(f.get('fingerprint', ''))}_"]
    return "\n".join(parts)


def _http(method: str, url: str, headers: dict, payload: dict | None = None, opener=None):
    data = json.dumps(payload).encode() if payload is not None else None
    r = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": f"secagent/{__version__}", "Accept": "application/json",
                                                                         **({"Content-Type": "application/json"} if data else {}), **headers})
    try:
        with (opener or urllib.request.urlopen)(r, timeout=30) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read() or b"{}")
            msg = detail.get("message") or "; ".join(detail.get("errorMessages") or []) or json.dumps(detail.get("errors") or "")[:200]
        except Exception:  # noqa: BLE001
            msg = ""
        raise TicketError(f"{urllib.parse.urlsplit(url).hostname} said {e.code}: {msg}"[:300]) from None
    except (urllib.error.URLError, OSError) as e:
        raise TicketError(f"couldn't reach {urllib.parse.urlsplit(url).hostname}: {e}"[:300]) from None


class GitHubIssues:
    def __init__(self, repo: str, token: str, api: str | None = None, opener=None):
        from .github import api_base
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo or ""):
            raise TicketError("GitHub repository looks like owner/name")
        if not token:
            raise TicketError("no GitHub token: set the environment variable named in the ticket settings")
        self.repo, self.api, self.opener = repo, (api or api_base()).rstrip("/"), opener
        self.h = {"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28", "Accept": "application/vnd.github+json"}

    def existing(self, fp: str) -> str | None:
        q = urllib.parse.urlencode({"labels": label(fp), "state": "all", "per_page": 1})
        rows = _http("GET", f"{self.api}/repos/{self.repo}/issues?{q}", self.h, opener=self.opener) or []
        return rows[0]["html_url"] if rows else None

    def create(self, f: dict, link: str | None = None, target: str | None = None) -> tuple[str, bool]:
        """(url, created). Returns the existing issue when there already is one."""
        old = self.existing(f["fingerprint"])
        if old:
            return old, False
        out = _http("POST", f"{self.api}/repos/{self.repo}/issues", self.h,
                    {"title": title(f), "body": body(f, link, target), "labels": ["security", f"severity:{_sev(f)}", label(f["fingerprint"])]},
                    opener=self.opener)
        return out["html_url"], True


class JiraIssues:
    def __init__(self, base: str, project: str, issue_type: str = "Bug", email: str | None = None, token: str | None = None, opener=None):
        p = urllib.parse.urlsplit(base or "")
        if p.scheme not in ("https", "http") or not p.hostname:
            raise TicketError("Jira site looks like https://yourteam.atlassian.net")
        if p.scheme == "http" and p.hostname not in ("127.0.0.1", "localhost"):
            raise TicketError("use https for Jira; the token would travel in the clear")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,19}", project or ""):
            raise TicketError("Jira project key looks like SEC")
        if not token:
            raise TicketError("no Jira token: set the environment variable named in the ticket settings")
        self.base, self.project, self.type, self.opener = base.rstrip("/"), project, issue_type or "Bug", opener
        auth = ("Basic " + base64.b64encode(f"{email}:{token}".encode()).decode()) if email else f"Bearer {token}"
        self.h = {"Authorization": auth}

    def existing(self, fp: str) -> str | None:
        jql = f'project = "{self.project}" AND labels = "{label(fp)}"'
        q = urllib.parse.urlencode({"jql": jql, "maxResults": 1, "fields": "key"})
        out = _http("GET", f"{self.base}/rest/api/2/search?{q}", self.h, opener=self.opener) or {}
        issues = out.get("issues") or []
        return f"{self.base}/browse/{issues[0]['key']}" if issues else None

    def create(self, f: dict, link: str | None = None, target: str | None = None) -> tuple[str, bool]:
        old = self.existing(f["fingerprint"])
        if old:
            return old, False
        fields = {"project": {"key": self.project}, "issuetype": {"name": self.type}, "summary": title(f),
                  "description": body(f, link, target, markup="jira"), "labels": ["security", label(f["fingerprint"])],
                  "priority": {"name": JIRA_PRIORITY.get(_sev(f), "Medium")}}
        try:
            out = _http("POST", f"{self.base}/rest/api/2/issue", self.h, {"fields": fields}, opener=self.opener)
        except TicketError as e:
            if "priority" not in str(e).lower():
                raise
            fields.pop("priority")                     # some projects hide the priority field; try once without it
            out = _http("POST", f"{self.base}/rest/api/2/issue", self.h, {"fields": fields}, opener=self.opener)
        return f"{self.base}/browse/{out['key']}", True


def from_config(cfg: dict):
    """Build a destination from saved settings: {"kind": "github"|"jira", ... , "*_env": NAME}."""
    if cfg.get("kind") == "github":
        return GitHubIssues(cfg.get("repo", ""), os.environ.get(cfg.get("token_env") or "SECAGENT_GITHUB_TOKEN", ""))
    if cfg.get("kind") == "jira":
        return JiraIssues(cfg.get("base", ""), cfg.get("project", ""), cfg.get("issue_type") or "Bug",
                          os.environ.get(cfg.get("email_env") or "", "") or None, os.environ.get(cfg.get("token_env") or "", ""))
    raise TicketError("choose GitHub or Jira")


def validate_config(b: dict) -> dict:
    kind = b.get("kind")
    if kind == "github":
        repo = re.sub(r"^https?://[^/]+/", "", str(b.get("repo", "")).strip()).removesuffix(".git").strip("/")
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
            raise TicketError("GitHub repository looks like owner/name")
        env = str(b.get("token_env") or "SECAGENT_GITHUB_TOKEN").strip()
        if not ENV_RE.match(env):
            raise TicketError("token: enter the name of an environment variable on the server, like SECAGENT_GITHUB_TOKEN")
        return {"kind": "github", "repo": repo, "token_env": env, "min_severity": _min(b)}
    if kind == "jira":
        base = str(b.get("base", "")).strip().rstrip("/")
        p = urllib.parse.urlsplit(base)
        if p.scheme != "https" or not p.hostname:
            raise TicketError("Jira site looks like https://yourteam.atlassian.net")
        project = str(b.get("project", "")).strip().upper()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,19}", project):
            raise TicketError("Jira project key looks like SEC")
        out = {"kind": "jira", "base": base, "project": project, "issue_type": str(b.get("issue_type") or "Bug").strip()[:40],
               "min_severity": _min(b)}
        for k, default in (("token_env", "SECAGENT_JIRA_TOKEN"), ("email_env", "")):
            v = str(b.get(k) if b.get(k) is not None else default).strip()
            if v and not ENV_RE.match(v):
                raise TicketError(f"{k.replace('_env', '')}: enter the name of an environment variable on the server")
            out[k] = v
        if any(k in b for k in ("token", "password", "api_token")):
            raise TicketError("tokens are secrets: put the token in an environment variable on the server and enter its name")
        return out
    raise TicketError("choose GitHub or Jira")


def _min(b: dict) -> str:
    m = str(b.get("min_severity") or "high")
    if m not in SEV_ORDER:
        raise TicketError("minimum severity must be critical, high, medium, low or info")
    return m


def pick(findings: list[dict], min_severity: str = "high") -> list[dict]:
    floor = SEV_ORDER[min_severity]
    return [f for f in findings if SEV_ORDER.get(_sev(f), 0) >= floor and f.get("verdict") != "likely_false_positive"]
