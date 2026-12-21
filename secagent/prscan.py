"""Pull request scans: scan the code where the branch started and the code in the PR, and report only what the PR adds.

The PR's code is untrusted. It is never run: each side is exported with `git archive` into a fresh folder (regular
files only, symlinks dropped so a PR can't point the scanner at files outside the repo), then analysed statically.
"""
from __future__ import annotations

import io
import os
import re
import subprocess
import tarfile
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .agent import ScanOptions, run_scan
from .diffing import SEV_ORDER, brief
from .models import ScanResult

GIT_SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=",
            "-c", "filter.lfs.required=false", "-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never"]
MAX_TREE_BYTES = 1024 * 1024 * 1024
LINE_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+)(?::\d+)?$")


class PrScanError(Exception):
    pass


def git(args: list[str], cwd: str, env: dict | None = None, binary: bool = False, timeout: int = 600):
    e = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="echo", **(env or {}))
    p = subprocess.run(["git", *GIT_SAFE, *args], cwd=cwd, env=e, capture_output=True, timeout=timeout)
    if p.returncode != 0:
        err = p.stderr.decode(errors="replace").strip()
        raise PrScanError(f"git {args[0]} failed: {err[-300:]}")
    return p.stdout if binary else p.stdout.decode(errors="replace")


def export_tree(repo: str, ref: str, dest: str) -> None:
    """Write the files of `ref` into dest. Only regular files and folders; no symlinks, no paths outside dest."""
    data = git(["archive", "--format=tar", ref], repo, binary=True)
    root = Path(dest).resolve()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
        for m in t.getmembers():
            if not (m.isfile() or m.isdir()):
                continue                       # symlinks, hard links, devices: skipped on purpose
            out = (root / m.name).resolve()
            if out != root and not str(out).startswith(str(root) + os.sep):
                continue
            if m.isdir():
                out.mkdir(parents=True, exist_ok=True)
                continue
            total += m.size
            if total > MAX_TREE_BYTES:
                raise PrScanError("the repository is too large to scan here")
            out.parent.mkdir(parents=True, exist_ok=True)
            with t.extractfile(m) as src, open(out, "wb") as dst:
                dst.write(src.read())


def changed_lines(repo: str, base: str, head: str) -> dict[str, set[int]]:
    """Lines added or changed in head compared with base, per file (paths relative to the repo)."""
    out: dict[str, set[int]] = {}
    cur = None
    diff = git(["diff", "--unified=0", "--no-color", "--no-ext-diff", "-M", base, head], repo)
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[4:]
            cur = None if path == "/dev/null" else path[2:] if path.startswith("b/") else path
            if cur:
                out.setdefault(cur, set())
        elif line.startswith("@@") and cur:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                out[cur].update(range(start, start + count))
    return out


def split_location(loc: str) -> tuple[str, int | None]:
    m = LINE_RE.match(loc or "")
    if m and not loc.startswith(("http://", "https://")):
        return m.group("file"), int(m.group("line"))
    return loc or "", None


def loose_key(f: dict) -> tuple:
    """Identity of a finding that survives lines moving: rule, file and the code it points at, not the line number."""
    path, _ = split_location(f.get("location", ""))
    ev = re.sub(r"\s+", " ", str(f.get("evidence") or "")).strip()[:200]
    return (f.get("rule_id"), path, ev or f.get("title"))


def compare(base: list[dict], head: list[dict]) -> tuple[list[dict], list[dict], int]:
    """(added by the PR, fixed by the PR, still open). Matches by fingerprint first, then by loose key as a multiset."""
    base_fp = Counter(f.get("fingerprint") for f in base)
    head_fp = Counter(f.get("fingerprint") for f in head)
    left_head, left_base = [], []
    for f in head:
        if base_fp[f.get("fingerprint")] > 0:
            base_fp[f.get("fingerprint")] -= 1
        else:
            left_head.append(f)
    for f in base:
        if head_fp[f.get("fingerprint")] > 0:
            head_fp[f.get("fingerprint")] -= 1
        else:
            left_base.append(f)
    base_loose = Counter(loose_key(f) for f in left_base)
    head_loose = Counter(loose_key(f) for f in left_head)
    added, fixed = [], []
    for f in left_head:
        k = loose_key(f)
        if base_loose[k] > 0:
            base_loose[k] -= 1
        else:
            added.append(f)
    for f in left_base:
        k = loose_key(f)
        if head_loose[k] > 0:
            head_loose[k] -= 1
        else:
            fixed.append(f)
    return added, fixed, len(head) - len(added)


@dataclass
class PrResult:
    base_sha: str
    head_sha: str
    head: ScanResult
    new: list[dict] = field(default_factory=list)       # brief() of each finding, plus fix, line and in_diff
    fixed: list[dict] = field(default_factory=list)
    still_open: int = 0
    changed_files: int = 0

    def at_least(self, sev: str) -> list[dict]:
        floor = SEV_ORDER.get(sev, 3)
        return [x for x in self.new if SEV_ORDER.get(x["severity"], 0) >= floor]

    def as_dict(self) -> dict:
        return {"base_sha": self.base_sha, "head_sha": self.head_sha, "new": self.new, "fixed": self.fixed,
                "still_open": self.still_open, "changed_files": self.changed_files, "baseline": False}


def _brief_with_fix(f: dict, changed: dict[str, set[int]]) -> dict:
    b = brief(f)
    path, line = split_location(f.get("location", ""))
    b.update(fix=str(f.get("fix") or "")[:400], path=path, line=line, cwe=(f.get("cwe") or [])[:2],
             in_diff=bool(line and path in changed and line in changed[path]), touched_file=path in changed)
    return b


def scan_pr(repo: str, base: str, head: str, opts: ScanOptions | None = None, log=print) -> PrResult:
    """Scan the merge base and the head of a PR inside an existing git checkout `repo`."""
    opts = opts or ScanOptions(use_docker=True)
    opts.kind = "codebase"
    head_sha = git(["rev-parse", "--verify", f"{head}^{{commit}}"], repo).strip()
    base_sha = git(["merge-base", base, head_sha], repo).strip()
    changed = changed_lines(repo, base_sha, head_sha)
    log(f"Pull request: {len(changed)} changed file(s) between {base_sha[:10]} and {head_sha[:10]}")
    with tempfile.TemporaryDirectory(prefix="secagent-pr-") as tmp:
        bdir, hdir = os.path.join(tmp, "base"), os.path.join(tmp, "head")
        os.makedirs(bdir)
        os.makedirs(hdir)
        export_tree(repo, base_sha, bdir)
        export_tree(repo, head_sha, hdir)
        log("Scanning the code before the PR (merge base) ...")
        base_res = run_scan(bdir, opts, log=lambda m: log(f"  [base] {m}"))
        log("Scanning the code in the PR ...")
        head_res = run_scan(hdir, opts, log=lambda m: log(f"  [head] {m}"))
    if head_res.incomplete:
        raise PrScanError(f"could not scan the PR: {head_res.incomplete}")
    base_f = [f.to_dict() for f in base_res.findings if f.verdict != "likely_false_positive"]
    head_f = [f.to_dict() for f in head_res.findings if f.verdict != "likely_false_positive"]
    added, fixed, still = compare(base_f, head_f)
    rank = lambda x: (-SEV_ORDER.get(x["severity"], 0), not x.get("in_diff"), x["title"])
    new = sorted((_brief_with_fix(f, changed) for f in added), key=rank)
    gone = sorted((_brief_with_fix(f, {}) for f in fixed), key=rank)
    return PrResult(base_sha, head_sha, head_res, new, gone, still, len(changed))


# ---------------------------------------------------------------- the PR comment

def md_escape(text: str) -> str:
    """Text from the PR's own files goes into Markdown: neutralise tables, HTML, links and @-mentions."""
    t = str(text or "").replace("\r", " ").replace("\n", " ")
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"([\\`*_\[\]()#!~])", r"\\\1", t)
    t = t.replace("|", "\\|")                      # after the backslash escaping, so the pipe stays escaped in tables
    return t.replace("@", "@\u200b")[:300]


def code_span(text: str) -> str:
    t = str(text or "").replace("`", "'").replace("\n", " ").replace("\r", " ")[:200]
    return f"`{t}`" if t else ""


ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
MARKER = "<!-- secagent:pr-summary -->"


def comment_body(r: PrResult, min_sev: str, link: str | None = None, version: str = "") -> str:
    shown = r.at_least(min_sev)
    others = len(r.new) - len(shown)
    lines = [MARKER]
    if shown:
        lines.append(f"### 🛡️ secagent: this pull request adds {len(shown)} security issue{'s' if len(shown) != 1 else ''}")
    else:
        lines.append("### ✅ secagent: no new security issues in this pull request")
    lines.append("")
    if shown:
        lines += ["| | Issue | Where |", "|---|---|---|"]
        for x in shown[:25]:
            where = code_span(f"{x['path']}:{x['line']}" if x.get("line") else x.get("location", ""))
            lines.append(f"| {ICON.get(x['severity'], '')} {x['severity']} | {md_escape(x['title'])} | {where} |")
        if len(shown) > 25:
            lines.append(f"\n…and {len(shown) - 25} more in the report.")
        fixes = [x for x in shown[:10] if x.get("fix")]
        if fixes:
            lines += ["", "<details><summary>How to fix</summary>", ""]
            lines += [f"- **{md_escape(x['title'])}**: {md_escape(x['fix'])}" for x in fixes]
            lines += ["", "</details>"]
        lines.append("")
    extra = []
    if others:
        extra.append(f"{others} lower-severity new finding{'s' if others != 1 else ''} (below {min_sev}) in the report")
    if r.fixed:
        extra.append(f"🎉 {len(r.fixed)} existing issue{'s' if len(r.fixed) != 1 else ''} fixed by this PR")
    if r.still_open:
        extra.append(f"{r.still_open} older issue{'s' if r.still_open != 1 else ''} not caused by this PR")
    if extra:
        lines.append(" · ".join(extra))
        lines.append("")
    foot = f"<sub>secagent {version} · compared {r.base_sha[:7]} → {r.head_sha[:7]} · {r.changed_files} changed file(s)"
    if link:
        foot += f" · [full report]({link})"
    lines.append(foot + " · shows severity, title and location only</sub>")
    return "\n".join(lines)


def inline_body(x: dict) -> str:
    body = f"{ICON.get(x['severity'], '')} **secagent ({x['severity']})**: {md_escape(x['title'])}"
    if x.get("fix"):
        body += f"\n\n{md_escape(x['fix'])}"
    if x.get("cwe"):
        body += f"\n\n<sub>{md_escape(', '.join(x['cwe']))}</sub>"
    return body + f"\n<!-- secagent:fp={x['fingerprint']} -->"
