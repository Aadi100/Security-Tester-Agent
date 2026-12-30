"""Merge, filter and rank findings from many engines."""
from __future__ import annotations

import fnmatch
import json
import os
import re
from pathlib import Path

from .models import Finding, Severity, redact

CONF_RANK = {"high": 3, "medium": 2, "low": 1}
GENERIC_FIX = re.compile(r"^(See |No fixed version)", re.I)


def merge(findings: list[Finding]) -> list[Finding]:
    """Collapse duplicates reported by several engines into one finding."""
    by_fp: dict[str, Finding] = {}
    for f in findings:
        fp = f.fingerprint()
        cur = by_fp.get(fp)
        if cur is None:
            by_fp[fp] = f
            continue
        cur.engines = sorted(set(cur.engines) | set(f.engines))
        if f.severity > cur.severity:
            cur.severity = f.severity
        if CONF_RANK.get(f.confidence, 2) > CONF_RANK.get(cur.confidence, 2):
            cur.confidence = f.confidence
        if (not cur.fix or GENERIC_FIX.match(cur.fix)) and f.fix and not GENERIC_FIX.match(f.fix):
            cur.fix = f.fix
        if len(f.description) > len(cur.description):
            cur.description = f.description
        cur.cwe = list(dict.fromkeys(cur.cwe + f.cwe))
        cur.owasp = list(dict.fromkeys(cur.owasp + f.owasp))
        cur.references = list(dict.fromkeys(cur.references + f.references))[:5]
        cur.fixed_version = cur.fixed_version or f.fixed_version
    out = list(by_fp.values())
    for f in out:
        if len(f.engines) >= 2 and f.confidence != "high":
            f.confidence = "high"   # independent engines agree
    return out


def _load_ignore(root: str | None, extra: str | None) -> list[str]:
    lines: list[str] = []
    for p in filter(None, [extra, root and os.path.join(root, ".secagentignore")]):
        try:
            lines += [l.strip() for l in Path(p).read_text().splitlines() if l.strip() and not l.startswith("#")]
        except OSError:
            pass
    return lines


def suppressed(f: Finding, rules: list[str], root: str | None) -> bool:
    for r in rules:
        if r == f.fingerprint() or r == f.rule_id or (r.endswith("*") and f.rule_id.startswith(r[:-1])):
            return True
        if r.startswith("path:") and f.file and fnmatch.fnmatch(f.file, r[5:]):
            return True
    # inline marker on the reported line
    if root and f.file and f.line and os.path.isdir(root):
        try:
            with open(os.path.join(root, f.file), encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh, 1):
                    if i == f.line:
                        return "secagent:ignore" in line or "nosec" in line.lower() and "nosec" not in f.rule_id
        except OSError:
            pass
    return False


def apply_ignores(findings: list[Finding], root: str | None, ignore_file: str | None) -> tuple[list[Finding], int]:
    rules = _load_ignore(root, ignore_file)
    kept = [f for f in findings if not suppressed(f, rules, root)]
    return kept, len(findings) - len(kept)


def sort_key(f: Finding):
    return (-int(f.severity), f.verdict == "likely_false_positive", -(f.risk or 0), -CONF_RANK.get(f.confidence, 2), f.location)


def code_context(f: Finding, root: str | None, radius: int = 6) -> str:
    if not (root and f.file and f.line and os.path.isdir(root)):
        return ""
    try:
        lines = Path(root, f.file).read_text("utf-8", "replace").splitlines()
    except OSError:
        return ""
    lo, hi = max(0, f.line - 1 - radius), min(len(lines), f.line + radius)
    return redact("\n".join(f"{i + 1:>5} {'>' if i + 1 == f.line else ' '} {lines[i]}" for i in range(lo, hi)))


def compare_baseline(findings: list[Finding], baseline_path: str) -> tuple[list[Finding], int]:
    """Mark findings that already existed in a previous JSON report. Returns (new_only, fixed_count)."""
    try:
        old = json.loads(Path(baseline_path).read_text())
    except (OSError, ValueError):
        return findings, 0
    old_fps = {x.get("fingerprint") for x in old.get("findings", [])}
    new_fps = {f.fingerprint() for f in findings}
    for f in findings:
        if f.fingerprint() not in old_fps:
            f.tags = list(dict.fromkeys(f.tags + ["new"]))
    return [f for f in findings if "new" in f.tags], len(old_fps - new_fps)


def clamp_ai_severity(original: Severity, proposed: Severity) -> Severity:
    """The AI may raise severity freely but lower it by at most one level, so prompt-injected code
    comments can't make a real critical issue vanish from the top of the report."""
    return proposed if proposed >= original else max(proposed, Severity(max(0, original - 1)))
