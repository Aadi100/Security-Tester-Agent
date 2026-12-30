"""Compare two scans of the same target: which findings are new, which were fixed, which are still open.

Findings are matched by their fingerprint (see Finding.fingerprint), which ignores wording changes and engine
order, so a rescan only flags what really changed.
"""
from __future__ import annotations

import json
from pathlib import Path

SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def load_report(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"{path} is not a secagent report.json")
    return data


def _fp(f: dict) -> str:
    return f.get("fingerprint") or f"{f.get('rule_id')}|{f.get('location')}"


def brief(f: dict) -> dict:
    """The parts of a finding that are safe to put in an alert: no evidence, no code, no patch."""
    return {"fingerprint": _fp(f), "severity": f.get("severity", "info"), "title": str(f.get("title", ""))[:200],
            "location": str(f.get("location", ""))[:300], "rule_id": f.get("rule_id", "")}


def diff_findings(old: list[dict], new: list[dict]) -> dict:
    old_by = {_fp(f): f for f in old}
    new_by = {_fp(f): f for f in new}
    added = [brief(new_by[k]) for k in new_by if k not in old_by]
    fixed = [brief(old_by[k]) for k in old_by if k not in new_by]
    rank = lambda x: (-SEV_ORDER.get(x["severity"], 0), x["title"])
    added.sort(key=rank)
    fixed.sort(key=rank)
    count = lambda items: {s: sum(1 for x in items if x["severity"] == s) for s in SEV_ORDER if any(x["severity"] == s for x in items)}
    return {"new": added, "fixed": fixed, "still_open": sum(1 for k in new_by if k in old_by),
            "new_counts": count(added), "fixed_counts": count(fixed)}


# new subdomains and newly open ports are worth an alert whatever their severity: that's what "watch for changes" means
CHANGE_RULES = {"surface.subdomain", "surface.open-port"}


def worth_alert(items: list[dict], min_sev: str, changes: bool = True) -> list[dict]:
    """New findings at min_sev or worse, plus new subdomains and open ports when changes is on."""
    picked = at_least(items, min_sev)
    if changes:
        seen = {x["fingerprint"] for x in picked}
        picked += [x for x in items if x.get("rule_id") in CHANGE_RULES and x["fingerprint"] not in seen]
    return picked


def at_least(items: list[dict], min_sev: str) -> list[dict]:
    floor = SEV_ORDER.get(min_sev, 3)
    return [x for x in items if SEV_ORDER.get(x["severity"], 0) >= floor]


def format_text(d: dict, limit: int = 30) -> str:
    lines = [f"{len(d['new'])} new, {len(d['fixed'])} fixed, {d['still_open']} still open."]
    if d["new"]:
        lines.append("\nNew:")
        lines += [f"  [{x['severity']}] {x['title']} ({x['location']})" for x in d["new"][:limit]]
        if len(d["new"]) > limit:
            lines.append(f"  … and {len(d['new']) - limit} more")
    if d["fixed"]:
        lines.append("\nFixed:")
        lines += [f"  [{x['severity']}] {x['title']} ({x['location']})" for x in d["fixed"][:limit]]
        if len(d["fixed"]) > limit:
            lines.append(f"  … and {len(d['fixed']) - limit} more")
    return "\n".join(lines)

