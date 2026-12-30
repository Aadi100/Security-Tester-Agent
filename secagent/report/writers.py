"""Report writers: JSON (machine), SARIF 2.1.0 (GitHub code scanning / IDEs), HTML (people), Markdown (PR comments)."""
from __future__ import annotations

import html
import json
import os
import re

from .. import __version__
from .. import compliance, owasp
from ..models import ScanResult, Severity

SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note"}
SEC_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0", Severity.INFO: "0.0"}


def to_json(r: ScanResult) -> dict:
    return {
        "tool": {"name": "secagent", "version": __version__},
        "target": {"raw": r.target.raw, "kind": r.target.kind, "platform": r.target.platform, "url": r.target.url},
        "level": r.level.name.lower(), "started": r.started, "finished": r.finished, "ai_used": r.ai_used,
        "score": r.score(), "grade": r.grade(), "counts": r.counts(), "summary": r.summary, "notes": r.notes,
        "plan": r.plan, "engines": [vars(x) for x in r.runs], "findings": [f.to_dict() for f in r.findings],
        "owasp": owasp.coverage(r), "chains": r.chains, "compliance": compliance.coverage(r),
    }


def to_sarif(r: ScanResult) -> dict:
    rules, results, seen = [], [], {}
    for f in r.findings:
        if f.rule_id not in seen:
            seen[f.rule_id] = len(rules)
            rules.append({
                "id": f.rule_id, "name": re.sub(r"[^A-Za-z0-9]", "", f.title.title())[:60] or "Finding",
                "shortDescription": {"text": f.title[:200]}, "fullDescription": {"text": (f.description or f.title)[:1000]},
                "help": {"text": f.fix or "", "markdown": f.fix or ""},
                "helpUri": f.references[0] if f.references else None,
                "properties": {"tags": ["security", *f.cwe, *f.owasp][:10], "security-severity": SEC_SEVERITY[f.severity]},
            })
        loc: dict = {}
        if f.file:
            phys = {"artifactLocation": {"uri": f.file.replace(os.sep, "/")}}
            if f.line:
                phys["region"] = {"startLine": max(1, f.line)}
            loc = {"physicalLocation": phys}
        else:
            loc = {"physicalLocation": {"artifactLocation": {"uri": f.location or r.target.raw}}}
        res = {"ruleId": f.rule_id, "ruleIndex": seen[f.rule_id], "level": SARIF_LEVEL[f.severity],
               "message": {"text": f"{f.title}. {f.fix}"[:1000]}, "locations": [loc],
               "partialFingerprints": {"secagent/v1": f.fingerprint()},
               "properties": {"engines": f.engines, "confidence": f.confidence, "verdict": f.verdict}}
        if f.verdict == "likely_false_positive":
            res["suppressions"] = [{"kind": "external", "justification": "AI triage: likely false positive"}]
        results.append(res)
    for rule in rules:
        if rule["helpUri"] is None:
            del rule["helpUri"]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "secagent", "version": __version__, "informationUri": "https://owasp.org/Top10/2025/",
                                          "rules": rules}},
                      "results": results}]}


def to_markdown(r: ScanResult, limit: int = 50) -> str:
    c = r.counts()
    lines = [f"## secagent: {r.grade()} ({r.score()}/100)", "", r.summary, "",
             "| Critical | High | Medium | Low | Info |", "|---|---|---|---|---|",
             f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {c['info']} |", ""]
    if r.chains:
        lines += ["### Attack paths", ""]
        for ch in r.chains:
            lines.append(f"- **{ch['severity'].upper()}** {ch['title']}: " + " → ".join(st['title'] for st in ch["steps"]) + f"  \n  Break it: {ch['fix']}")
        lines += ["", "### Findings", ""]
    for f in r.findings[:limit]:
        fp = " _(likely false positive)_" if f.verdict == "likely_false_positive" else ""
        lines.append(f"- **{f.severity.label.upper()}** {f.title} — `{f.location}`{fp}  \n  Fix: {f.fix}")
    if len(r.findings) > limit:
        lines.append(f"\n…and {len(r.findings) - limit} more in the full report.")
    lines += owasp.markdown(r)
    lines += compliance.markdown(r)
    return "\n".join(lines) + "\n"


CSS = """
:root{--bg:#0f1115;--card:#171a21;--ink:#e8eaf0;--muted:#9aa3b2;--line:#262b36;--crit:#ff4d6d;--high:#ff8c42;--med:#f5c542;--low:#4dabf7;--info:#8892a6;--ok:#3ecf8e}
@media (prefers-color-scheme: light){:root{--bg:#f6f7fb;--card:#fff;--ink:#141821;--muted:#5b6475;--line:#e3e6ee}}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
.wrap{max-width:1100px;margin:0 auto;padding:32px 20px}h1{font-size:24px;margin:0 0 4px}.sub{color:var(--muted)}
.top{display:grid;grid-template-columns:160px 1fr;gap:20px;margin:24px 0}.grade{background:var(--card);border:1px solid var(--line);border-radius:14px;
display:flex;flex-direction:column;align-items:center;justify-content:center;padding:18px}.grade b{font-size:56px;line-height:1}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}.counts{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}
.pill{border-radius:999px;padding:4px 12px;font-weight:600;font-size:13px;border:1px solid var(--line)}
.s-ok{color:var(--ok)}.s-critical{color:var(--crit)}.s-high{color:var(--high)}.s-medium{color:var(--med)}.s-low{color:var(--low)}.s-info{color:var(--info)}
.f{border-left:4px solid var(--line);margin:12px 0}.f.critical{border-left-color:var(--crit)}.f.high{border-left-color:var(--high)}
.f.medium{border-left-color:var(--med)}.f.low{border-left-color:var(--low)}.f summary{cursor:pointer;list-style:none;display:flex;gap:10px;align-items:baseline}
.f summary::-webkit-details-marker{display:none}.loc{color:var(--muted);font-family:ui-monospace,Menlo,monospace;font-size:13px;word-break:break-all}
pre{background:rgba(127,127,127,.12);padding:10px;border-radius:8px;overflow:auto;font-size:12.5px}
.tags span{font-size:12px;color:var(--muted);margin-right:8px}table{width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left}.fp{opacity:.6}
input{width:100%;padding:9px 12px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--ink);margin:8px 0 4px}
"""


def to_html(r: ScanResult) -> str:
    e = html.escape
    c = r.counts()
    color = "var(--ok)" if r.score() >= 75 else "var(--med)" if r.score() >= 55 else "var(--crit)"
    parts = [f"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
             f"<title>secagent report: {e(r.target.raw)}</title><style>{CSS}</style></head><body><div class=wrap>",
             f"<h1>Security report</h1><div class=sub>{e(r.target.describe())} · level {e(r.level.name.lower())} · {e(r.finished)}"
             f"{' · AI triage on' if r.ai_used else ''}</div>",
             f"<div class=top><div class=grade><b style='color:{color}'>{r.grade()}</b><span class=sub>{r.score()}/100</span></div>"
             f"<div class=card><div>{e(r.summary)}</div><div class=counts>"]
    for k in ("critical", "high", "medium", "low", "info"):
        parts.append(f"<span class='pill s-{k}'>{c[k]} {k}</span>")
    parts.append("</div></div></div>")
    if r.notes:
        parts.append("<div class=card><b>Notes</b><ul>" + "".join(f"<li>{e(n)}</li>" for n in r.notes) + "</ul></div>")
    if r.chains:
        parts.append("<h2>Attack paths</h2>")
        for ch in r.chains:
            steps = "".join(f"<li><span class='s-{e(st['severity'])}'>{e(st['severity'])}</span> {e(st['title'])} <span class=loc>{e(st['location'])}</span></li>"
                            for st in ch["steps"])
            parts.append(f"<div class='card f {e(ch['severity'])}' style='margin:12px 0'><b class='s-{e(ch['severity'])}'>{e(ch['severity'].upper())}</b> "
                         f"<b>{e(ch['title'])}</b><p class=sub>{e(ch['why'])}</p><ol>{steps}</ol><p><b>Break it:</b> {e(ch['fix'])}</p></div>")
    parts.append("<h2>Findings</h2><input id=q placeholder='Filter findings (text, severity, file, CWE)...' oninput=flt()>")
    for i, f in enumerate(r.findings):
        sev = f.severity.label
        fp = " fp" if f.verdict == "likely_false_positive" else ""
        meta = [*f.cwe, *f.owasp, f"engines: {', '.join(f.engines)}", f"confidence: {f.confidence}"]
        if f.risk is not None:
            meta.append(f"risk {f.risk}/100" + (f" ({'; '.join(f.risk_why)})" if f.risk_why else ""))
        if f.verdict:
            meta.append(f"AI: {f.verdict.replace('_', ' ')}")
        if f.cve:
            meta.append(f.cve)
        body = [f"<p>{e(f.description)}</p>" if f.description else "",
                f"<p><b>Fix:</b> {e(f.fix)}</p>" if f.fix else "",
                f"<pre>{e(f.evidence)}</pre>" if f.evidence else "",
                f"<details><summary><b>Suggested patch</b></summary><pre>{e(f.patch)}</pre></details>" if f.patch else "",
                f"<p class=sub>{e(f.ai_notes)}</p>" if f.ai_notes else "",
                "<div class=tags>" + "".join(f"<span>{e(m)}</span>" for m in meta) + "</div>",
                "".join(f"<div><a href='{e(u)}' rel=noreferrer target=_blank>{e(u)}</a></div>" for u in f.references[:3]
                        if u.startswith(("https://", "http://")))]
        parts.append(f"<details class='card f {sev}{fp}' data-s='{e((f.title + ' ' + sev + ' ' + f.location + ' ' + ' '.join(f.cwe)).lower())}'"
                     f"{' open' if i < 3 and f.severity >= Severity.HIGH else ''}><summary><span class='pill s-{sev}'>{sev}</span>"
                     f"<b>{e(f.title)}</b></summary><div class=loc>{e(f.location)}</div>{''.join(body)}</details>")
    if not r.findings:
        parts.append("<div class=card>No findings. That only means these engines found nothing; it is not a guarantee.</div>")
    for lst in owasp.coverage(r):
        parts.append(f"<h2>{e(lst['title'])}</h2><div class=card><p class=sub>{lst['checked']} of {lst['total']} categories checked, "
                     f"{lst['with_issues']} with issues.</p><table><tr><th>Category</th><th>Result</th><th>Checked by</th></tr>")
        for c in lst["categories"]:
            res = {"issues": f"<span class='pill s-{c['worst']}'>{c['findings']} issue(s)</span>", "checked": "<span class=s-ok>Checked, nothing found</span>",
                   "manual": "Needs a person to review", "not-checked": "Not checked"}[c["status"]]
            adv = f"<div class=sub>{e(c['advice'])}</div>" if c.get("advice") else ""
            parts.append(f"<tr><td><b>{e(c['label'])}</b> {e(c['name'])}</td><td>{res}{adv}</td><td class=sub>{e(', '.join(c['engines']))}</td></tr>")
        parts.append("</table></div>")
    parts.append("<h2>Engines</h2><div class=card><table><tr><th>Engine</th><th>Status</th><th>Findings</th><th>Time</th><th>Why / note</th></tr>")
    reasons = {p["engine"]: p["reason"] for p in r.plan}
    for run in r.runs:
        parts.append(f"<tr><td>{e(run.engine)}</td><td>{e(run.status)}</td><td>{run.findings}</td><td>{run.seconds:.1f}s</td>"
                     f"<td>{e(run.message or reasons.get(run.engine, ''))}</td></tr>")
    parts.append("</table></div><p class=sub>Generated by secagent " + __version__ + ". Use only on systems you own or are authorized to test.</p>")
    parts.append("<script>function flt(){var q=document.getElementById('q').value.toLowerCase();"
                 "document.querySelectorAll('.f').forEach(function(d){d.style.display=d.dataset.s.indexOf(q)>=0?'':'none'})}</script>")
    parts.append("</div></body></html>")
    return "".join(parts)


def write_all(r: ScanResult, out_dir: str, formats=("json", "sarif", "html", "md")) -> dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    paths = {}
    if "json" in formats:
        paths["json"] = os.path.join(out_dir, "report.json")
        with open(paths["json"], "w") as fh:
            json.dump(to_json(r), fh, indent=2)
    if "sarif" in formats:
        paths["sarif"] = os.path.join(out_dir, "report.sarif")
        with open(paths["sarif"], "w") as fh:
            json.dump(to_sarif(r), fh, indent=2)
    if "html" in formats:
        paths["html"] = os.path.join(out_dir, "report.html")
        with open(paths["html"], "w") as fh:
            fh.write(to_html(r))
    if "md" in formats:
        paths["md"] = os.path.join(out_dir, "report.md")
        with open(paths["md"], "w") as fh:
            fh.write(to_markdown(r))
    if "html" in formats and r.findings is not None and not r.incomplete:
        for key in compliance.ORDER:      # one printable evidence report per framework
            paths[f"compliance-{key}"] = os.path.join(out_dir, f"compliance-{key}.html")
            with open(paths[f"compliance-{key}"], "w") as fh:
                fh.write(compliance.to_html(r, key))
    return paths
