"""Core data types shared by every engine, the brain and the reports."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: Any) -> "Severity":
        if isinstance(value, Severity):
            return value
        if isinstance(value, (int, float)):
            # CVSS-style numeric score
            v = float(value)
            if v >= 9.0:
                return cls.CRITICAL
            if v >= 7.0:
                return cls.HIGH
            if v >= 4.0:
                return cls.MEDIUM
            if v > 0:
                return cls.LOW
            return cls.INFO
        s = str(value or "").strip().lower()
        aliases = {
            "critical": cls.CRITICAL, "crit": cls.CRITICAL,
            "high": cls.HIGH, "error": cls.HIGH,
            "medium": cls.MEDIUM, "moderate": cls.MEDIUM, "warning": cls.MEDIUM, "med": cls.MEDIUM,
            "low": cls.LOW, "note": cls.LOW, "negligible": cls.LOW,
            "info": cls.INFO, "informational": cls.INFO, "unknown": cls.LOW, "none": cls.INFO,
        }
        return aliases.get(s, cls.LOW)

    @property
    def label(self) -> str:
        return self.name.lower()


class Level(IntEnum):
    """How intrusive a scan may be. Higher levels need more proof of authorization."""
    PASSIVE = 0   # reads only what any visitor sees; no scope file needed
    SAFE = 1      # non-destructive probes (exposed files, crawl + passive rules); needs a scope entry
    ACTIVE = 2    # sends test inputs (DAST); needs a scope entry, ownership proof and an explicit flag

    @classmethod
    def parse(cls, value: str) -> "Level":
        try:
            return cls[str(value).upper()]
        except KeyError as exc:
            raise ValueError(f"unknown level {value!r}; use passive, safe or active") from exc


TARGET_KINDS = ("url", "codebase", "desktop", "mobile", "container", "cloud", "host", "domain")


@dataclass
class Target:
    raw: str
    kind: str                     # one of TARGET_KINDS
    path: str | None = None       # local path for files/dirs (after clone/extract)
    url: str | None = None        # for web targets
    host: str | None = None
    platform: str | None = None   # android / ios / windows / linux / macos / electron
    meta: dict = field(default_factory=dict)

    def describe(self) -> str:
        extra = f" ({self.platform})" if self.platform else ""
        return f"{self.kind}{extra}: {self.url or self.path or self.raw}"


_SECRET_RE = re.compile(
    r"(?i)(AKIA[0-9A-Z]{12,}|ghp_[A-Za-z0-9]{20,}|xox[abpr]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{16,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?<=[=:\"' ])[A-Za-z0-9+/_-]{32,}={0,2})"
)


def redact(text: str | None, keep: int = 4) -> str:
    """Hide anything that looks like a credential, keeping a few leading characters."""
    if not text:
        return ""

    def _mask(m: re.Match) -> str:
        s = m.group(0)
        if s.startswith("-----BEGIN"):
            return "-----BEGIN [REDACTED] PRIVATE KEY-----"
        return s[:keep] + "*" * min(12, max(4, len(s) - keep))

    return _SECRET_RE.sub(_mask, text)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    engine: str
    location: str = ""            # "path/to/file.py:42" or a URL
    description: str = ""
    evidence: str = ""
    fix: str = ""
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    confidence: str = "medium"   # high / medium / low
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    cve: str | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    patch: str | None = None      # unified diff suggested by the AI or a fix template
    engines: list[str] = field(default_factory=list)   # filled by triage when duplicates merge
    verdict: str | None = None    # AI triage: true_positive / likely_false_positive / needs_review
    ai_notes: str | None = None
    risk: int | None = None       # 0-100, filled by risk.rank: how urgent this is here, beyond its severity
    risk_why: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.severity = Severity.parse(self.severity)
        self.evidence = redact((self.evidence or "")[:600])
        if not self.engines:
            self.engines = [self.engine]

    @property
    def file(self) -> str | None:
        if self.location and not self.location.startswith(("http://", "https://")):
            return self.location.rsplit(":", 1)[0] if re.search(r":\d+$", self.location) else self.location
        return None

    @property
    def line(self) -> int | None:
        m = re.search(r":(\d+)$", self.location or "")
        return int(m.group(1)) if m else None

    def fingerprint(self) -> str:
        """Key used to merge the same issue reported by several engines."""
        if self.cve and self.package:
            key = f"vuln|{self.cve}|{self.package.lower()}|{self.installed_version or ''}"
        elif "secret" in self.tags and self.line:
            key = f"secret|{self.file}|{self.line}"
        elif self.line:
            # same weakness on the same line = same issue, whichever engine reported it
            cwe = self.cwe[0] if self.cwe else self.rule_id.lower()
            key = f"{cwe}|{self.file}|{self.line}"
        else:
            # URLs, whole files and binaries: several different checks share a location, so keep the rule in the key
            key = f"{self.rule_id.lower()}|{self.location}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["fingerprint"] = self.fingerprint()
        return d


@dataclass
class EngineRun:
    engine: str
    status: str                   # ok / skipped / error / timeout
    seconds: float = 0.0
    findings: int = 0
    message: str = ""
    version: str | None = None


@dataclass
class ScanResult:
    target: Target
    level: Level
    findings: list[Finding]
    runs: list[EngineRun]
    plan: list[dict]
    started: str
    finished: str
    ai_used: bool = False
    notes: list[str] = field(default_factory=list)
    summary: str = ""
    chains: list[dict] = field(default_factory=list)   # attack paths: findings that together are worse (risk.chains)
    required_failures: list[str] = field(default_factory=list)   # engines the user picked by name that did not finish

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label] += 1
        return out

    def score(self) -> int:
        """0-100 security score (100 = nothing found). Simple, explainable weighting."""
        weights = {Severity.CRITICAL: 25, Severity.HIGH: 10, Severity.MEDIUM: 4, Severity.LOW: 1, Severity.INFO: 0}
        penalty = sum(weights[f.severity] for f in self.findings if f.verdict != "likely_false_positive")
        return max(0, 100 - penalty)

    @property
    def incomplete(self) -> str | None:
        """Why the scan could not run (an engine the user picked failed, or no engine finished), else None. Such a scan must never look clean."""
        if self.required_failures:
            return "the engine(s) you selected did not finish: " + "; ".join(self.required_failures)
        if any(r.status == "ok" for r in self.runs) or self.findings:
            return None
        errs = [r.message for r in self.runs if r.status in ("error", "timeout") and r.message]
        return friendly_error(errs[0], self.target) if errs else "no scanner could run on this target"

    def grade(self) -> str:
        if self.incomplete:
            return "?"
        s = self.score()
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 55 else "D" if s >= 35 else "F"


def friendly_error(msg: str, target=None) -> str:
    """Turn a low-level network error into a sentence a site owner can act on."""
    host = getattr(target, "host", None) or getattr(target, "raw", "") or "the site"
    m = msg.lower()
    if "name or service not known" in m or "nodename nor servname" in m or "getaddrinfo failed" in m or "no address associated" in m:
        return f"couldn't find {host}: the address doesn't exist or this computer can't look it up. Check the spelling."
    if "connection refused" in m:
        return f"{host} refused the connection: nothing is answering on that address and port."
    if "timed out" in m or "timeout" in m:
        return f"{host} didn't answer in time. It may be down, or blocking this computer."
    if "certificate" in m and "verify" in m:
        return f"{host} has a certificate this computer doesn't trust ({msg[:120]})."
    if "tunnel connection failed" in m or "proxy refused" in m:
        return f"the network proxy on this computer refused to connect to {host} ({msg[:120]})."
    if "network is unreachable" in m or "no route to host" in m:
        return f"this computer has no network route to {host}."
    return msg[:300]
