"""Built-in dependency (SCA) check: read lockfiles and ask the free OSV.dev database for known vulnerabilities.

Only package names, versions and ecosystems are sent to api.osv.dev, never code. Use --offline to skip.
"""
from __future__ import annotations

import json
import re
import tomllib
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, Severity
from .base import Engine, ScanContext, rel
from .builtin_code import iter_files

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
A03 = "A03:2025 Software Supply Chain Failures"


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    source: str


def _clean(v: str) -> str:
    return v.strip().lstrip("=v^~ ").split(",")[0].strip()


def parse_manifest(path: Path, root: str) -> list[Package]:
    name = path.name
    src = rel(str(path), root)
    text = path.read_text("utf-8", "replace")
    pk: list[Package] = []
    try:
        if name.startswith("requirements") and name.endswith(".txt"):
            for line in text.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([^\s;#]+)", line)
                if m:
                    pk.append(Package("PyPI", re.sub(r"\[.*\]", "", m.group(1)), m.group(2), src))
        elif name == "Pipfile.lock":
            data = json.loads(text)
            for sec in ("default", "develop"):
                for n, info in (data.get(sec) or {}).items():
                    if isinstance(info, dict) and str(info.get("version", "")).startswith("=="):
                        pk.append(Package("PyPI", n, info["version"][2:], src))
        elif name in ("poetry.lock", "uv.lock", "Cargo.lock"):
            data = tomllib.loads(text)
            eco = "crates.io" if name == "Cargo.lock" else "PyPI"
            for p in data.get("package", []):
                if p.get("name") and p.get("version"):
                    pk.append(Package(eco, p["name"], p["version"], src))
        elif name == "package-lock.json" or name == "npm-shrinkwrap.json":
            data = json.loads(text)
            if "packages" in data:
                for key, info in data["packages"].items():
                    if key and info.get("version") and not info.get("link"):
                        pk.append(Package("npm", info.get("name") or key.split("node_modules/")[-1], info["version"], src))
            else:
                def walk(deps):
                    for n, info in (deps or {}).items():
                        if info.get("version"):
                            pk.append(Package("npm", n, info["version"], src))
                        walk(info.get("dependencies"))
                walk(data.get("dependencies"))
        elif name == "yarn.lock":
            cur = None
            for line in text.splitlines():
                if line and not line.startswith(" ") and line.rstrip().endswith(":"):
                    first = line.strip().rstrip(":").split(",")[0].strip().strip('"')
                    cur = first.rsplit("@", 1)[0] if first.count("@") >= 1 and not first.startswith("@") or first.count("@") >= 2 else first
                elif cur and re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line):
                    pk.append(Package("npm", cur, re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line).group(1), src))
                    cur = None
        elif name == "pnpm-lock.yaml":
            for m in re.finditer(r"^\s{2}/?'?(@?[^@\s'/][^@\s']*(?:/[^@\s']+)?)@(\d[^\s:'(]*)", text, re.M):
                pk.append(Package("npm", m.group(1), m.group(2), src))
        elif name == "go.mod":
            for m in re.finditer(r"^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]{2,}/[^\s]+)\s+(v[^\s]+)", text, re.M):
                pk.append(Package("Go", m.group(1), m.group(2), src))
        elif name == "Gemfile.lock":
            in_specs = False
            for line in text.splitlines():
                if line.strip() == "specs:":
                    in_specs = True
                    continue
                m = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$", line)
                if in_specs and m:
                    pk.append(Package("RubyGems", m.group(1), m.group(2), src))
                elif line and not line.startswith(" "):
                    in_specs = False
        elif name == "composer.lock":
            data = json.loads(text)
            for p in (data.get("packages") or []) + (data.get("packages-dev") or []):
                pk.append(Package("Packagist", p["name"], _clean(p.get("version", "")), src))
        elif name == "pom.xml":
            root_el = ET.fromstring(text)
            ns = {"m": root_el.tag.split("}")[0].strip("{")} if root_el.tag.startswith("{") else {}
            q = (lambda t: f"m:{t}") if ns else (lambda t: t)
            for dep in root_el.iter(("{%s}dependency" % ns["m"]) if ns else "dependency"):
                g, a, v = (dep.findtext(q(x), namespaces=ns) for x in ("groupId", "artifactId", "version"))
                if g and a and v and "${" not in v:
                    pk.append(Package("Maven", f"{g}:{a}", v, src))
        elif name.endswith(".csproj") or name == "packages.config":
            for m in re.finditer(r'(?:PackageReference|package)\s+(?:Include|id)="([^"]+)"\s+[Vv]ersion="([^"]+)"', text):
                pk.append(Package("NuGet", m.group(1), m.group(2), src))
    except (ValueError, KeyError, ET.ParseError, tomllib.TOMLDecodeError, AttributeError):
        pass
    return [p for p in pk if p.version and re.match(r"^v?\d", p.version)]


MANIFESTS = {"requirements.txt", "Pipfile.lock", "poetry.lock", "uv.lock", "Cargo.lock", "package-lock.json",
             "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "go.mod", "Gemfile.lock", "composer.lock", "pom.xml",
             "packages.config"}


def find_packages(root: str) -> list[Package]:
    out: list[Package] = []
    for p in iter_files(root, None):
        n = p.name
        if n in MANIFESTS or (n.startswith("requirements") and n.endswith(".txt")) or n.endswith(".csproj"):
            out += parse_manifest(p, root)
    # dedupe
    return list(dict.fromkeys(out))


def _post(url: str, payload: dict, timeout=30) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def _get(url: str, timeout=30) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read())


def osv_severity(v: dict) -> Severity:
    ds = (v.get("database_specific") or {}).get("severity")
    if ds:
        return Severity.parse(ds)
    for aff in v.get("affected", []):
        s = (aff.get("ecosystem_specific") or {}).get("severity") or (aff.get("database_specific") or {}).get("severity")
        if s:
            return Severity.parse(s)
    for s in v.get("severity", []):
        score = s.get("score", "")
        m = re.match(r"^(\d+(\.\d+)?)$", str(score))
        if m:
            return Severity.parse(float(m.group(1)))
        if "CVSS:3" in score or "CVSS:4" in score:
            # rough: network + no privileges + high impact => high
            hi = score.count(":H")
            return Severity.CRITICAL if hi >= 3 and "AV:N" in score and "PR:N" in score else Severity.HIGH if hi >= 2 else Severity.MEDIUM
    return Severity.MEDIUM


def fixed_version(v: dict, pkg: Package) -> str | None:
    for aff in v.get("affected", []):
        if (aff.get("package") or {}).get("name", "").lower() != pkg.name.lower():
            continue
        for r in aff.get("ranges", []):
            for ev in r.get("events", []):
                if "fixed" in ev:
                    return ev["fixed"]
    return None


def vuln_to_finding(v: dict, pkg: Package, engine: str) -> Finding:
    aliases = v.get("aliases") or []
    cve = next((a for a in aliases if a.startswith("CVE-")), None) or v.get("id")
    fixed = fixed_version(v, pkg)
    cwes = [c for c in (v.get("database_specific") or {}).get("cwe_ids", [])][:3]
    return Finding(
        rule_id=f"dep.{v.get('id')}", title=f"{pkg.name} {pkg.version}: {v.get('summary') or cve}",
        severity=osv_severity(v), engine=engine, location=pkg.source,
        description=(v.get("details") or v.get("summary") or "")[:800],
        fix=(f"Upgrade {pkg.name} to {fixed} or later." if fixed else f"No fixed release listed yet; check {pkg.name}'s advisory for workarounds."),
        cwe=cwes, owasp=[A03], confidence="high", cve=cve, package=pkg.name, installed_version=pkg.version, fixed_version=fixed,
        references=[f"https://osv.dev/vulnerability/{v.get('id')}"], tags=["dependency", pkg.ecosystem])


class BuiltinDeps(Engine):
    name = "builtin-deps"
    kinds = ("codebase",)
    builtin = True
    weight = 2
    description = "Reads lockfiles for 8 ecosystems and checks them against OSV.dev (needs internet)"

    def run(self, ctx: ScanContext, query=None, fetch=None) -> list[Finding]:
        if ctx.offline:
            ctx.log("  [builtin-deps] offline mode: skipping OSV lookup")
            return []
        query = query or (lambda payload: _post(OSV_BATCH, payload))
        fetch = fetch or (lambda vid: _get(OSV_VULN + vid))
        pkgs = find_packages(ctx.target.path)
        if not pkgs:
            return []
        ctx.log(f"  [builtin-deps] checking {len(pkgs)} packages against OSV.dev")
        hits: list[tuple[Package, str]] = []
        for i in range(0, len(pkgs), 500):
            chunk = pkgs[i:i + 500]
            res = query({"queries": [{"package": {"ecosystem": p.ecosystem, "name": p.name}, "version": p.version} for p in chunk]})
            for p, r in zip(chunk, res.get("results", [])):
                for v in r.get("vulns", []) or []:
                    hits.append((p, v["id"]))
        cache: dict[str, dict] = {}
        out = []
        for p, vid in hits[:400]:
            if vid not in cache:
                try:
                    cache[vid] = fetch(vid)
                except Exception:
                    cache[vid] = {"id": vid, "summary": vid}
            out.append(vuln_to_finding(cache[vid], p, self.name))
        return out
