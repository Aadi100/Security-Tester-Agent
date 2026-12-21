"""Authorization gate.

The scanner only probes web targets the operator has listed in a scope file, and only sends
test inputs (active level) to hosts whose ownership has been proved with a DNS TXT record or a
file served at /.well-known/secagent-verify.txt.

Scope file (secagent-scope.toml), searched in the current folder, then ~/.secagent/:

    [[target]]
    host = "app.example.com"        # exact host, or "*.example.com" for subdomains
    max_level = "active"            # passive | safe | active
    expires = "2027-03-31"          # optional; the entry stops working after this date
    note = "Our staging site, approved by Jane (CTO) on 2026-12-20"
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .models import Level

HOME = Path(os.environ.get("SECAGENT_HOME", Path.home() / ".secagent"))
TOKENS_FILE = HOME / "tokens.json"
VERIFIED_FILE = HOME / "verified.json"
VERIFY_VALID_DAYS = 30
WELL_KNOWN_PATH = "/.well-known/secagent-verify.txt"


class AuthorizationError(Exception):
    pass


@dataclass
class ScopeEntry:
    host: str
    max_level: Level
    expires: dt.date | None = None
    note: str = ""

    def matches(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        pat = self.host.lower().rstrip(".")
        if pat.startswith("*."):
            base = pat[2:]
            return host == base or host.endswith("." + base)
        return host == pat

    def expired(self, today: dt.date | None = None) -> bool:
        return bool(self.expires and (today or dt.date.today()) > self.expires)


def find_scope_file(explicit: str | None = None) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser()
        if not p.exists():
            raise AuthorizationError(f"scope file not found: {explicit}")
        return p
    try:
        here = Path.cwd() / "secagent-scope.toml"
    except OSError:          # working folder was removed under us
        here = None
    for cand in filter(None, (here, HOME / "scope.toml")):
        if cand.exists():
            return cand
    return None


def load_scope(path: Path | None) -> list[ScopeEntry]:
    if not path:
        return []
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    out = []
    for item in data.get("target", []):
        host = str(item.get("host", "")).strip()
        if not host or host in ("*", "*.*") or (host.startswith("*.") and "." not in host[2:]):
            raise AuthorizationError(f"scope entry {host!r} is too broad; list your own hosts or *.yourdomain.com")
        exp = item.get("expires")
        if isinstance(exp, str):
            exp = dt.date.fromisoformat(exp)
        out.append(ScopeEntry(host=host, max_level=Level.parse(item.get("max_level", "safe")),
                              expires=exp, note=str(item.get("note", ""))))
    return out


def is_private_host(host: str) -> bool:
    if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


# ---------- ownership proof ----------

def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def _save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def registrable(host: str) -> str:
    """Best-effort parent domain (last two labels; three for common second-level suffixes)."""
    parts = host.lower().split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def token_for(host: str) -> str:
    tokens = _load(TOKENS_FILE)
    if host not in tokens:
        tokens[host] = secrets.token_hex(16)
        _save(TOKENS_FILE, tokens)
    return tokens[host]


def verification_instructions(host: str) -> str:
    tok = token_for(host)
    return (
        f"Prove you control {host} with either method, then run: secagent verify check {host}\n\n"
        f"  1. DNS: add a TXT record on {host} (or _secagent.{host}) with the value\n"
        f"       secagent-verify={tok}\n"
        f"  2. File: serve https://{host}{WELL_KNOWN_PATH} containing\n"
        f"       secagent-verify={tok}\n"
    )


def _dns_txt(name: str) -> list[str] | None:
    """Look up TXT records with whatever resolver the OS has (dnspython, dig or nslookup).

    Returns None when no resolver is available, so callers don't mistake "can't look" for "no record".
    """
    try:
        import dns.resolver  # type: ignore
        return [b"".join(r.strings).decode() for r in dns.resolver.resolve(name, "TXT")]
    except Exception:
        pass
    if shutil.which("dig"):
        out = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, timeout=15).stdout
        return [l.strip().strip('"').replace('" "', "") for l in out.splitlines() if l.strip()]
    if shutil.which("nslookup"):
        out = subprocess.run(["nslookup", "-type=TXT", name], capture_output=True, text=True, timeout=15).stdout
        return re.findall(r'"([^"]*)"', out)
    return None


def check_ownership(host: str, http_get=None) -> tuple[bool, str]:
    """Return (verified, how). http_get(url)->(status, text) can be injected for tests."""
    tok = token_for(host)
    want = f"secagent-verify={tok}"
    for name in (host, f"_secagent.{host}"):
        try:
            if any(want in r for r in (_dns_txt(name) or [])):
                return True, f"DNS TXT on {name}"
        except Exception:
            pass
    if http_get is None:
        from .net import SafeHttp
        http_get = SafeHttp(allowed_hosts={host}).get_text
    try:
        status, text = http_get(f"https://{host}{WELL_KNOWN_PATH}")
        if status == 200 and want in text:
            return True, f"file at {WELL_KNOWN_PATH}"
    except Exception:
        pass
    return False, "token not found in DNS or at the well-known file"


def record_verified(host: str, how: str) -> None:
    data = _load(VERIFIED_FILE)
    data[host] = {"how": how, "at": dt.datetime.now(dt.timezone.utc).isoformat()}
    _save(VERIFIED_FILE, data)


def is_verified(host: str) -> bool:
    rec = _load(VERIFIED_FILE).get(host)
    if not rec:
        return False
    at = dt.datetime.fromisoformat(rec["at"])
    return dt.datetime.now(dt.timezone.utc) - at < dt.timedelta(days=VERIFY_VALID_DAYS)


# ---------- the gate ----------

@dataclass
class Decision:
    level: Level
    reasons: list[str]


def authorize(host: str, requested: Level, scope: list[ScopeEntry], confirmed: bool) -> Decision:
    """Decide the highest level we may use for this host. Raises if the request can't be honored."""
    if requested == Level.PASSIVE:
        return Decision(Level.PASSIVE, ["passive checks only read what any visitor can see"])

    entry = next((e for e in scope if e.matches(host)), None)
    if not entry:
        raise AuthorizationError(
            f"{host} is not in your scope file. Add it to secagent-scope.toml (see `secagent scope init`) "
            f"to allow '{requested.name.lower()}' scans. Only list systems you own or are authorized to test.")
    if entry.expired():
        raise AuthorizationError(f"the scope entry for {host} expired on {entry.expires}")
    if requested > entry.max_level:
        raise AuthorizationError(
            f"scope allows at most '{entry.max_level.name.lower()}' for {host}, but '{requested.name.lower()}' was requested")
    if not confirmed:
        raise AuthorizationError(
            "add --i-own-this (or --authorized) to confirm you own or are authorized to test this target")
    reasons = [f"in scope via {entry.host!r}" + (f" ({entry.note})" if entry.note else "")]
    if requested == Level.ACTIVE:
        if not (is_private_host(host) or is_verified(host)):
            raise AuthorizationError(
                f"active scans need proof that you control {host}.\n" + verification_instructions(host))
        reasons.append("ownership proved" if not is_private_host(host) else "private/local host")
    return Decision(requested, reasons)


SCOPE_TEMPLATE = """# secagent scope file. Only list systems you own or have written permission to test.
# max_level: passive (read-only), safe (non-destructive probes), active (sends test inputs; needs ownership proof)

[[target]]
host = "localhost"
max_level = "active"
note = "my local dev server"

# [[target]]
# host = "staging.example.com"
# max_level = "safe"
# expires = "2027-03-31"
# note = "pentest engagement #42, approved by ..."
"""
