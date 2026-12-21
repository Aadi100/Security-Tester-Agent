"""Built-in code checks: leaked secrets, risky code patterns and infrastructure-as-code mistakes.

These are fast pattern rules so the agent works on a machine with nothing else installed. When
Semgrep/Opengrep, Gitleaks or Checkov are present the planner runs them too and triage merges
duplicates; the professional engines are deeper, these keep the floor high.
"""
from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from ..models import Finding, Severity
from .base import Engine, ScanContext, rel

A01, A02, A03, A04, A05, A07, A08 = (
    "A01:2025 Broken Access Control", "A02:2025 Security Misconfiguration", "A03:2025 Software Supply Chain Failures",
    "A04:2025 Cryptographic Failures", "A05:2025 Injection", "A07:2025 Authentication Failures",
    "A08:2025 Software or Data Integrity Failures")

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next",
             ".nuxt", "target", ".gradle", ".idea", ".tox", "bower_components", "Pods", ".terraform", "coverage",
             "secagent-report"}
MAX_FILE = 1_500_000
TEXT_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php", ".cs", ".c",
            ".cc", ".cpp", ".h", ".hpp", ".rs", ".swift", ".m", ".scala", ".sh", ".bash", ".ps1", ".yml", ".yaml",
            ".json", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml", ".tf", ".tfvars", ".hcl",
            ".html", ".vue", ".svelte", ".sql", ".gradle", ".txt", ".md", ".dockerfile", ".plist", ".smali"}


def iter_files(root: str, exts: set[str] | None = None, max_files: int = 20000) -> Iterator[Path]:
    base = Path(root)
    if base.is_file():
        yield base
        return
    n = 0
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".cache")]
        for fn in filenames:
            p = Path(dirpath) / fn
            name = fn.lower()
            if exts is not None and p.suffix.lower() not in exts and name not in ("dockerfile", ".env") \
                    and not name.startswith((".env", "dockerfile")):
                continue
            try:
                if p.stat().st_size > MAX_FILE or p.is_symlink():
                    continue
            except OSError:
                continue
            n += 1
            if n > max_files:
                return
            yield p


def read_text(p: Path) -> str | None:
    try:
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")


# ---------------------------------------------------------------- secrets

@dataclass
class SecretRule:
    id: str
    title: str
    regex: re.Pattern
    severity: Severity = Severity.HIGH


def _r(p: str) -> re.Pattern:
    return re.compile(p)


SECRET_RULES = [
    SecretRule("aws-access-key", "AWS access key ID", _r(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    SecretRule("aws-secret-key", "AWS secret access key",
               _r(r"(?i)aws(.{0,20})?(secret|sk)[^\n]{0,20}['\"=:\s]([A-Za-z0-9/+]{40})\b"), Severity.CRITICAL),
    SecretRule("github-token", "GitHub token", _r(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"), Severity.CRITICAL),
    SecretRule("gitlab-token", "GitLab token", _r(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), Severity.CRITICAL),
    SecretRule("slack-token", "Slack token", _r(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    SecretRule("slack-webhook", "Slack webhook URL", _r(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"), Severity.MEDIUM),
    SecretRule("stripe-live", "Stripe live secret key", _r(r"\b(sk|rk)_live_[A-Za-z0-9]{20,}\b"), Severity.CRITICAL),
    SecretRule("google-api-key", "Google API key", _r(r"\bAIza[0-9A-Za-z_-]{35}\b"), Severity.MEDIUM),
    SecretRule("openai-key", "OpenAI API key", _r(r"\bsk-(proj-)?[A-Za-z0-9_-]{40,}\b"), Severity.CRITICAL),
    SecretRule("anthropic-key", "Anthropic API key", _r(r"\bsk-ant-[A-Za-z0-9_-]{40,}\b"), Severity.CRITICAL),
    SecretRule("sendgrid-key", "SendGrid API key", _r(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    SecretRule("twilio-key", "Twilio API key", _r(r"\bSK[0-9a-fA-F]{32}\b"), Severity.MEDIUM),
    SecretRule("npm-token", "npm token", _r(r"\bnpm_[A-Za-z0-9]{36}\b"), Severity.CRITICAL),
    SecretRule("private-key", "Private key", _r(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----"), Severity.CRITICAL),
    SecretRule("jwt", "JSON Web Token", _r(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), Severity.MEDIUM),
    SecretRule("db-url-password", "Database URL with password",
               _r(r"\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqp)://[^:\s/]+:([^@\s/]{3,})@[^\s'\"]+")),
]
GENERIC_SECRET = re.compile(
    r"(?i)\b([a-z0-9_]*?(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[a-z0-9_]*)['\"]?"
    r"\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]")
PLACEHOLDER = re.compile(r"(?i)^(x+|\*+|changeme|change_me|password|secret|example|your[_-]|<|\$\{|\{\{|%\(|test|dummy|sample|placeholder|todo|null|none|xxx)")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def scan_text_for_secrets(text: str, location: str, engine: str) -> list[Finding]:
    out = []
    testy = bool(re.search(r"(^|/)(tests?|spec|fixtures?|examples?|mocks?)(/|$)", location, re.I))
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 5000:
            line = line[:5000]
        for rule in SECRET_RULES:
            m = rule.regex.search(line)
            if m:
                out.append(Finding(
                    rule_id=f"secret.{rule.id}", title=f"Hardcoded {rule.title}", severity=rule.severity if not testy else Severity.LOW,
                    engine=engine, location=f"{location}:{i}", description=f"A {rule.title} is committed in the source. "
                    "Anyone with access to the code (or the app package) can use it.",
                    evidence=line.strip()[:200], fix="Revoke and rotate this credential now, remove it from the code and git history "
                    "(git filter-repo or BFG), and load it from an environment variable or secret manager.",
                    cwe=["CWE-798"], owasp=[A07], confidence="low" if testy else "high", tags=["secret"]))
                break
        else:
            m = GENERIC_SECRET.search(line)
            if m and not PLACEHOLDER.match(m.group(2)) and entropy(m.group(2)) >= 3.0:
                out.append(Finding(
                    rule_id="secret.generic", title=f"Possible hardcoded {m.group(1).lower()}", severity=Severity.MEDIUM if not testy else Severity.INFO,
                    engine=engine, location=f"{location}:{i}", description="A value that looks like a credential is written directly in the code.",
                    evidence=line.strip()[:200], fix="Move it to an environment variable or secret manager and rotate it if it is real.",
                    cwe=["CWE-798"], owasp=[A07], confidence="medium" if not testy else "low", tags=["secret"]))
    return out


# ---------------------------------------------------------------- code patterns

@dataclass
class CodeRule:
    id: str
    exts: tuple[str, ...]
    regex: re.Pattern
    title: str
    severity: Severity
    cwe: str
    owasp: str
    fix: str
    why: str


PY, JS, JAVA, PHP, GO, RB, CS, C = (".py",), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"), \
    (".java", ".kt", ".scala"), (".php",), (".go",), (".rb",), (".cs",), (".c", ".cc", ".cpp", ".h", ".hpp")

CODE_RULES = [
    # --- injection ---
    CodeRule("py-sql-format", PY, _r(r"\.execute(many)?\(\s*(f['\"]|['\"][^'\"]*['\"]\s*(%|\.format\(|\+))"),
             "SQL query built with string formatting", Severity.HIGH, "CWE-89", A05,
             "Pass values as parameters: cursor.execute(\"SELECT ... WHERE id = %s\", (user_id,)).",
             "User input inside the SQL text lets an attacker change the query (SQL injection)."),
    CodeRule("py-shell-true", PY, _r(r"subprocess\.\w+\([^)]*shell\s*=\s*True"), "subprocess with shell=True",
             Severity.HIGH, "CWE-78", A05, "Pass a list of arguments and drop shell=True.",
             "If any part of the command comes from input, an attacker can run their own commands."),
    CodeRule("py-os-system", PY, _r(r"\bos\.(system|popen)\("), "os.system/os.popen runs a shell", Severity.MEDIUM,
             "CWE-78", A05, "Use subprocess.run([...]) with an argument list.", "Shell commands built from input lead to command injection."),
    CodeRule("py-eval", PY, _r(r"(?<![\w.])(eval|exec)\(\s*(?!['\"])"), "eval/exec on dynamic input", Severity.HIGH,
             "CWE-95", A05, "Use ast.literal_eval for data, or a dispatch table instead of executing strings.",
             "Running strings as code lets attackers run anything."),
    CodeRule("py-pickle", PY, _r(r"\b(pickle|cPickle|dill|shelve)\.loads?\("), "Unsafe deserialization with pickle",
             Severity.HIGH, "CWE-502", A08, "Never unpickle untrusted data; use JSON or a schema-validated format.",
             "A crafted pickle runs code when loaded."),
    CodeRule("py-yaml-load", PY, _r(r"\byaml\.(load|load_all)\((?!.*SafeLoader)(?!.*FullLoader)"), "yaml.load without SafeLoader",
             Severity.HIGH, "CWE-502", A08, "Use yaml.safe_load().", "Full YAML loading can build arbitrary Python objects."),
    CodeRule("py-verify-false", PY, _r(r"verify\s*=\s*False"), "TLS certificate checks turned off", Severity.HIGH,
             "CWE-295", A04, "Remove verify=False; pass a CA bundle path if you use a private CA.",
             "Without certificate checks anyone on the network can intercept the connection."),
    CodeRule("py-debug", PY, _r(r"(app\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True)"), "Debug mode enabled",
             Severity.MEDIUM, "CWE-489", A02, "Read debug from an environment variable that is off in production.",
             "Debug pages leak code and settings, and the Werkzeug debugger allows code execution."),
    CodeRule("py-jwt-noverify", PY, _r(r"jwt\.decode\([^)]*(verify\s*=\s*False|verify_signature['\"]\s*:\s*False)"),
             "JWT decoded without verifying its signature", Severity.HIGH, "CWE-347", A07,
             "Always verify: jwt.decode(token, key, algorithms=[\"HS256\"]).", "Anyone can forge a token."),
    CodeRule("py-weak-hash", PY, _r(r"hashlib\.(md5|sha1)\("), "Weak hash (MD5/SHA-1)", Severity.LOW, "CWE-328", A04,
             "Use SHA-256 for integrity; for passwords use argon2, bcrypt or scrypt.",
             "MD5 and SHA-1 are broken for collision resistance and far too fast for passwords."),
    CodeRule("py-mktemp", PY, _r(r"tempfile\.mktemp\("), "Insecure temporary file", Severity.LOW, "CWE-377", A02,
             "Use tempfile.NamedTemporaryFile or mkstemp.", "mktemp has a race between naming and creating the file."),
    CodeRule("js-eval", JS, _r(r"(?<![\w.])(eval\(|new Function\()"), "eval / new Function", Severity.HIGH, "CWE-95", A05,
             "Parse data with JSON.parse; never execute strings.", "Code built from input runs with full privileges."),
    CodeRule("js-innerhtml", JS, _r(r"\.(innerHTML|outerHTML)\s*\+?=(?!\s*['\"`]\s*['\"`]?\s*;)|insertAdjacentHTML\(|document\.write\("),
             "HTML written from a variable (DOM XSS risk)", Severity.MEDIUM, "CWE-79", A05,
             "Use textContent, or sanitize with DOMPurify before inserting HTML.", "Untrusted strings inserted as HTML run scripts."),
    CodeRule("js-dangerous-html", JS, _r(r"dangerouslySetInnerHTML"), "React dangerouslySetInnerHTML", Severity.MEDIUM,
             "CWE-79", A05, "Sanitize with DOMPurify, or render as text.", "Bypasses React's automatic escaping."),
    CodeRule("js-child-exec", JS, _r(r"\b(exec|execSync)\(\s*(`[^`]*\$\{|[^)]*\+)"), "Shell command built from variables",
             Severity.HIGH, "CWE-78", A05, "Use execFile/spawn with an argument array.", "Input in a shell command allows command injection."),
    CodeRule("js-sql-template", JS, _r(r"\.(query|execute|raw)\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"), "SQL built with string interpolation",
             Severity.HIGH, "CWE-89", A05, "Use placeholders: db.query('SELECT ... WHERE id = $1', [id]).", "SQL injection."),
    CodeRule("js-tls-off", JS, _r(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
             "TLS certificate checks turned off", Severity.HIGH, "CWE-295", A04, "Remove it; trust a private CA with the `ca` option instead.",
             "Connections can be intercepted."),
    CodeRule("js-jwt-none", JS, _r(r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]"), "JWT accepts the 'none' algorithm",
             Severity.CRITICAL, "CWE-347", A07, "Allow only the algorithm you sign with, e.g. ['HS256'].", "Unsigned tokens are accepted."),
    CodeRule("js-cors-any-credentials", JS, _r(r"origin\s*:\s*(true|['\"]\*['\"])[^}]*credentials\s*:\s*true"),
             "CORS allows any origin with credentials", Severity.HIGH, "CWE-942", A01,
             "Use an explicit origin allow-list.", "Any website can make logged-in requests and read the answers."),
    CodeRule("js-postmessage-star", JS, _r(r"postMessage\([^)]*,\s*['\"]\*['\"]\)"), "postMessage to any origin", Severity.LOW,
             "CWE-345", A01, "Pass the exact target origin.", "Data can be sent to an attacker's frame."),
    CodeRule("java-sql-concat", JAVA, _r(r"(executeQuery|executeUpdate|execute|prepareStatement|createQuery)\(\s*\"[^\"]*\"\s*\+"),
             "SQL built with string concatenation", Severity.HIGH, "CWE-89", A05, "Use PreparedStatement with ? placeholders.", "SQL injection."),
    CodeRule("java-runtime-exec", JAVA, _r(r"Runtime\.getRuntime\(\)\.exec\("), "Runtime.exec", Severity.MEDIUM, "CWE-78", A05,
             "Use ProcessBuilder with a fixed program and validated arguments.", "Command injection risk."),
    CodeRule("java-deser", JAVA, _r(r"new ObjectInputStream\(|\.readObject\(\)|XMLDecoder\("), "Java native deserialization",
             Severity.HIGH, "CWE-502", A08, "Avoid native deserialization of untrusted data; use JSON with a schema, or an ObjectInputFilter.",
             "Gadget chains turn deserialization into remote code execution."),
    CodeRule("java-trust-all", JAVA, _r(r"checkServerTrusted\([^)]*\)\s*(throws[^{]*)?\{\s*\}|setHostnameVerifier\([^)]*->\s*true|ALLOW_ALL_HOSTNAME_VERIFIER"),
             "TLS certificate or hostname checks disabled", Severity.HIGH, "CWE-295", A04, "Use the default TrustManager and HostnameVerifier.",
             "Connections can be intercepted."),
    CodeRule("java-weak-hash", JAVA, _r(r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\""), "Weak hash (MD5/SHA-1)", Severity.LOW, "CWE-328", A04,
             "Use SHA-256, or a password hash (bcrypt/argon2) for passwords.", "Broken hash function."),
    CodeRule("java-ecb", JAVA, _r(r"Cipher\.getInstance\(\s*\"(AES|DES)(/ECB[^\"]*)?\"\)"), "Block cipher in ECB mode", Severity.MEDIUM, "CWE-327", A04,
             "Use AES/GCM/NoPadding with a random 12-byte IV.", "ECB leaks patterns in the data (Cipher.getInstance(\"AES\") defaults to ECB)."),
    CodeRule("php-exec-input", PHP, _r(r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)"),
             "Shell command from request input", Severity.CRITICAL, "CWE-78", A05, "Never pass request data to shell functions; use escapeshellarg and an allow-list.",
             "Direct command injection."),
    CodeRule("php-sql-input", PHP, _r(r"(mysqli?_query|->query)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)"), "SQL from request input",
             Severity.CRITICAL, "CWE-89", A05, "Use PDO prepared statements.", "Direct SQL injection."),
    CodeRule("php-include-input", PHP, _r(r"\b(include|require)(_once)?\s*\(?[^;]*\$_(GET|POST|REQUEST|COOKIE)"), "File include from request input",
             Severity.CRITICAL, "CWE-98", A05, "Map allowed names to fixed paths.", "Local/remote file inclusion."),
    CodeRule("php-unserialize", PHP, _r(r"\bunserialize\s*\("), "unserialize()", Severity.MEDIUM, "CWE-502", A08,
             "Use json_decode for untrusted data.", "Object injection."),
    CodeRule("php-eval", PHP, _r(r"\beval\s*\(\s*\$"), "eval() on a variable", Severity.HIGH, "CWE-95", A05, "Remove eval.", "Code injection."),
    CodeRule("php-echo-input", PHP, _r(r"\becho\s+[^;]*\$_(GET|POST|REQUEST|COOKIE)(?![^;]*htmlspecialchars)"), "Request input echoed into the page",
             Severity.HIGH, "CWE-79", A05, "Escape with htmlspecialchars($x, ENT_QUOTES, 'UTF-8').", "Reflected XSS."),
    CodeRule("go-tls-skip", GO, _r(r"InsecureSkipVerify\s*:\s*true"), "TLS verification disabled", Severity.HIGH, "CWE-295", A04,
             "Remove InsecureSkipVerify; add your CA to RootCAs.", "Connections can be intercepted."),
    CodeRule("go-sql-sprintf", GO, _r(r"\.(Query|Exec|QueryRow)(Context)?\([^)]*fmt\.Sprintf\("), "SQL built with fmt.Sprintf", Severity.HIGH,
             "CWE-89", A05, "Use placeholders: db.Query(\"... WHERE id = $1\", id).", "SQL injection."),
    CodeRule("go-shell", GO, _r(r"exec\.Command\(\s*\"(sh|bash|cmd|powershell)\"\s*,\s*\"(-c|/c)\""), "Shell invoked from Go", Severity.MEDIUM,
             "CWE-78", A05, "Call the program directly with an argument list.", "Command injection risk."),
    CodeRule("rb-eval", RB, _r(r"\b(eval|instance_eval|class_eval)\s*\(?\s*params"), "eval of request params", Severity.CRITICAL, "CWE-95", A05,
             "Remove eval.", "Code injection."),
    CodeRule("rb-yaml-load", RB, _r(r"YAML\.load\((?!.*permitted_classes)"), "YAML.load (unsafe in older Psych)", Severity.MEDIUM, "CWE-502", A08,
             "Use YAML.safe_load.", "Object deserialization."),
    CodeRule("rb-sql-interp", RB, _r(r"\.(where|find_by_sql|execute)\(\s*\"[^\"]*#\{"), "SQL with string interpolation", Severity.HIGH,
             "CWE-89", A05, "Use where(\"id = ?\", id) or hash conditions.", "SQL injection."),
    CodeRule("cs-sql-concat", CS, _r(r"new SqlCommand\(\s*\"[^\"]*\"\s*\+|\$\"\s*SELECT[^\"]*\{"), "SQL built with concatenation", Severity.HIGH,
             "CWE-89", A05, "Use SqlParameter / parameterized queries.", "SQL injection."),
    CodeRule("cs-binaryformatter", CS, _r(r"\bBinaryFormatter\b|\bNetDataContractSerializer\b|TypeNameHandling\.(All|Auto|Objects)"),
             "Unsafe .NET deserialization", Severity.HIGH, "CWE-502", A08, "Use System.Text.Json without type name handling.", "Remote code execution via gadgets."),
    CodeRule("cs-cert-callback", CS, _r(r"ServerCertificateValidationCallback\s*[+]?=\s*[^;]*=>\s*true"), "TLS certificate checks disabled",
             Severity.HIGH, "CWE-295", A04, "Remove the callback.", "Connections can be intercepted."),
    CodeRule("c-gets", C, _r(r"\bgets\s*\("), "gets() buffer overflow", Severity.HIGH, "CWE-242", A05, "Use fgets with the buffer size.", "Always overflowable."),
    CodeRule("c-strcpy", C, _r(r"\b(strcpy|strcat|sprintf|vsprintf)\s*\("), "Unbounded string copy", Severity.MEDIUM, "CWE-120", A05,
             "Use snprintf/strlcpy with the destination size.", "Buffer overflow if input is longer than the buffer."),
    CodeRule("any-http-endpoint-token", PY + JS + JAVA + GO + RB + PHP + CS,
             _r(r"['\"]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|schemas\.|www\.w3\.org|xmlns|example\.)[^'\"\s]+(token|key|password|login|auth)[^'\"\s]*['\"]"),
             "Credentials sent to an http:// URL", Severity.MEDIUM, "CWE-319", A04, "Use https://.", "Sent in clear text."),
]
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|<!--|--)")


def scan_code_patterns(path: Path, text: str, location: str, engine: str) -> list[Finding]:
    ext = path.suffix.lower()
    rules = [r for r in CODE_RULES if ext in r.exts]
    if not rules:
        return []
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if COMMENT.match(line) or len(line) > 3000:
            continue
        for r in rules:
            if r.regex.search(line):
                out.append(Finding(rule_id=f"code.{r.id}", title=r.title, severity=r.severity, engine=engine,
                                   location=f"{location}:{i}", description=r.why, evidence=line.strip()[:200], fix=r.fix,
                                   cwe=[r.cwe], owasp=[r.owasp], confidence="medium"))
    return out


# ---------------------------------------------------------------- IaC / CI

def scan_iac(path: Path, text: str, location: str, engine: str) -> list[Finding]:
    name = path.name.lower()
    out: list[Finding] = []

    def F(rule, title, sev, line, why, fix, cwe, owasp=A02, ev="", conf="high"):
        out.append(Finding(rule_id=f"iac.{rule}", title=title, severity=sev, engine=engine,
                           location=f"{location}:{line}" if line else location, description=why, fix=fix,
                           cwe=[cwe], owasp=[owasp], evidence=ev, confidence=conf))

    lines = text.splitlines()

    def find(rx: str) -> tuple[int, str] | None:
        c = re.compile(rx, re.I)
        for i, l in enumerate(lines, 1):
            if c.search(l) and not COMMENT.match(l):
                return i, l.strip()
        return None

    if name == "dockerfile" or name.endswith(".dockerfile") or name.startswith("dockerfile."):
        if not find(r"^\s*USER\s+(?!root\b)(?!0\b)\S+"):
            F("docker-root", "Container runs as root", Severity.MEDIUM, 1,
              "If the app is compromised the attacker is root inside the container, which makes escapes easier.",
              "Add a non-root user: `RUN useradd -r app` and `USER app`.", "CWE-250")
        for i, l in enumerate(lines, 1):
            if re.match(r"^\s*FROM\s+[^\s:@]+(:latest)?(\s|$)", l, re.I) and "@sha256" not in l and not re.search(r"FROM\s+scratch", l, re.I):
                F("docker-unpinned", "Base image not pinned to a version", Severity.LOW, i,
                  "Builds silently pick up whatever ':latest' is that day (a supply-chain risk).",
                  "Pin a version tag, ideally with @sha256 digest.", "CWE-1357", A03, ev=l.strip())
            if re.search(r"(curl|wget)[^|]*\|\s*(ba)?sh", l):
                F("docker-curl-sh", "Script piped from the internet into a shell", Severity.MEDIUM, i,
                  "Whatever that URL serves at build time runs as root.", "Download, verify a checksum, then run.", "CWE-494", A08, ev=l.strip())
            if re.match(r"^\s*ENV\s+\S*(PASSWORD|SECRET|TOKEN|API_KEY)\S*[ =]\S+", l, re.I):
                F("docker-env-secret", "Secret baked into the image with ENV", Severity.HIGH, i,
                  "Image layers are readable by anyone who can pull the image.", "Use build secrets (--secret) or runtime env vars.",
                  "CWE-798", A07, ev=l.strip()[:60])
            if re.match(r"^\s*ADD\s+https?://", l, re.I):
                F("docker-add-url", "ADD downloads from a URL without verification", Severity.LOW, i,
                  "The download isn't checksum-verified.", "Use ADD --checksum=sha256:... or curl + sha256sum -c.", "CWE-494", A08)

    if name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        for rx, rule, title, sev, cwe in (
            (r"privileged:\s*true", "compose-privileged", "Service runs privileged", Severity.HIGH, "CWE-250"),
            (r"/var/run/docker\.sock", "compose-docker-sock", "Docker socket mounted into a container", Severity.HIGH, "CWE-250"),
            (r"network_mode:\s*['\"]?host", "compose-host-net", "Service uses host networking", Severity.MEDIUM, "CWE-653"),
        ):
            hit = find(rx)
            if hit:
                F(rule, title, sev, hit[0], "This gives the container control over the host if it is compromised.",
                  "Remove it unless strictly needed, and document why.", cwe, ev=hit[1])

    if path.suffix.lower() in (".yml", ".yaml") and re.search(r"^\s*kind:\s*(Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob)\b", text, re.M):
        for rx, rule, title, sev in (
            (r"privileged:\s*true", "k8s-privileged", "Kubernetes container is privileged", Severity.HIGH),
            (r"allowPrivilegeEscalation:\s*true", "k8s-priv-esc", "allowPrivilegeEscalation is true", Severity.MEDIUM),
            (r"host(Network|PID|IPC):\s*true", "k8s-host-ns", "Pod shares host namespaces", Severity.HIGH),
            (r"hostPath:", "k8s-hostpath", "Pod mounts a host path", Severity.MEDIUM),
        ):
            hit = find(rx)
            if hit:
                F(rule, title, sev, hit[0], "A compromised pod can reach the node.", "Remove it, and set securityContext: "
                  "runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true.", "CWE-250", ev=hit[1])
        if "runAsNonRoot" not in text:
            F("k8s-nonroot-missing", "Pod does not require a non-root user", Severity.LOW, None,
              "Containers may run as root.", "Add securityContext.runAsNonRoot: true.", "CWE-250", conf="medium")

    if path.suffix.lower() in (".tf", ".hcl"):
        for rx, rule, title, sev, cwe, owasp in (
            (r"acl\s*=\s*\"public-read(-write)?\"", "tf-s3-public", "S3 bucket ACL is public", Severity.HIGH, "CWE-732", A01),
            (r"block_public_(acls|policy)\s*=\s*false", "tf-s3-block-off", "S3 public access block disabled", Severity.HIGH, "CWE-732", A01),
            (r"publicly_accessible\s*=\s*true", "tf-db-public", "Database is publicly accessible", Severity.HIGH, "CWE-284", A01),
            (r"(storage_)?encrypted\s*=\s*false", "tf-unencrypted", "Storage encryption disabled", Severity.MEDIUM, "CWE-311", A04),
            (r"cidr_blocks\s*=\s*\[\s*\"0\.0\.0\.0/0\"", "tf-open-cidr", "Security rule open to the whole internet", Severity.MEDIUM, "CWE-284", A01),
        ):
            for i, l in enumerate(lines, 1):
                if re.search(rx, l) and not COMMENT.match(l):
                    window = "\n".join(lines[max(0, i - 8):i + 3])
                    if rule == "tf-open-cidr" and re.search(r"(from_port|to_port|port)\s*=\s*(22|3389|3306|5432|6379|27017|9200)\b", window):
                        F("tf-admin-port-open", "SSH/RDP/database port open to the internet", Severity.HIGH, i,
                          "Admin and database ports exposed to 0.0.0.0/0 are scanned and brute-forced constantly.",
                          "Restrict to your office/VPN range or use a bastion / SSM.", "CWE-284", A01, ev=l.strip())
                    else:
                        F(rule, title, sev, i, "This cloud resource is more exposed than it should be.",
                          "Tighten the setting and re-apply.", cwe, owasp, ev=l.strip())

    # GitHub Actions
    if ".github/workflows" in location.replace("\\", "/") and path.suffix.lower() in (".yml", ".yaml"):
        prt = find(r"pull_request_target")
        if prt and re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head", text):
            F("gha-prt-checkout", "pull_request_target checks out untrusted PR code", Severity.CRITICAL, prt[0],
              "Code from any fork runs with your repository's secrets and write token ('pwn request').",
              "Use pull_request instead, or never check out the PR head in a pull_request_target job.", "CWE-829", A08)
        for i, l in enumerate(lines, 1):
            if re.search(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|discussion)[\w.]*\.(title|body|message|name|ref|label)\b", l) \
                    or re.search(r"\$\{\{\s*github\.head_ref", l):
                F("gha-script-injection", "Untrusted event text inserted into a workflow script", Severity.HIGH, i,
                  "Anyone who opens an issue or PR can put shell commands in its title and run them in your CI.",
                  "Pass it through an env: variable and quote it (\"$TITLE\") instead of ${{ }} inside run:.", "CWE-78", A05, ev=l.strip()[:150])
            m = re.match(r"^\s*-?\s*uses:\s*([^@\s]+)@([^\s#]+)", l)
            if m and not m.group(1).startswith(("./", "actions/", "github/", "docker://")) and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                F("gha-unpinned-action", f"Third-party action {m.group(1)} pinned to a movable tag", Severity.MEDIUM, i,
                  "Tags can be moved to malicious code; this happened to trivy-action and tj-actions in 2025-2026.",
                  "Pin to the full commit SHA (uses: owner/action@<40-char sha> # vX.Y).", "CWE-1357", A03, ev=l.strip())
        if re.search(r"permissions:\s*write-all", text):
            hit = find(r"permissions:\s*write-all")
            F("gha-write-all", "Workflow token has write-all permissions", Severity.MEDIUM, hit[0] if hit else None,
              "A compromised step can push code or releases.", "Set `permissions: contents: read` and grant more per job.", "CWE-250", A01)
    return out


class BuiltinCode(Engine):
    name = "builtin-code"
    kinds = ("codebase",)
    builtin = True
    weight = 2
    description = "Built-in rules: secrets, injection/deserialization/crypto patterns in 8 language families, Docker/K8s/Terraform/GitHub Actions"

    def run(self, ctx: ScanContext) -> list[Finding]:
        root = ctx.target.path
        out: list[Finding] = []
        for p in iter_files(root, TEXT_EXT):
            text = read_text(p)
            if text is None:
                continue
            loc = rel(str(p), root if os.path.isdir(root) else os.path.dirname(root))
            if not p.name.endswith((".lock", "-lock.json")) and p.suffix.lower() not in (".md",):
                out += scan_text_for_secrets(text, loc, self.name)
            out += scan_code_patterns(p, text, loc, self.name)
            out += scan_iac(p, text, loc, self.name)
        return out
