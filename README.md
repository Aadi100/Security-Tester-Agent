# secagent: AI-orchestrated security scanner

One command checks a **website**, a **codebase**, a **desktop app** or a **mobile app** for vulnerabilities,
leaked secrets and risky settings. It runs the professional open-source scanners that the industry relies on,
merges what they find, and (optionally) asks Claude to separate real issues from noise and write the fix.

> **Use it only on systems you own or have written permission to test.** Web scans are read-only unless you
> list the site in a scope file, and the intrusive level also needs proof that you control the domain.

The quickest start is just an address:

```
secagent myshop.com                                   # passive check of any site: nothing else needed
```

or paste it into the box on the web app's dashboard. That first check only reads what any visitor can see. When
the result is in, you can go deeper on sites you own: tick that you own it (or have written permission), and a
Safe scan runs.

```
secagent scan https://staging.myshop.com            # passive web check
secagent scan ./my-repo                               # code, dependencies, secrets, IaC, CI
secagent scan https://github.com/me/my-repo           # clones it (no code is run)
secagent scan app-release.apk                         # Android
secagent scan MyApp.ipa                               # iOS
secagent scan "C:\Program Files\MyApp"                # desktop app folder, .exe, .app, .dmg, AppImage
secagent scan docker://myimage:1.4                    # container image
secagent scan https://staging.myshop.com --level safe --i-own-this --auth secagent-auth.toml   # logged in
secagent serve                                        # web app: start scans and browse findings in a browser
secagent diff last-week/report.json today/report.json # what is new, what was fixed
```

New in round 2: **logged-in web scans** (form, JSON, bearer token, header, cookie or basic login; two test users
to catch one user reading another's data), **API spec checks** (OpenAPI/Swagger), **`secagent setup`** to install
every engine in one command with checksums verified, **`secagent selftest`** to prove each engine finds real bugs
on built-in vulnerable samples, and a **web app** (`secagent serve`) with the same safety gates as the CLI.

New in round 4: **GitHub pull request scans** that report only what each PR adds (see below).

New in round 3: **scheduled rescans**. Pick a target, a time (every few hours, daily or weekly, in your own time
zone) and where to be told. Each run is compared with the one before it, so you see what is new, what was fixed
and what is still open, and you get a Slack, Discord, Teams, Google Chat or email alert only when something new at
your chosen severity turns up, or when a run fails (for example because a scope entry expired).

## How it works

```
target ──► detect type ──► authorization gate ──► plan (rules or Claude) ──► engines in parallel
                                                                                   │
report.html / .json / .sarif / .md ◄── score ◄── AI triage + fixes ◄── merge/dedupe ◄── follow-up pass
```

- **The brain** picks engines for the target, runs a follow-up pass when results call for it (for example, secrets
  found → check git history with Gitleaks), merges duplicates across engines, and ranks by real risk.
- **With `--ai`** Claude also plans within an allow-list, marks each finding as real / likely false positive,
  explains it in plain words and writes a concrete fix and a patch. It can never run commands, and it can lower a
  severity by at most one level, so a comment planted in code can't hide a critical issue.
- **Engines** (each optional; built-ins always run):

| Target | Built-in (pure Python, always on) | Professional engines it drives when installed or via Docker |
|---|---|---|
| Web URL | TLS, HSTS/CSP/clickjacking headers, cookies, CORS, mixed content, outdated JS libraries, SPF/DMARC; at `safe`: exposed `.git`/`.env`/actuator files, CORS reflection | Nuclei (with secagent's own templates), OWASP ZAP (baseline at `safe`, full DAST at `active`), testssl.sh, Nmap (`active` only) |
| Logged in (`--auth`) | Crawls as each test user: one user opening another's pages (IDOR), pages that open without login, session fixation, session still valid after logout, cookie flags, CSRF-less forms, cacheable private pages, weak JWTs | ZAP and Nuclei run with the session too |
| API (`--api-spec`) | Spec review (HTTP servers, keys in URLs, unauthenticated writes, implicit flow); at `safe`: protected GET endpoints called without a token | ZAP API scan |
| Codebase | 44 injection/crypto/deserialization rules (Python, JS/TS, Java/Kotlin, PHP, Go, Ruby, C#, C/C++), 16 secret types + entropy, Dockerfile/Compose/K8s/Terraform/GitHub Actions checks, lockfiles for 8 ecosystems against OSV.dev; malware signatures (web shells, crypto miners, reverse shells, malicious install scripts, obfuscated JavaScript) | ClamAV, Semgrep or Opengrep (with secagent's own data-flow rules), Gitleaks, TruffleHog, Trivy, Grype, OSV-Scanner, Checkov, Syft (SBOM with `--sbom`) |
| Desktop | ASLR/DEP/CFG/RELRO/canaries/signing for PE, ELF, Mach-O; Electron settings; embedded secrets; malware signatures | ClamAV, Trivy, Grype |
| Cloud | AWS, Google Cloud and Azure account settings (public storage, open ports, MFA, keys, logging, encryption), read-only | Prowler |
| Mobile | Android manifest, exported components, permissions, network security config, debug signing, WebView, Firebase, secrets; iOS ATS, debug entitlement, URL schemes, binary hardening, secrets; Android dynamic test on an emulator and iOS dynamic test in the Simulator (opt-in) | MobSF (static and dynamic), Grype, adb, Xcode simctl |
| Container | | Trivy, Grype |
| Server | Open ports, firewall, SSH settings, updates, accounts and file permissions; attacks in SSH and web logs; web shells, miners, cron back doors, `ld.so.preload` rootkits and programs in /tmp, read-only, locally or over SSH | |
| Domain | Subdomains (certificate logs + common names), certificates, subdomain takeover, risky open ports, internal-sounding names; alerts on new ones when scheduled | subfinder, Amass (more subdomains), dnsx (bulk resolve), httpx (titles + technologies), naabu (wider port scan) |

Findings are mapped to CWE, OWASP Top 10:2025 and OWASP Mobile Top 10.

A site that can't be reached is reported as "could not scan", never as a clean grade. secagent follows the
`HTTPS_PROXY` / `NO_PROXY` settings, so it also works behind a company proxy.

## Web app

With MongoDB running, `pip install -e ".[web]"` then `secagent serve` opens a dashboard on http://127.0.0.1:8088. From it you start a scan
of a website, git repo, uploaded file (zip, APK, IPA, EXE, DMG...) or container image; manage scope, ownership
proof and test logins; watch progress live; filter findings by severity; and download HTML, JSON, SARIF and
Markdown reports. One admin password protects it. Logins store only the *name* of the environment variable that
holds each password, never the password. The same scope file rules apply: a site above `passive` must be in your
scope, and `active` needs ownership proof. See SETUP.md section 9 to run it on your own server.

## Pull request scans (GitHub)

Every pull request is scanned twice, once as the code it started from and once as the code it proposes, and only
the issues the PR adds are reported: one summary comment on the PR (updated on each push, never duplicated),
notes on the exact changed lines, and a pass/fail `secagent` check you can require before merging. Code that only
moved is not reported as new, and issues the PR fixes are counted. The PR's code is only read, never run, and
symlinks in it are ignored so it can't point the scanner at files outside the repository.

Two ways to run it:
- **GitHub Action** (nothing to host): add `docs/github-pr-workflow.yml` to the repository. It runs inside GitHub
  with the job's own token.
- **Web app** (your server): open **GitHub PRs**, add the repository, and point a GitHub webhook at
  `/api/github/webhook`. Each PR then shows up in the app with its result.

Locally: `secagent pr . --base origin/main --head HEAD` prints what a branch adds.

## Attack scans (logged in) and running Android apps

**Websites.** At level `active`, ZAP runs a real attack scan through its Automation Framework: it crawls (plus a
JavaScript crawl on `--profile deep`), then tries SQL injection, cross-site scripting, path traversal, command
injection and the rest of its active rules on every page it found. With `--auth`, it does this logged in: secagent
signs in itself and hands ZAP the session through an environment variable, so the cookie never lands in a file.
Links that look like logout, delete, pay, checkout or reset are never requested (add your own to `exclude` in the
auth file), the crash-style rules (buffer overflow, format string) are off, requests are paced by `--rate`, and the
scan stops after `--zap-active-minutes` (default 30). If ZAP's session ends during the run, the report says so.
On the demo shop this finds the reflected XSS and the SQL injection that only exist behind the login.

```
secagent verify staging.myshop.com                       # ownership proof, once
secagent scan https://staging.myshop.com --level active --i-own-this --auth secagent-auth.toml --zap-active-minutes 45
```

**Android apps.** Add `--android-device auto` (or a serial like `emulator-5554`) to an APK scan and secagent
installs the app on that emulator, starts it, opens every screen and data provider that other apps can open (except
ones named like delete, pay or logout), watches the system log and the app's network connections while it runs,
then reads its saved files for passwords and tokens stored in plain text. Real phones are refused unless you add
`--android-allow-device`. Or use `--android-mobsf` to hand the run to a MobSF server with an emulator attached,
which adds Frida hooks and TLS tests (bad certificates, pinning). Both are opt-in and show up in the web app's
New scan page when you upload an `.apk`.

```
secagent scan app-release.apk --android-device auto --android-wait 60
```

**iOS apps.** On a Mac with Xcode, `--ios-simulator auto` installs a simulator build (an `.app` folder, or a zip
of it) in the booted iOS Simulator and runs it. secagent watches the app's log and network connections, opens its
custom URL schemes with an odd link to see whether it crashes, then reads its data folder (UserDefaults, Documents,
caches, SQLite) for passwords and tokens in plain text and checks its keychain items for ones readable while the
phone is locked. App Store and device `.ipa` files can't run in the simulator; secagent says so and still scans
them statically. This was tested with stand-in Xcode tools, because the machine it was built on isn't a Mac.

```
secagent scan build/Debug-iphonesimulator/Shop.app --ios-simulator auto --ios-wait 60
```

## Fix pull requests

`secagent fix .` turns findings into code changes on a new branch, one commit per fix, and leaves the branch you
have checked out alone. Fix rules (no AI) handle the common cases: `yaml.load` to `yaml.safe_load`, TLS checks
turned back on, debug mode read from an environment variable, hardcoded keys moved to environment variables, the
JWT `none` algorithm removed, workflow tokens cut to read-only, and vulnerable packages bumped to the fixed
release in `requirements.txt` or `package.json`. With `--ai`, Claude proposes a fix for the rest (SQL built from
strings, shell commands and so on), seeing only the code around each finding.

Every fix is checked before it is kept: the file must still parse, the finding must be gone when the file is
scanned again, and no new finding may appear. Fixes that fail are dropped and the reason is printed.
`--dry-run` writes only `fixes.patch`. `--open-pr --repo owner/name` pushes the branch and opens a **draft** pull
request (the token comes from `GITHUB_TOKEN`), so a person always reviews before anything merges. Moving a key
out of the code doesn't remove it from git history, so the PR asks you to revoke and replace it first.

In the web app, finished scans of a git repository get a **Fixes** tab: write the fixes, read each diff, download
the patch, or open the draft pull request for a repository added on the Pull requests page.

## Deeper API testing

At level `safe`, the `builtin-apitest` engine tests APIs the way an attacker would, without changing data:

- **GraphQL** (found at `/graphql` and other common paths, or `--graphql URL`): schema open to anyone
  (introspection), "Did you mean" hints, queries over GET, batching, private data or password hashes returned
  without logging in.
- **One user reading another's data** (broken object level authorization, OWASP API1): with two test logins,
  each user asks for ids 1-5 on every `GET /path/{id}` in your OpenAPI spec and on GraphQL queries like
  `order(id:)`, and secagent reports when one user gets back the other's records.
- **Forged tokens**: when a login gives a JWT, secagent sends an unsigned copy (`alg=none`) and one with a broken
  signature; the API must refuse both.
- **Fields the API shouldn't return**, like password hashes, secrets or card data.
- At level `active` only: **rate limits**, with 15 wrong-password logins for your own test account and 30 quick
  requests to one endpoint. A strict site may lock the test account for a while; secagent tells you if it does.

GraphQL is only ever sent *queries*: the HTTP client refuses mutations and subscriptions. On the demo shop this
finds all 11 planted API bugs.

## Cloud accounts (AWS, Google Cloud, Azure)

```
secagent scan aws:// --i-own-this                      # the AWS CLI's default credentials
secagent scan aws://audit-profile --i-own-this --cloud-region eu-west-1
secagent scan gcp://my-shop-prod --i-own-this
secagent scan azure://00000000-0000-0000-0000-000000000000 --i-own-this
```

Two engines, both read-only (list and describe calls only):
- **builtin-cloud** uses the provider's own CLI (`aws`, `gcloud`, `az`) for the settings attackers check first:
  root MFA and root keys, console users without MFA, old access keys, admin rights on users, public buckets
  (policy and ACL, respecting Block Public Access), databases and ports open to the internet (SSH, RDP, MySQL,
  PostgreSQL, Redis...), missing CloudTrail and GuardDuty, unencrypted disks and databases, public Google Cloud
  projects and buckets, Cloud SQL without SSL, old service-account keys, Azure storage that allows public blobs or
  plain HTTP, SQL firewalls open to everyone, key vaults without purge protection and Defender plans that are off.
- **Prowler** (pinned Docker image) adds hundreds more checks mapped to CIS, PCI DSS, ISO 27001 and others.
  `--cloud-services s3,iam,ec2` limits it to some services.

A check the identity isn't allowed to run is listed as skipped, never guessed. Use a read-only identity:
AWS `SecurityAudit` (or `ViewOnlyAccess`), Google "Security Reviewer" plus "Viewer", Azure "Reader".
Tested for real against a LocalStack practice account: secagent found all nine planted problems and Prowler ran
its S3, IAM and EC2 checks.

## Watch a domain for changes

```
secagent scan domain://myshop.com --i-own-this
```

Maps everything reachable under your domain and checks each name:

- subdomains from public certificate logs (crt.sh) plus about 40 common names,
- expired, expiring (under 21 days) and untrusted HTTPS certificates,
- subdomains someone could take over: DNS still pointing at a deleted GitHub Pages site, S3 bucket, Heroku, Azure,
  Netlify, Shopify or similar, or at a name that no longer exists,
- databases, Docker, Remote Desktop and other risky ports open to the internet (one plain connect per port, nothing sent),
- test, admin and tool sites (dev, staging, jenkins...) that anyone can reach.

Only names under the domain you give are touched. In the web app pick **Domain**, then **Rescan on a schedule**: every
run is compared with the one before, and the alert tells you about each new subdomain and newly open port, and about
certificates as they get close to expiring. The first run only lists what exists today.

## Server self-check

```
secagent scan host://local --i-own-this                              # the server secagent runs on
secagent scan ssh://deploy@vps.example.com --i-own-this             # another server, with your SSH key
secagent scan ssh://root@203.0.113.9:2200 --i-own-this --ssh-key ~/.ssh/audit
```

Checks how well a Linux server itself is locked down, read-only (it lists ports, reads settings and asks the package
manager what can be upgraded; it never installs, restarts or changes anything, and never uses sudo):

- databases and admin services listening on every address: MongoDB, Redis, PostgreSQL, MySQL, Elasticsearch, the
  Docker API, etcd and more, including Docker-published ports that go around ufw,
- SSH: root login with a password, password logins, empty passwords, too many tries, X11 forwarding,
- no firewall, and no brute-force protection (Fail2ban, CrowdSec or sshguard) while SSH takes passwords,
- waiting security updates, a reboot needed to finish them, automatic updates off,
- extra accounts with root rights, readable password hashes, accounts with no password, sudo without a password,
- readable SSH host keys, system files any user can change, unexpected setuid programs and .env files any user can read.

It also reads the last 7 days (`--log-days`) of SSH logs and nginx/Apache access logs, rotated ones included, and
reports attacks: SSH password guessing, a login that succeeded from an address that had just been guessing (a possible
break-in), sqlmap, Nikto and other attack tools, SQL injection, XSS, path traversal, command injection and Log4Shell
attempts (raised to high when the server answered with an error), secret files like `.env` that were actually
downloaded, password guessing on login pages and 404 floods, each with the top addresses to block.

Run it as root for the full check; as a normal user, what couldn't be read is listed in the notes instead of guessed.
In the web app, pick **Server**. Tested against a practice Ubuntu server over SSH with 12 planted problems: all 12
were found.

## Compliance evidence and tickets

Every scan maps its findings to **PCI DSS v4.0**, **ISO/IEC 27001:2022 Annex A** and **CIS Controls v8**. For each
requirement or control it says: issues found (with the findings), checked and nothing found, not checked by this kind
of scan (and which scan would check it), or something a person has to show the auditor (a policy, a process). The web
app has a **Compliance** tab, and each scan also writes a printable evidence page per framework
(`compliance-pci.html`, `compliance-iso27001.html`, `compliance-cis.html`). It's evidence for an audit and a list of
what to fix first, not a certification.

Findings can become **GitHub issues** or **Jira tickets**: from the web app (one finding, or every finding above a
severity), or from CI:

```
secagent tickets report.json --github acme/shop --min-severity high          # token in SECAGENT_GITHUB_TOKEN
secagent tickets report.json --jira https://acme.atlassian.net --project SEC  # SECAGENT_JIRA_EMAIL + SECAGENT_JIRA_TOKEN
```

Each finding gets one ticket, labelled with its fingerprint, so running it again (or after every scheduled scan) links
the existing ticket instead of making a duplicate. Secrets are never copied into tickets, and tokens stay in
environment variables; the web app stores only their names.

## Team members and the activity log

The web app's owner signs in with the owner password alone. Under **Team**, an admin adds people with their own
user name and one of three roles:

- **Admin:** everything, including the team, the scope, test logins and GitHub,
- **Analyst:** runs scans and schedules, but only inside the scope an admin set,
- **Viewer:** sees results and reports and changes nothing (for a manager or a client's auditor).

Each new member gets a one-time password and picks their own at first sign-in. Changing someone's role, turning their
account off or resetting their password signs them out at once. The **Activity log** lists every sign-in (and failed
attempt), scan, schedule, scope and team change, and every refused attempt, with who, when and from which address.

## Risk ranking and attack paths

Severity says how bad an issue is in general; secagent also works out how urgent it is for you (0 to 100):

- vulnerabilities on CISA's Known Exploited Vulnerabilities list jump to the top (marked when ransomware gangs use them),
- the EPSS score from FIRST.org (the chance it gets exploited in the next 30 days) moves a CVE up or down,
- issues reachable from the internet rank higher, ones in tests, examples or docs lower, low confidence lower,
- signs of an attack that already happened (malware, a break-in in the logs) rank highest.

**Attack paths** link findings that together let an attacker go further than any one of them: a database open to
the internet on a server with no firewall, bots guessing SSH passwords with nothing blocking them, script injection
plus a session cookie scripts can read, CORS that trusts any site while pages hold private data, a test subdomain
with an open database, several signs of a break-in on one server, and more. Each path shows its steps and the one fix
that breaks it. They appear at the top of the web app's results and in the HTML and Markdown reports, and the summary's
"Fix first" follows the risk order. The KEV and EPSS lists are downloaded at most once a day (`--offline` skips them).

## Malware

Every code, desktop app, mobile app and upload scan also looks for malware, and so does the server self-check:

- web shells (PHP, JSP, ASP.NET) that run what a request sends, and well-known ones like WSO, c99 and b374k,
- code that decodes and runs a hidden blob, packed JavaScript like card skimmers use,
- crypto miners (pool addresses, miner settings) and reverse shells,
- npm packages whose install script downloads and runs code, and scripts that pipe a download into a shell,
- on servers: shells in the web folders, programs in /tmp, a miner running, cron jobs that fetch code, and
  `/etc/ld.so.preload` rootkits,
- ClamAV, when installed or through its Docker image (`docker pull clamav/clamav:stable`), adds its full virus
  database, including inside zip, APK and JAR files.

Nothing is ever run, deleted or quarantined; each finding says what to do.

## Windows apps while they run

```
secagent scan DemoApp.exe --windows-run sandbox                  # recommended: Windows Sandbox, wiped afterwards
secagent scan Setup.msi --windows-run sandbox --windows-wait 120  # installers run in the sandbox only
secagent scan MyTool.exe --windows-run host --windows-allow-host  # your own trusted build, on this PC
```

secagent starts the app and records, for the time you choose (30 seconds by default): its network connections and
open ports, the programs it starts and their command lines, the DLLs it loads, the files it writes in the user and
app-data folders, and any Run keys, scheduled tasks or services it adds. Then it checks for:

- plain-text connections (HTTP, FTP, Telnet, LDAP...) and ports open to the whole network,
- passwords and keys in files it wrote or on command lines (only names and paths go in the report, never values),
- DLLs loaded from folders ordinary users can write to (DLL hijacking),
- program and service files ordinary users can change, and unquoted service paths (privilege escalation),
- shells it starts and autostart entries it adds.

**Windows Sandbox** (Windows 10/11 Pro, Enterprise or Education, with the "Windows Sandbox" feature turned on) is the
default and the safe choice: the app and secagent's collector script are shared read-only, only the results folder
is writable, clipboard, printer, microphone and camera are off, networking can be turned off too, and everything the
app did is wiped when the sandbox closes. Running on the computer itself needs `--windows-allow-host` (or
`SECAGENT_WINDOWS_ALLOW_HOST=1` for the web app) and never runs installers. In the web app, upload an .exe or .msi
and pick **Run the app**.

Tested here with a pretend sandbox and with the real collector script running under PowerShell 7; not yet run in a
real Windows Sandbox (this test machine is Linux).

## OWASP Top 10 coverage

Every report (web app, HTML, Markdown and JSON) shows how the scan measures up against the OWASP lists that fit
the target: the **OWASP Top 10:2025** for websites and code, the **API Security Top 10:2023** when API checks ran,
and the **Mobile Top 10:2024** for Android and iOS apps. Each category reads one of four ways:

- **Issues:** findings in that category (open the Findings tab already filtered to it).
- **Checked:** an engine that tests this category ran and found nothing.
- **Review by hand:** no scanner can judge it from outside (Insecure Design, Logging & Alerting, business-flow abuse);
  the report says what a person should look at.
- **Not checked:** and what would check it (for example the Active level, a second test login, or MobSF).

Findings get their categories from their CWE (OWASP's own CWE lists) and, for API and mobile checks, from the check
itself. At the Safe level a new engine, **builtin-owasp**, fills the gaps the other engines leave:

| OWASP | Check |
|---|---|
| A10, API8 | Odd input on pages with parameters: stack traces, framework debug pages, database errors |
| A01 | Open redirects (the test address can't exist and is never followed) |
| A07, API2 | User enumeration: does the login answer a real account differently from an unknown one (one wrong password for your test account, two for made-up addresses) |
| A08 | Serialized objects (Java, PHP, Python pickle, .NET) in cookies |
| API5 | A normal test login opening admin endpoints from the API spec (GET only) |
| API9 | Older API versions that still answer, public API docs and debug endpoints |
| A01, API7 | Parameters that take web addresses, listed for a server-side request forgery review |

Tested against the demo shop, which has one planted bug for each check: all seven were found.

## Kubernetes clusters

```
secagent scan k8s:// --i-own-this                      # kubectl's current context
secagent scan k8s://prod-cluster --i-own-this          # a named context from your kubeconfig
```

Two engines, both read-only (`kubectl get` and Trivy's read-only k8s scan; Secret objects are never read):
- **builtin-cloud** checks what attackers use to break out of a pod or take over a cluster: privileged containers,
  host network/PID/IPC, the container runtime socket or sensitive node folders mounted, dangerous Linux capabilities,
  passwords and keys written straight into a workload's spec (names only in the report, never values), roles bound to
  every signed-in identity or to anonymous users, service accounts that are cluster-admin, roles that allow
  everything, namespaces with no network policy or no Pod Security enforcement, exposed services and dashboards,
  missing hardening and memory limits, unpinned images and an out-of-support Kubernetes version.
- **Trivy k8s** (pinned Docker image) adds its full set of workload and RBAC checks. Where Trivy and secagent find
  the same thing, the report shows one finding confirmed by both. Kubernetes' own built-in roles and system
  namespaces (kube-system and friends) are left out, because every cluster has them and you can't change them.

Use a read-only identity, like a service account bound to the built-in `view` ClusterRole plus permission to
list roles and role bindings. Tested for real against a k3s practice cluster seeded with risky settings: every
planted problem was found, and the locked-down namespace came back clean.

## Scheduled rescans

In the web app, open **Schedules** (or press **Rescan on a schedule** on any finished scan). Every scheduled run
goes through the same scope and ownership checks as a hand-started scan, so removing a host from your scope stops
its schedule at the next run. Alerts carry only severity, title and location, never evidence or code, and the
webhook URL itself stays in an environment variable on the server. Runs that were missed while the server was off
run once when it comes back, and a run is skipped if the previous one is still going. Without the web app, use
cron or CI with `secagent diff` (SETUP.md section 10).

## Safety levels

| Level | What it does | What it needs |
|---|---|---|
| `passive` (default) | Reads the page you gave, robots/security.txt, one TLS handshake, public DNS | nothing |
| `safe` | Looks for exposed files, crawls with ZAP's passive rules, runs Nuclei without intrusive/fuzz/DoS templates, logged-in checks (GET only, skips logout/delete links) | the host in `secagent-scope.toml` + `--i-own-this` |
| `active` | ZAP's active (attack) scan, logged in with `--auth`, wider Nuclei templates, Nmap top ports | all of the above + ownership proof (`secagent verify`) |

Never included at any level: denial-of-service templates, brute force or password guessing, exploit payloads that
change data. Web engines are rate-limited (default 4 requests/second) and never follow redirects off your scope.
Local files (code, apps) are only read, never executed.

## Supply-chain hygiene of the scanner itself

In March 2026 attackers published malicious Trivy releases (CVE-2026-33634). secagent pins every Docker image by
digest (`secagent/versions.py`), runs containers with no network unless the engine needs it, no extra
capabilities and `no-new-privileges`, and refuses to run a known-compromised Trivy build. `secagent setup` downloads release binaries only from pinned
versions and checks each file's SHA-256 against the value recorded in `secagent/engine_pins.json` before installing. `secagent engines
--check-updates` shows newer tags so you can review before updating pins.

## CI (GitHub Actions)

`docs/github-actions.yml` runs secagent on every pull request, uploads SARIF to GitHub code scanning, and fails the
build on new high/critical findings (`--baseline` keeps old findings from blocking).

## AI triage and privacy

`--ai` sends redacted findings and short code excerpts (about 12 lines around each finding) to the Claude API.
Anything that looks like a credential is masked first. Without `--ai`, nothing leaves your machine except package
names/versions sent to OSV.dev (skip with `--offline`) and what the engines themselves download (rule packs,
vulnerability databases). If Claude declines a batch, the scan carries on with the built-in triage. Security
teams that hit Claude's cyber safeguards often can apply to Anthropic's Cyber Verification Program.

## What this is and isn't

It covers what a solo builder can match: the breadth of the open-source engines and smart triage. It doesn't have
what only giants have: global traffic telemetry, an inline edge WAF, or paid zero-day research. A clean report means
these engines found nothing; it is not a guarantee. See `SETUP.md` to install and run.
