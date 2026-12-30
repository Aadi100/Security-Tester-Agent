# Setting up secagent

Works on Windows, macOS and Linux with **Python 3.11 or newer**. The core has no other dependencies.

## 1. Install

```
cd security-agent
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e .                      # gives you the `secagent` command
pip install -e ".[ai,dns,web]"        # optional: DNS checks, the web app (AI triage needs only DEEPSEEK_API_KEY)
```

Check what's available:

```
secagent engines
```

## 2. Install the professional engines (one command)

```
secagent setup                 # installs everything it can: release binaries, pip tools and Docker images
secagent setup --dry-run       # shows the plan first
secagent setup --mode native   # no Docker: Gitleaks, TruffleHog, Trivy, Grype, Syft, Nuclei, Semgrep, Checkov, OSV-Scanner
secagent setup --mode docker   # pulls every pinned image instead (also gives you ZAP and MobSF)
secagent setup --only nuclei,trivy
secagent scan ... --only trivy,nuclei   # engines you name MUST finish: if one is missing or fails, the scan
                                       # stops with an error and shows no grade (nothing is swapped in quietly)
secagent selftest              # runs each installed engine on built-in vulnerable samples: PASS means it really finds bugs
```

Binaries go to `~/.secagent/bin` (secagent finds them there; you don't need to change PATH). Each download is
checked against a pinned SHA-256 and nothing is installed if it doesn't match. OSV-Scanner needs Go, Nmap and
testssl.sh come from your package manager (`setup` prints the command), and ZAP and MobSF run in Docker.
Docker: install Docker Desktop (Windows/macOS) or Docker Engine (Linux) and make sure `docker info` works.
`--no-docker` (or `SECAGENT_NO_DOCKER=1`) forbids it.

Behind a company proxy that re-signs HTTPS, set `SECAGENT_DOCKER_CA_BUNDLE=/path/to/ca.pem` so engines inside
Docker (Trivy, Grype, Nuclei) can download their vulnerability databases.

## 3. First scans

```
secagent myshop.com                            # the quickest start: a passive check of any website
secagent scope add myshop.com                  # asks you to confirm you own it, then allows deeper scans
secagent scan myshop.com --level safe --i-own-this
```

More target types:

```
secagent scan ./my-project                     # code: secrets, injection, dependencies, Docker/K8s/Terraform, CI
secagent scan https://mysite.com                # web, passive
secagent scan app-release.apk
secagent plan ./my-project                      # dry run: shows which engines would run and why
```

Reports land in `./secagent-report/`: open `report.html` in a browser; `report.sarif` is for GitHub code scanning
or VS Code's SARIF viewer; `report.json` for tooling; `report.md` for a PR comment.

Useful flags: `--profile quick|standard|deep`, `--only semgrep,gitleaks`, `--skip zap`, `--offline`,
`--fail-on high` (CI exit code), `--baseline old/report.json` (only new findings count), `--out DIR`.

## 4. Deeper web scans on your own sites

```
secagent scope init                              # creates secagent-scope.toml; edit it to list YOUR hosts
secagent scan https://staging.mysite.com --level safe --i-own-this
secagent verify init staging.mysite.com          # prints a DNS TXT record / file to publish
secagent verify check staging.mysite.com         # after publishing it
secagent scan https://staging.mysite.com --level active --i-own-this
```

Prefer a staging copy for `active`: ZAP's active scan submits forms and can create junk records.
localhost and private IPs need only the scope entry (no DNS proof).

## 5. Logged-in scans and APIs

```
secagent auth init                               # writes secagent-auth.toml; edit login URL, user, field names
export SECAGENT_PW_ALICE='test-user-password'    # passwords live only in environment variables
secagent auth test                               # checks each login works
secagent scan https://staging.mysite.com --level safe --i-own-this --auth secagent-auth.toml
secagent scan https://staging.mysite.com --level safe --i-own-this --api-spec https://staging.mysite.com/openapi.json
```

Use test accounts on a staging copy. Add a second user (`bob`) to check whether one user can open another user's
orders, invoices or profile. The crawler only sends GET requests while logged in and skips links that look like
logout, delete or cancel; add more to `exclude`. Session cookies and tokens are blanked out of every report.

## 6. AI triage with DeepSeek

```
export DEEPSEEK_API_KEY=...      # no extra package needed
secagent scan ./my-project --ai              # --ai-effort low|medium|high
```

Uses `deepseek-chat` (change with `SECAGENT_MODEL`; `DEEPSEEK_API_BASE` changes the address). If a call fails, the reason is shown in the scan notes. Each scan sends up to 60 findings in batches of 15, so cost
grows with the number of findings; try `--profile quick` first.

## 7. Silence accepted risks

- Add `# secagent:ignore` (or `nosec`) on the line.
- Or create `.secagentignore` in the repo: one entry per line, a finding fingerprint (from report.json), a rule id
  (`code.py-weak-hash`), a prefix (`iac.docker-*`), or a path glob (`path:tests/*`).

## 8. Run the tests

```
python -m unittest discover -s tests -t .      # or: python -m pytest -q
```

They need no scanners, Docker or internet (engines are stubbed; local test servers are used). The web app tests
run when the `web` and `dev` extras are installed (`pip install -e ".[web,dev]"`) and need a MongoDB on
127.0.0.1:27017 (or `SECAGENT_MONGO_URI`); without one they are skipped. They delete the test databases they create.

## 9. The web app

The web app keeps its data (admin login, scans, scope, test logins, schedules) in **MongoDB**, so install and start
MongoDB first: on Ubuntu, follow MongoDB's "Install MongoDB Community Edition" guide and run
`sudo systemctl enable --now mongod`; on Windows, install MongoDB Community Server and leave "Run as a service" ticked;
or run it in Docker with `docker run -d --name mongo -p 127.0.0.1:27017:27017 -v mongo-data:/data/db mongo:7`.
Keep MongoDB on 127.0.0.1 (the default): an open MongoDB is found by bots within hours.

```
pip install -e ".[web]"
export SECAGENT_WEB_PASSWORD='a long admin password'   # or leave unset: a random one is printed once at first start
secagent serve                                          # http://127.0.0.1:8088
```

MongoDB settings: `SECAGENT_MONGO_URI` (default `mongodb://127.0.0.1:27017`; put a user and password in it if your
MongoDB has logins turned on, and keep it in the env file, not on the command line) and `SECAGENT_MONGO_DB` (default:
`secagent_` plus a short code for the data folder). Reports and uploaded files still live in the data folder. If you
used an older secagent, its `secagent.db` (SQLite) is copied into MongoDB at the first start and renamed to
`secagent.db.imported`.

On the dashboard, paste any website address into **Scan a website** to run a passive check straight away. Internal
addresses (localhost, private networks, cloud metadata addresses) are refused until you add them under Scope &
ownership, so a pasted link can't be used to look around the server's own network.

Options: `--port`, `--scan-workers 2` (scans at once), `--data-dir` (default `~/.secagent/web`), `--secure-cookie`.
Environment: `SECAGENT_WEB_MAX_UPLOAD_MB` (default 500), `SECAGENT_WEB_ALLOW_PATHS=1` lets the app scan folders
on the server itself (off by default). Passwords for test logins are environment variables on the server; the app
only stores their names and shows whether each one is set.

Running it on your own server (Linux): keep it on 127.0.0.1 and put an HTTPS reverse proxy in front.

```
# /etc/systemd/system/secagent.service
[Unit]
Description=secagent web app
After=network-online.target docker.service

[Service]
User=secagent
WorkingDirectory=/opt/security-agent
EnvironmentFile=/etc/secagent.env        # SECAGENT_WEB_PASSWORD=..., SECAGENT_PW_ALICE=..., DEEPSEEK_API_KEY=...
ExecStart=/opt/security-agent/.venv/bin/secagent serve --secure-cookie
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```
# /etc/caddy/Caddyfile  (Caddy gets the HTTPS certificate for you)
scanner.mysite.com {
    reverse_proxy 127.0.0.1:8088
}
```

`chmod 600 /etc/secagent.env`, then `systemctl enable --now secagent caddy`. Add the `secagent` user to the
`docker` group if you want the Docker engines. Don't expose port 8088 directly to the internet.

## 10. Scheduled rescans and alerts

In the web app: **Schedules → New schedule**, or **Rescan on a schedule** on a finished scan. Set alerts on the
server, then enter only the variable's *name* in the app:

```
# /etc/secagent.env (chmod 600)
SECAGENT_WEBHOOK_URL=https://hooks.slack.com/services/...        # or a Discord, Teams or Google Chat webhook
SECAGENT_WEB_PUBLIC_URL=https://scanner.mysite.com                # puts a link to the run in each alert
SECAGENT_SMTP_HOST=smtp.mysite.com                                # email alerts (STARTTLS on 587, or 465)
SECAGENT_SMTP_PORT=587
SECAGENT_SMTP_USER=scanner@mysite.com
SECAGENT_SMTP_PASSWORD=...
SECAGENT_SMTP_FROM=scanner@mysite.com
```

Restart the service after changing it, then press **Send test alert** on the schedule. The first run sets the
starting point; later runs alert only on new findings at or above the level you choose (default: high). Runs are
kept per schedule (default 30); older ones are deleted. Deleting a schedule keeps its past runs.

Without the web app, cron does the same job:

```
# crontab -e   (02:30 every night)
30 2 * * * cd /srv/scans && secagent scan https://staging.mysite.com --level safe --i-own-this --fail-on never --out today \
  && secagent diff last/report.json today/report.json --webhook-env SECAGENT_WEBHOOK_URL --min-severity high; \
  rm -rf last && mv today last
```

`secagent diff OLD NEW --fail-on-new high` exits with 1 when a new finding is at least that severe, which is
handy in CI. `--json` prints the comparison for other tools.

## 11. GitHub pull request scans

**Option A, the GitHub Action (no server needed).** Put this project where your workflows can use it (its own
repository, or a folder inside the repository you scan), then copy `docs/github-pr-workflow.yml` to
`.github/workflows/secagent-pr.yml` and change the `uses:` line to point at it. The workflow needs
`fetch-depth: 0` (to find the base commit) and the permissions shown in the file. Inputs: `min-severity`
(what the comment lists, default high), `fail-on-new` (what fails the check, default high, or `never`), `engines`
(extra engines to install, default `semgrep,gitleaks,trivy`), `comment`, `inline`, `status`. Use `pull_request`,
never `pull_request_target`; the action refuses to run on the latter. Pull requests from forks get a read-only
token, so their result appears in the job summary and the uploaded report instead of a comment.

**Option B, the web app.** Needs the app reachable from GitHub over HTTPS.

```
# /etc/secagent.env
SECAGENT_GITHUB_WEBHOOK_SECRET=<a long random string>
SECAGENT_GITHUB_TOKEN=<fine-grained token: Contents read; Pull requests read and write; Commit statuses read and write>
SECAGENT_WEB_PUBLIC_URL=https://scanner.mysite.com
# GitHub Enterprise Server only:
# SECAGENT_GITHUB_API=https://github.mycompany.com/api/v3
```

Then in the app open **GitHub PRs**, add `owner/name`, and in the repository on GitHub go to Settings → Webhooks →
Add webhook: payload URL `https://scanner.mysite.com/api/github/webhook`, content type `application/json`, the
same secret, event "Pull requests". New pushes to a PR replace a scan that hasn't started yet. **Scan PR** on that
page scans any PR by its link. Each repository can limit which engines run (faster PR checks).

**Anywhere else:** `secagent pr . --base origin/main --head HEAD --fail-on-new high` exits with 1 when the branch
adds an issue that severe, and writes `secagent-pr/pr-comment.md` you can post yourself.

## 12. Attack scans and Android dynamic testing

**Attack scan of a website you own (level `active`).**

1. Add the host to your scope with `max_level = "active"` and prove ownership: `secagent verify staging.myshop.com`
   (DNS TXT record or a file under `/.well-known/`). Hosts on your own network only need the scope entry.
2. Optional but recommended: a test login (section 5). List pages that must never be hit in `exclude`.
3. Run: `secagent scan https://staging.myshop.com --level active --i-own-this --auth secagent-auth.toml`

Options: `--zap-active-minutes 45` (time limit, default 30), `--rate 2` (slower), `--profile deep` (adds ZAP's
JavaScript crawler, for single-page apps). Use a staging copy: the attack scan submits forms with junk values.
ZAP runs from its pinned Docker image, or a local `zap.sh` if you have one installed.

**Android app on an emulator (adb).**

1. Install Android platform-tools (`adb`) and start an emulator. Images without Google Play allow root, which lets
   secagent check the app's private files; Google Play images still get the other checks.
2. Check it shows up: `adb devices` should list `emulator-5554  device`.
3. Run: `secagent scan app-release.apk --android-device auto --android-wait 60`

The app is installed with its permissions granted, launched, tested for about `--android-wait` seconds, then
uninstalled (add `--android-keep-app` to keep it). For the web app, start the server where `adb` can see the
emulator; the New scan page then offers "Emulator on this server" when you upload an `.apk`.

**Android app through MobSF.** Run MobSF with an emulator attached (MobSF's own docs cover this, including
`MOBSF_ANALYZER_IDENTIFIER`), set `MOBSF_URL` and `MOBSF_API_KEY` where secagent runs, then
`secagent scan app-release.apk --android-mobsf`. If MobSF has no emulator, secagent says so and carries on with
the static checks.

## 13. Fix pull requests

```
secagent fix . --dry-run                              # write secagent-fixes/fixes.patch only
secagent fix .                                        # commit the fixes on a new branch (secagent/fixes-<time>)
secagent fix . --ai                                   # also ask DeepSeek for fixes the rules can't make
export GITHUB_TOKEN=...                               # a token that can push branches and open PRs
secagent fix . --open-pr --repo my-org/my-app         # push the branch and open a draft PR
secagent fix . --report secagent-report/report.json   # reuse an earlier scan instead of scanning again
```

The branch is made in a temporary worktree, so uncommitted work in your checkout is never touched. Review with
`git log -p HEAD..secagent/fixes-<time>`. In the web app, the token is the one set for the repository on the
Pull requests page (it needs permission to push branches, for example "Contents: read and write" and
"Pull requests: read and write" on a fine-grained token).

## 14. Cloud accounts

1. Install the provider's CLI on the machine that runs secagent and sign it in with a read-only identity:
   - AWS: `aws configure` or `aws sso login` (role with the `SecurityAudit` policy).
   - Google Cloud: `gcloud auth login` or a service account with Security Reviewer and Viewer.
   - Azure: `az login` (Reader on the subscription).
2. Run `secagent scan aws:// --i-own-this` (or `gcp://PROJECT_ID`, `azure://SUBSCRIPTION_ID`).
3. For Prowler in Docker: AWS uses your `~/.aws` folder (mounted read-only) or `AWS_*` variables; Google Cloud
   needs `GOOGLE_APPLICATION_CREDENTIALS` pointing to a key file; Azure needs `AZURE_CLIENT_ID`,
   `AZURE_CLIENT_SECRET` and `AZURE_TENANT_ID` for a Reader service principal. Secrets go to the container by
   variable name only.

In the web app, pick **Cloud account** on the New scan page. The server's own CLI sign-in is used.

## 15. Deeper API testing

```
secagent scan https://staging.myshop.com --level safe --i-own-this --auth secagent-auth.toml \
    --api-spec https://staging.myshop.com/openapi.json --graphql https://staging.myshop.com/graphql
```

Add two test users to `secagent-auth.toml` (for example alice and bob) so secagent can check whether one can read
the other's data. Each user's `marker` (default: the username) is how secagent recognises that user's records in a
response. For APIs that log in with JSON and return a token, use `type = "json"` with `login_url`, `check_url` and
`success_text`; secagent then also checks that forged tokens are refused. Add `--level active` for the
rate-limit checks.

## 16. iOS apps in the Simulator (Mac only)

1. Install Xcode and open Simulator.app (or `xcrun simctl boot "iPhone 16"`).
2. Build a simulator version of your app: in Xcode pick a simulator and build, or
   `xcodebuild -scheme Shop -sdk iphonesimulator -configuration Debug build`. The `.app` is under
   `~/Library/Developer/Xcode/DerivedData/.../Build/Products/Debug-iphonesimulator/`.
3. Run: `secagent scan Shop.app --ios-simulator auto --ios-wait 60` (or zip `Shop.app` and upload the zip in the
   web app, then pick "iOS Simulator on this Mac"). The web app offers this only when its server is a Mac with a
   booted simulator.

Add `--ios-keep-app` to leave the app installed. Real iPhones are never used.

## 17. Kubernetes clusters

1. Install `kubectl` on the machine that runs secagent and make sure `kubectl get pods -A` works there.
2. Use a read-only identity. A simple one: a service account bound to the built-in `view` ClusterRole, plus a
   ClusterRole that allows `get` and `list` on `roles`, `rolebindings`, `clusterroles` and `clusterrolebindings`.
   secagent never needs to read Secret objects.
3. Run `secagent scan k8s:// --i-own-this` (or `k8s://CONTEXT` for a named context).
4. For Trivy in Docker, secagent mounts your kubeconfig (`KUBECONFIG` or `~/.kube/config`) read-only. If it
   points to certificate files by path (for example `certificate-authority: /home/me/ca.crt`), secagent gives
   Trivy a copy with them embedded (`kubectl config view --raw --flatten`), readable only by you, and deletes it
   when Trivy finishes. A cluster on this same machine (127.0.0.1) is reached through the host network. Sign-ins
   that run a helper program (EKS, GKE and AKS `exec` plugins) need that program inside the container, so for
   those clusters install Trivy itself rather than using Docker, or use a service-account token kubeconfig.

In the web app, pick **Cloud account**, then **Kubernetes**, on the New scan page.

## 18. Windows apps (dynamic)

1. On a Windows 10/11 Pro, Enterprise or Education computer, open "Turn Windows features on or off", tick
   **Windows Sandbox**, and restart. (Virtualization must be on in the BIOS; most computers have it on.)
2. Run `secagent scan YourApp.exe --windows-run sandbox`. A sandbox window opens, the app runs in it for 30 seconds
   (`--windows-wait` to change), and the window closes by itself. Only one Windows Sandbox can be open at a time.
3. For the web app, run `secagent serve` on that Windows computer; the **Run the app** options appear when you
   upload an .exe or .msi.
4. Only if you must test on the computer itself (no Sandbox available, your own build): add `--windows-allow-host`,
   or set `SECAGENT_WINDOWS_ALLOW_HOST=1` for the web app. Installers are never run this way.

## 19. Server self-check

1. On the server itself: `secagent scan host://local --i-own-this` (as root, or with `sudo`, for the full check).
2. From another computer: set up an SSH key login first (`ssh-copy-id deploy@your-server`), then
   `secagent scan ssh://deploy@your-server --i-own-this` (`--ssh-key FILE` picks a key). Only key logins are used;
   secagent never asks for or stores an SSH password.
3. The web app's **Server** option checks the server the web app runs on, or another one over SSH using the web
   app's own SSH setup (`SECAGENT_SSH_KEY` in its env file can point to a key kept just for audits).

4. The log check needs to read /var/log/auth.log (or the journal) and the web server's access logs: root, or a user in
   the `adm` group. Put the server on a daily schedule to be alerted about new break-ins and downloaded secret files.
   `tests/practice/attack_my_lab.sh` makes real attack-looking log lines on your own practice server to try it out.

## 20. Watching a domain

1. `secagent scan domain://myshop.com --i-own-this` once, to see what's there today.
2. In the web app: **New schedule**, type **Domain**, every day. Leave "Also alert me about every new subdomain and
   newly open port" ticked, and set a chat webhook or email for the alerts.
3. Installing `dnspython` (`pip install dnspython`) lets secagent see where each name points (CNAME records), which the
   takeover check needs; without it, only addresses are checked.
4. If the server can't reach crt.sh, only the common names are tried, and the scan says so.

## 21. Teams, tickets and compliance reports

1. Team: sign in as the owner (leave the user name empty), open **Team**, add each person with a role, and give them
   their one-time password privately. **Activity log** shows who did what.
2. GitHub issues: create a fine-grained token with "Issues: read and write" on the repository, put it in the server's
   environment (`SECAGENT_GITHUB_TOKEN=...` in the env file), restart, then fill in **Settings → Tickets → GitHub**.
3. Jira Cloud: create an API token at id.atlassian.com, put the account email and token in `SECAGENT_JIRA_EMAIL` and
   `SECAGENT_JIRA_TOKEN`, then fill in the Jira site and project key under **Settings → Tickets**. Jira Data Center:
   leave the email variable empty and use a personal access token.
4. Compliance pages are written with every scan; open them from a scan's **Reports** tab and print to PDF.

## Exit codes

`0` nothing at or above `--fail-on` · `1` findings at or above it · `2` error · `3` not authorized

## 22. Deeper recon tools (optional)

A domain scan uses these when they're installed (a local binary or `secagent setup` pulls the Docker image):

- **subfinder** and **amass** find more subdomains (give subfinder API keys in its config for the most),
- **dnsx** resolves them all quickly,
- **httpx** reads each site's title, server and technologies,
- **naabu** scans the top 1000 ports instead of the short built-in list.

Without them the scan still runs on its built-in Python checks. They need outbound internet; naabu and httpx also
work against servers you can already reach. They only look up and connect, never attack.

## 23. Web-testing tools (round 21): Nikto, Wapiti, wafw00f

At `safe` level and above on a website target, secagent will also use three well-known
web-testing tools when they are installed:

- **wafw00f** (`pip install wafw00f`) — detects whether a web application firewall sits in
  front of the site, and names it. One finding, read-only.
- **Nikto** (local `nikto`, or the pinned `hysnsec/nikto` Docker image) — the classic
  web-server scanner: exposed files (`.env`, `.git`, backups), missing security headers,
  outdated server software. Runs with `-ask no` so it never prompts.
- **Wapiti** (`pip install wapiti3`) — a full web-application scanner that probes forms and
  links for SQL injection, XSS, command injection, file inclusion and exposed backups with
  harmless test values. At `active` level it enables its injection modules.

None of them logs in by force, floods, or exploits. They are skipped (with a note) when the
tool is not installed. Tune run time with `--option nikto_seconds=240 --option wapiti_seconds=300`.

## 24. Code & dependency scanners (round 22): Bandit, detect-secrets, pip-audit, gosec

On a `codebase` target these run at the gentlest (`passive`) level — they only read files:

- **Bandit** (`pip install bandit`) — Python security linter: `shell=True`, hardcoded passwords, weak crypto (MD5),
  unsafe YAML/pickle, and more. Runs at medium+ severity (`-ll`).
- **detect-secrets** (`pip install detect-secrets`) — secrets committed in code: API keys, AWS keys, tokens, private
  keys, high-entropy strings. Scans all files, not just git-tracked ones.
- **pip-audit** (`pip install pip-audit`) — known CVEs in the project's Python dependencies, from every
  `requirements*.txt` (and `pyproject.toml`/`poetry.lock`). Needs network for the vulnerability database.
- **gosec** (binary, or the pinned `securego/gosec` Docker image) — Go security checker: command injection, weak
  crypto, unhandled errors, hardcoded credentials. Runs with the network disabled.

These complement Semgrep, Gitleaks and TruffleHog (already built in) with language-specific depth. Each is skipped
(with a note) when its tool is missing or the codebase has no matching files.

## 25. Server, container & cluster hardening (round 23): Lynis, Docker Bench, kube-bench

Read-only hardening audits against industry benchmarks:

- **Lynis** (`host://local` target; git clone https://github.com/CISOfy/lynis) — audits the local Linux server:
  SSH config, firewall, kernel settings, file permissions, accounts, logging. Warnings become medium findings,
  suggestions low. Runs best as root.
- **Docker Bench** (`container`/`host` target; pinned `docker/docker-bench-security` image) — the CIS Docker
  Benchmark for a Docker host: daemon, image and container settings. Needs the Docker socket.
- **kube-bench** (`k8s://CONTEXT` target; pinned `aquasec/kube-bench` image) — the CIS Kubernetes Benchmark for a
  cluster's control plane and nodes. FAIL → medium, WARN → low, each with the CIS remediation.

Each is skipped (with a note) when its tool/image or the thing it audits isn't reachable.

## 26. Binary, rule-based & mobile analysis (round 24): checksec, YARA, APKLeaks

Read-only static analysis of compiled binaries, files and Android apps:

- **checksec** (`pip install checksec.py`) — for each binary in the target, which exploit mitigations are built in
  (RELRO, stack canary, NX, PIE, FORTIFY). Missing NX or canary is medium; missing RELRO/PIE is low.
- **YARA** (`pip install yara-python`) — matches files against YARA rules. secagent ships a small high-signal
  default set (web shells, reverse shells, committed private keys, base64-piped-to-shell). Point it at your own
  rules with `--option yara_rules=/path/to/rules` (a file or a directory of `.yar`).
- **APKLeaks** (`pip install apkleaks`, needs Java/jadx) — pulls URLs, endpoints, and secrets (API keys, tokens,
  Firebase, AWS) out of an Android `.apk`. Secret-like results are high, endpoints low.

Each is skipped (with a note) when its tool, Java/jadx, or a matching file is missing.
