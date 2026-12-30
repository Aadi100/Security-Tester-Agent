# secagent — Video Narration Script

This is the exact script for a guidance video. Open the **Complete Guide** deck full-screen
(press **F**), hit record, and read one block per slide, moving with the **→** arrow key.
Total run time at a calm pace: about **7–8 minutes**.

**How to record:** any screen recorder works — on Windows press `Win + G` (Xbox Game Bar) or use
OBS Studio (free); on Mac press `Cmd + Shift + 5`. Record the browser tab showing the deck, speak
the lines below, and advance with the arrow key as you reach each new slide.

---

### Slide 1 — Title
"This is secagent — an AI security scanning agent. With a single command it points dozens of
professional security tools at a system you own, reads every result, ranks it by real-world risk,
and gives you one clear, graded report. Let me show you what's inside and how to use it."

### Slide 2 — The idea
"Normally a security review means running twenty different tools, each with its own flags and output,
and then drowning in thousands of lines. secagent does it in three moves: you point it at a target,
it runs the right tools for that target, and it hands back one report — duplicates merged, ranked by
risk, and with a plain-English fix for every issue."

### Slide 3 — Safety first
"The most important thing: this is built for authorized testing only. Anything beyond read-only has
to be listed in a scope file — the systems you own or have written permission to test. Active testing
needs an explicit confirmation flag. By default it only reads what any visitor can already see. And it
never stores passwords, tokens or keys — anywhere."

### Slide 4 — Install and run
"Getting started is three lines. Install it with pip. Create your scope file with 'scope init'. Then
scan — and with no flags, that scan is completely read-only. You can list every engine and check your
setup any time with 'secagent engines' and 'secagent selftest'."

### Slide 5 — Scan levels
"You control how deep it goes. Passive is the default — it only reads public information. Safe adds
non-destructive probes and needs the target in your scope file. Active sends real test inputs to find
things like injection, and needs proof you own the target. You're always in control."

### Slide 6 — Targets
"It understands eight kinds of target automatically — a website or API, a codebase, a whole domain, a
server, a container image, a cloud account, a Kubernetes cluster, or a mobile app. You give it the
target; it picks the right tools."

### Slide 7 — Web and API
"For a running website it brings the classics: Nikto for the web server, Wapiti and OWASP ZAP for the
application itself, Nuclei for thousands of known-vulnerability templates, testssl for your encryption,
plus firewall detection and port mapping. And built-in checks for the full OWASP Top 10."

### Slide 8 — Code and secrets
"Point it at a repository and everything stays on your machine. Semgrep for deep code analysis, Bandit
for Python, gosec for Go, and three different secret scanners — Gitleaks, TruffleHog and detect-secrets —
that even read your git history for leaked keys."

### Slide 9 — Dependencies
"It checks your supply chain too — Trivy, Grype, OSV-Scanner and pip-audit find libraries with known
vulnerabilities, and Syft generates a full bill of materials so you know exactly what's in your build."

### Slide 10 — Recon
"Give it a domain and it maps your whole attack surface the way an attacker would — subfinder and amass
discover subdomains, dnsx and httpx probe what's live, naabu finds open ports, and it flags subdomain
takeovers and expiring certificates."

### Slide 11 — Cloud and Kubernetes
"For infrastructure: Prowler runs hundreds of checks across AWS, Azure and Google Cloud, Checkov catches
misconfigurations in your Terraform before you deploy, and Trivy-K8s and kube-bench audit a Kubernetes
cluster against the industry benchmark."

### Slide 12 — Host and containers
"For servers and containers, Lynis audits a Linux machine's hardening — SSH, firewall, kernel, permissions —
and Docker Bench checks your Docker setup against the CIS benchmark. It even reads your logs for signs of
an attack in progress."

### Slide 13 — Malware, binaries, mobile
"It also matches files against YARA rules to catch web shells and planted keys, scans with ClamAV, checks
which exploit protections your compiled binaries were built with, and analyses Android and iOS apps for
secrets and insecure settings."

### Slide 14 — The report
"Here's a real scan of a deliberately vulnerable test app. One report: an overall grade — this one failed —
the findings broken down by severity, and each issue with where it is and how to fix it. You immediately
know what to deal with first."

### Slide 15 — OWASP coverage
"The report maps everything to the OWASP Top 10 for 2025 — it shows you what was checked, what has problems,
and, honestly, what still needs a human to look at. It doesn't pretend to have tested things it couldn't."

### Slide 16 — Beyond findings
"It goes further than a list. It ranks each issue by whether it's actually being exploited in the wild, links
findings into real attack paths, can open a pull request with the fix, file de-duplicated GitHub or Jira
tickets, generate compliance evidence for PCI, ISO and CIS, and it has a team dashboard with roles."

### Slide 17 — Where the line is
"One thing I want to be clear about: secagent is a defender's tool. It finds weaknesses and tells you how to
close them. It deliberately does not crack passwords, break in, run command-and-control, phish, or flood a
service. Instead it does the defensive equivalent — it checks your password policy, safely detects the
vulnerability and tells you how to patch it, checks your anti-spoofing, and flags missing rate limits."

### Slide 18 — Recipes
"Here are the commands you'll actually use — scanning a website with an HTML report, scanning a codebase,
mapping a domain, checking a container image before you ship, and opening fix PRs or tickets from the last
scan. Copy, paste, done."

### Slide 19 — Everything inside
"All together that's forty-seven engines, across web, code, secrets, dependencies, recon, cloud, Kubernetes,
host and container hardening, malware, binaries and mobile. A full professional toolbox behind one command."

### Slide 20 — Close
"So — scan something you own today. Start read-only on your own site or repository, read the graded report,
and fix the critical and high findings first; secagent already tells you how. That's secagent. Thanks for
watching."

---

**Tip:** if you'd rather a shorter video, slides 1, 3, 6, 14, 17 and 20 alone make a tight 3-minute overview.
