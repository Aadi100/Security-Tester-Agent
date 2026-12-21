<!-- secagent:pr-summary -->
### 🛡️ secagent: this pull request adds 1 security issue

| | Issue | Where |
|---|---|---|
| 🟠 high | yaml.load without SafeLoader | `app.py:10` |

<details><summary>How to fix</summary>

- **yaml.load without SafeLoader**: Use yaml.safe\_load\(\).

</details>

🎉 1 existing issue fixed by this PR · 1 older issue not caused by this PR

<sub>secagent 0.3.0 · compared 175590a → 2d8550d · 2 changed file(s) · [full report](https://scanner.example.test/#/scan/5bfef0e1a9a5) · shows severity, title and location only</sub>