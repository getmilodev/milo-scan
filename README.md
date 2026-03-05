# milo-scan

[![npm version](https://img.shields.io/npm/v/milo-scan.svg)](https://www.npmjs.com/package/milo-scan)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

**Find security holes in your OpenClaw gateway config before attackers do.**

One command. Ten checks. Zero dependencies. Nothing leaves your machine.

```bash
npx milo-scan
```

That's it. You'll get a letter grade (A–F) and actionable fix commands for every issue found.

---

## Why This Exists

Most OpenClaw and NanoClaw setups ship with default configs that are wide open — no auth, no TLS, gateway bound to `0.0.0.0`. We've seen it hundreds of times.

milo-scan catches the 10 most dangerous misconfigurations in seconds, so you can fix them before they become incidents.

## What It Checks

| # | Check | Severity | What It Catches |
|---|-------|----------|-----------------|
| 1 | **Gateway binding** | 🔴 Critical | Gateway exposed to all network interfaces |
| 2 | **Authentication** | 🔴 Critical | Missing or weak auth tokens |
| 3 | **TLS/HTTPS** | 🔴 Critical | Unencrypted traffic on public-facing gateways |
| 4 | **Hardcoded secrets** | 🔴 Critical | API keys or tokens sitting in your config file |
| 5 | **Exec permissions** | 🟡 Warning | Skills with unrestricted command execution |
| 6 | **CORS policy** | 🟡 Warning | Cross-origin requests wide open |
| 7 | **Rate limiting** | 🟡 Warning | No abuse protection configured |
| 8 | **Port config** | 🔵 Info | Default or privileged port usage |
| 9 | **Logging** | 🔵 Info | Access logs not enabled |
| 10 | **Memory encryption** | 🔵 Info | Agent memory stored unencrypted |

## Usage

### Scan default location
```bash
npx milo-scan
```
Automatically finds `gateway.yaml`, `gateway.yml`, or `config/gateway.yaml` in your project.

### Scan a specific file
```bash
npx milo-scan ./path/to/gateway.yaml
```

### Install globally
```bash
npm install -g milo-scan
milo-scan
```

## Grading Scale

| Grade | Score | Meaning |
|-------|-------|---------|
| **A** | 90–100 | Well hardened. Ship it. |
| **B** | 75–89 | Solid, minor improvements possible. |
| **C** | 60–74 | Real issues. Fix before deploying. |
| **D** | 40–59 | Significant security gaps. |
| **F** | 0–39 | Critical exposure. Fix immediately. |

## Example Output

```
🔒 Milo Scan — OpenClaw Security Audit
   Scanning: ./gateway.yaml

🚨 CRITICAL (2)
  ✗ Gateway bound to 0.0.0.0
    Your gateway is accessible from any network interface.
    Fix: Set host: 127.0.0.1

  ✗ No authentication configured
    Anyone who can reach your gateway can control your agent.
    Fix: Add auth_token: <random-32-char-string>

⚠ WARNINGS (1)
  ⚠ No rate limiting
    No rate limiting detected.
    Fix: Add rate_limit configuration

✓ PASSED (4)
  ✓ TLS/HTTPS
  ✓ Exec permissions
  ✓ No hardcoded secrets
  ✓ CORS policy

────────────────────────────
Security Grade: D
────────────────────────────

🔗 Need help fixing these? → https://getmilo.dev/security
```

## Privacy & Trust

- **Zero dependencies** — single file, nothing to audit but one script
- **Runs locally** — your config never leaves your machine
- **No telemetry** — no analytics, no tracking, no network calls
- **MIT licensed** — use it however you want

## What To Do After Your Scan

Got your grade? Here's the path forward:

| Your Grade | Recommended Next Step |
|------------|----------------------|
| **A or B** | Set up [Milo Watch](https://github.com/getmilodev/milo-watch) for continuous monitoring (free) |
| **C or D** | Walk through each fix yourself, or [get a professional audit →](https://getmilo.dev/security) |
| **F** | Your gateway is exposed. [Fix it now →](https://getmilo.dev/security) |

📖 **Full guide:** [Beyond Scanning — What Comes Next](./docs/BEYOND_SCANNING.md)

## Part of the Milo Security Suite

| Tool | What It Does | Cost |
|------|-------------|------|
| **milo-scan** (this) | One-time config audit | Free |
| [**Milo Watch**](https://github.com/getmilodev/milo-watch) | Daily automated scans + alerts | Free |
| [**Milo Shield**](https://github.com/getmilodev/milo-shield) | Auto-fix misconfigurations in real time | Free |
| [**Web Scanner**](https://getmilo.dev/scanner) | Browser-based OpenClaw scanner | Free |
| [**Professional Audit**](https://getmilo.dev/security) | Full security review + hardening | From $199 |
| [**AI Agent Teams**](https://getmilo.dev/agents) | Agents that handle scheduling, follow-up, ops | From $399 |

## Contributing

Found a check we should add? Open an issue or PR. We're especially interested in:

- New security checks for OpenClaw/NanoClaw configurations
- Support for additional config formats
- Integration with CI/CD pipelines

## License

MIT — [Milo](https://getmilo.dev)