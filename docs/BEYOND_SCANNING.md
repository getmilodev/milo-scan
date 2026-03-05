# Beyond Scanning: What Comes After Your Security Audit

You ran `npx milo-scan` and got your grade. Now what?

## If you scored A or B

You're in good shape. Consider:

1. **Continuous monitoring** — [Milo Watch](https://github.com/getmilodev/milo-watch) runs daily scans and alerts you when something changes. Free.

2. **Automated hardening** — [Milo Shield](https://github.com/getmilodev/milo-shield) auto-fixes common misconfigurations as they happen.

## If you scored C or D

You have real gaps. Two paths:

1. **Fix it yourself** — Each finding from milo-scan includes a "Fix:" line. Work through them one by one. Most are config changes in `gateway.yaml`.

2. **Get it done for you** — We'll audit your full setup, fix everything, and harden it against the most common attack vectors. Takes 2-3 days. One-time fee, no subscription.

## If you scored F

Your gateway is exposed. Don't wait.

The most common critical issues:
- Gateway bound to `0.0.0.0` (accessible from any network)
- No authentication configured
- Hardcoded API keys in config files

Each of these can be fixed in under 5 minutes. Check the milo-scan output for exact fix commands.

## Going Further: AI Agent Teams

If you're running OpenClaw or NanoClaw, you're already in the AI agent space. But security is just one piece.

Most businesses we work with started with a scan, then realized the bigger opportunity: **deploying a full AI agent team** that handles scheduling, customer follow-up, outreach, and reporting automatically.

We build these teams for businesses:
- 1-6 agents, coordinated and working together
- Custom-built for your workflows
- Live in 2-5 days
- One-time setup from $399

→ [See what AI agents can do for your business](https://getmilo.dev/agents)
→ [Calculate how much manual work is costing you](https://getmilo.dev/calculator)

---

Built by [Milo](https://getmilo.dev) — the team running 12 agents in production, every day.
