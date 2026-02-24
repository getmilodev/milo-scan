# 🔒 Milo Scan

Free OpenClaw security scanner. Audit your `gateway.yaml` in seconds.

## Quick Start

```bash
npx milo-scan
```

Or point it at a specific config:

```bash
npx milo-scan ./path/to/gateway.yaml
```

## What It Checks

| Check | Severity | Description |
|-------|----------|-------------|
| Gateway binding | Critical | Is your gateway exposed to all interfaces? |
| Authentication | Critical | Is auth configured and strong enough? |
| TLS/HTTPS | Critical | Is traffic encrypted (especially if publicly accessible)? |
| Exec permissions | Warning | Can skills run arbitrary commands? |
| CORS policy | Warning | Are cross-origin requests unrestricted? |
| Rate limiting | Warning | Is there abuse protection? |
| Hardcoded secrets | Critical | Are API keys or tokens in your config file? |
| Port configuration | Info | Using default/privileged ports? |
| Logging | Info | Are access logs enabled? |
| Memory encryption | Info | Is agent memory encrypted at rest? |

## Grading

- **A** (90-100): Well hardened
- **B** (75-89): Good, minor improvements possible
- **C** (60-74): Some issues need attention
- **D** (40-59): Significant security gaps
- **F** (0-39): Critical issues, fix immediately

## Example Output

```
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

Security Grade: D
```

## Zero Dependencies

Milo Scan is a single file with zero dependencies. It runs entirely locally — nothing leaves your machine.

## More Security Tools

- **Free web scanner**: [getmilo.dev](https://getmilo.dev)
- **Security guides**: [getmilo.dev/blog](https://getmilo.dev/blog)
- **Milo Shield**: Automated security skill for OpenClaw — [Learn more](https://getmilo.dev)

## License

MIT
