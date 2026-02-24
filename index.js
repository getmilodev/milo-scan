#!/usr/bin/env node

/**
 * Milo Scan — Free OpenClaw Security Scanner
 * Audits your gateway.yaml configuration and gives you an A-F score.
 * 
 * Usage: npx milo-scan [path-to-gateway.yaml]
 * 
 * https://getmilo.dev
 */

const fs = require('fs');
const path = require('path');

const RESET = '\x1b[0m';
const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const CYAN = '\x1b[36m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';

function banner() {
  console.log(`
${CYAN}${BOLD}  ╔══════════════════════════════════════╗
  ║     🔒 Milo Scan v1.0.0              ║
  ║     OpenClaw Security Scanner         ║
  ╚══════════════════════════════════════╝${RESET}
`);
}

function findGatewayConfig(customPath) {
  if (customPath) {
    if (fs.existsSync(customPath)) return customPath;
    console.log(`${RED}✗ File not found: ${customPath}${RESET}`);
    process.exit(1);
  }

  const searchPaths = [
    'gateway.yaml',
    'gateway.yml',
    '.openclaw/gateway.yaml',
    '.openclaw/gateway.yml',
    path.join(process.env.HOME || '~', '.openclaw/gateway.yaml'),
    path.join(process.env.HOME || '~', '.openclaw/gateway.yml'),
    '/etc/openclaw/gateway.yaml',
    '/etc/openclaw/gateway.yml',
  ];

  for (const p of searchPaths) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function parseYamlSimple(content) {
  // Simple YAML parser for flat gateway configs
  const config = {};
  const lines = content.split('\n');
  let currentSection = null;
  
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('#') || trimmed === '') continue;
    
    // Check for section headers
    if (!line.startsWith(' ') && !line.startsWith('\t') && trimmed.endsWith(':') && !trimmed.includes(': ')) {
      currentSection = trimmed.slice(0, -1);
      config[currentSection] = {};
      continue;
    }
    
    const match = trimmed.match(/^([^:]+):\s*(.*)$/);
    if (match) {
      const key = match[1].trim();
      let value = match[2].trim();
      // Remove quotes
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      if (currentSection) {
        config[currentSection] = config[currentSection] || {};
        config[currentSection][key] = value;
      } else {
        config[key] = value;
      }
    }
  }
  return config;
}

function runChecks(content, config) {
  const checks = [];
  const contentLower = content.toLowerCase();

  // Check 1: Gateway host binding
  const hostMatch = content.match(/host:\s*['"]?([^'"\s\n]+)/);
  const host = hostMatch ? hostMatch[1] : null;
  if (host === '0.0.0.0') {
    checks.push({ severity: 'critical', name: 'Gateway bound to 0.0.0.0', message: 'Your gateway is accessible from any network interface. Bind to 127.0.0.1 for local-only access.', fix: 'Set host: 127.0.0.1' });
  } else if (host === '127.0.0.1' || host === 'localhost') {
    checks.push({ severity: 'pass', name: 'Gateway binding', message: `Bound to ${host} — local only.` });
  } else if (host) {
    checks.push({ severity: 'warning', name: 'Gateway binding', message: `Bound to ${host}. Make sure this is intentional.` });
  } else {
    checks.push({ severity: 'info', name: 'Gateway binding', message: 'No host specified. Check your OpenClaw version defaults.' });
  }

  // Check 2: Auth token
  const hasAuth = contentLower.includes('auth_token') || contentLower.includes('auth:') || contentLower.includes('authentication');
  const authTokenMatch = content.match(/auth_token:\s*['"]?([^'"\s\n]*)/);
  if (!hasAuth) {
    checks.push({ severity: 'critical', name: 'No authentication configured', message: 'Anyone who can reach your gateway can control your agent.', fix: 'Add auth_token: <random-32-char-string>' });
  } else if (authTokenMatch && authTokenMatch[1].length < 16) {
    checks.push({ severity: 'warning', name: 'Weak auth token', message: `Token is only ${authTokenMatch[1].length} characters. Use at least 32 characters.`, fix: 'Generate: openssl rand -hex 32' });
  } else {
    checks.push({ severity: 'pass', name: 'Authentication', message: 'Auth token configured.' });
  }

  // Check 3: Exec permissions
  const hasExec = contentLower.includes('exec') || contentLower.includes('execute') || contentLower.includes('shell');
  const execRestricted = contentLower.includes('exec_restricted') || contentLower.includes('allow_exec: false') || contentLower.includes('exec_allowlist');
  if (hasExec && !execRestricted) {
    checks.push({ severity: 'warning', name: 'Exec permissions unrestricted', message: 'Skills can execute arbitrary commands on your system.', fix: 'Add exec_restricted: true or define an exec_allowlist' });
  } else if (execRestricted) {
    checks.push({ severity: 'pass', name: 'Exec permissions', message: 'Execution is restricted.' });
  }

  // Check 4: TLS/HTTPS
  const hasTLS = contentLower.includes('tls') || contentLower.includes('https') || contentLower.includes('ssl') || contentLower.includes('cert');
  if (!hasTLS && host === '0.0.0.0') {
    checks.push({ severity: 'critical', name: 'No TLS/HTTPS', message: 'Traffic is unencrypted AND publicly accessible. Credentials sent in plaintext.', fix: 'Configure TLS or use a reverse proxy with HTTPS' });
  } else if (!hasTLS) {
    checks.push({ severity: 'info', name: 'No TLS configured', message: 'OK if running locally, but add TLS for any remote access.' });
  } else {
    checks.push({ severity: 'pass', name: 'TLS/HTTPS', message: 'TLS configuration detected.' });
  }

  // Check 5: Hardcoded secrets
  const secretPatterns = [
    { pattern: /sk-[a-zA-Z0-9]{20,}/, name: 'OpenAI API key' },
    { pattern: /sk_live_[a-zA-Z0-9]{20,}/, name: 'Stripe live key' },
    { pattern: /ghp_[a-zA-Z0-9]{36}/, name: 'GitHub personal token' },
    { pattern: /xoxb-[0-9]+-[0-9]+-[a-zA-Z0-9]+/, name: 'Slack bot token' },
    { pattern: /AKIA[A-Z0-9]{16}/, name: 'AWS access key' },
    { pattern: /AIza[a-zA-Z0-9_-]{35}/, name: 'Google API key' },
  ];

  let secretsFound = 0;
  for (const sp of secretPatterns) {
    if (sp.pattern.test(content)) {
      checks.push({ severity: 'critical', name: `Hardcoded ${sp.name}`, message: `Found what looks like a ${sp.name} in your config file.`, fix: 'Move secrets to environment variables: ${ENV_VAR_NAME}' });
      secretsFound++;
    }
  }
  if (secretsFound === 0) {
    checks.push({ severity: 'pass', name: 'No hardcoded secrets', message: 'No obvious API keys or tokens found in config.' });
  }

  // Check 6: Port
  const portMatch = content.match(/port:\s*(\d+)/);
  const port = portMatch ? parseInt(portMatch[1]) : null;
  if (port && port < 1024 && port !== 443 && port !== 80) {
    checks.push({ severity: 'warning', name: 'Privileged port', message: `Using port ${port} requires root. Consider using a port > 1024.` });
  } else if (port === 3000 || port === 8080) {
    checks.push({ severity: 'info', name: 'Common default port', message: `Port ${port} is a common default. Fine locally, but be aware it's a known target.` });
  }

  // Check 7: CORS
  const hasCORS = contentLower.includes('cors') || contentLower.includes('access-control');
  const corsWildcard = content.includes('*') && hasCORS;
  if (corsWildcard) {
    checks.push({ severity: 'warning', name: 'CORS wildcard', message: 'CORS allows all origins (*). Restrict to specific domains.', fix: 'Set allowed_origins to your specific domain(s)' });
  }

  // Check 8: Rate limiting
  const hasRateLimit = contentLower.includes('rate_limit') || contentLower.includes('ratelimit') || contentLower.includes('throttle');
  if (!hasRateLimit) {
    checks.push({ severity: 'warning', name: 'No rate limiting', message: 'No rate limiting detected. Your gateway is vulnerable to abuse.', fix: 'Add rate_limit configuration or use a reverse proxy' });
  } else {
    checks.push({ severity: 'pass', name: 'Rate limiting', message: 'Rate limiting configured.' });
  }

  // Check 9: Logging
  const hasLogging = contentLower.includes('log') || contentLower.includes('audit');
  if (!hasLogging) {
    checks.push({ severity: 'info', name: 'No logging configured', message: 'Consider enabling access logs for security monitoring.' });
  }

  // Check 10: Memory/context security
  const hasMemoryEncryption = contentLower.includes('encrypt') || contentLower.includes('memory_encryption');
  if (!hasMemoryEncryption) {
    checks.push({ severity: 'info', name: 'No memory encryption', message: 'Agent memory is stored in plaintext. Consider encrypting sensitive context.' });
  }

  return checks;
}

function calculateGrade(checks) {
  let score = 100;
  for (const check of checks) {
    switch (check.severity) {
      case 'critical': score -= 25; break;
      case 'warning': score -= 10; break;
      case 'info': score -= 3; break;
    }
  }
  score = Math.max(0, score);
  
  if (score >= 90) return { grade: 'A', color: GREEN };
  if (score >= 75) return { grade: 'B', color: GREEN };
  if (score >= 60) return { grade: 'C', color: YELLOW };
  if (score >= 40) return { grade: 'D', color: YELLOW };
  return { grade: 'F', color: RED };
}

function printResults(checks, grade, configPath) {
  console.log(`${DIM}Scanning: ${configPath}${RESET}\n`);
  
  const critical = checks.filter(c => c.severity === 'critical');
  const warnings = checks.filter(c => c.severity === 'warning');
  const info = checks.filter(c => c.severity === 'info');
  const passed = checks.filter(c => c.severity === 'pass');

  if (critical.length > 0) {
    console.log(`${RED}${BOLD}🚨 CRITICAL (${critical.length})${RESET}`);
    for (const c of critical) {
      console.log(`  ${RED}✗ ${c.name}${RESET}`);
      console.log(`    ${c.message}`);
      if (c.fix) console.log(`    ${CYAN}Fix: ${c.fix}${RESET}`);
    }
    console.log();
  }

  if (warnings.length > 0) {
    console.log(`${YELLOW}${BOLD}⚠ WARNINGS (${warnings.length})${RESET}`);
    for (const c of warnings) {
      console.log(`  ${YELLOW}⚠ ${c.name}${RESET}`);
      console.log(`    ${c.message}`);
      if (c.fix) console.log(`    ${CYAN}Fix: ${c.fix}${RESET}`);
    }
    console.log();
  }

  if (info.length > 0) {
    console.log(`${DIM}ℹ INFO (${info.length})${RESET}`);
    for (const c of info) {
      console.log(`  ${DIM}ℹ ${c.name}: ${c.message}${RESET}`);
    }
    console.log();
  }

  if (passed.length > 0) {
    console.log(`${GREEN}${BOLD}✓ PASSED (${passed.length})${RESET}`);
    for (const c of passed) {
      console.log(`  ${GREEN}✓ ${c.name}${RESET}`);
    }
    console.log();
  }

  console.log(`${BOLD}Security Grade: ${grade.color}${grade.grade}${RESET}`);
  console.log();
  console.log(`${DIM}────────────────────────────────────────${RESET}`);
  console.log(`${DIM}For hardening guides and security tools:${RESET}`);
  console.log(`${CYAN}https://getmilo.dev${RESET}`);
  console.log(`${DIM}────────────────────────────────────────${RESET}`);
}

function main() {
  banner();

  const customPath = process.argv[2];
  const configPath = findGatewayConfig(customPath);

  if (!configPath) {
    console.log(`${YELLOW}No gateway.yaml found.${RESET}`);
    console.log(`\nUsage: ${CYAN}npx milo-scan ./path/to/gateway.yaml${RESET}`);
    console.log(`\nSearched in:`);
    console.log(`  ./gateway.yaml`);
    console.log(`  ./.openclaw/gateway.yaml`);
    console.log(`  ~/.openclaw/gateway.yaml`);
    console.log(`  /etc/openclaw/gateway.yaml`);
    console.log();
    console.log(`${DIM}Or scan your config online: ${CYAN}https://getmilo.dev${RESET}`);
    process.exit(0);
  }

  const content = fs.readFileSync(configPath, 'utf-8');
  const config = parseYamlSimple(content);
  const checks = runChecks(content, config);
  const grade = calculateGrade(checks);

  printResults(checks, grade, configPath);
}

main();
