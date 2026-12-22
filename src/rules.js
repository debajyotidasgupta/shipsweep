/**
 * Curated deterministic static analysis & modern SaaS / vibe-code launch-gate rules.
 * Covers:
 *  - Hardcoded secrets & live credentials (masked server-side before report/AI output)
 *  - Real code vulnerabilities (SQLi, RCE, Path Traversal, Auth Bypass, XSS, SSRF, Weak Crypto)
 *  - Modern AI-app / SaaS launch blockers (Next.js/Vite client secret leaks, Supabase/Firebase RLS gaps,
 *    unprotected LLM/payment wallet-drain routes, unverified payment webhooks)
 *  - Safe deterministic auto-fixable hygiene rules
 */

export const SECRET_RULES = [
  {
    id: 'secret-openai-key',
    severity: 'critical',
    category: 'secrets',
    title: 'Hardcoded OpenAI API Key',
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    advice: 'Revoke this key in OpenAI dashboard immediately and load it via process.env.OPENAI_API_KEY.',
  },
  {
    id: 'secret-anthropic-key',
    severity: 'critical',
    category: 'secrets',
    title: 'Hardcoded Anthropic API Key',
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    advice: 'Rotate this key immediately and load it from ANTHROPIC_API_KEY at runtime.',
  },
  {
    id: 'secret-stripe-live',
    severity: 'critical',
    category: 'secrets',
    title: 'Hardcoded Stripe Live Key',
    pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
    advice: 'Roll this Stripe live key right away; never commit secret keys to source control.',
  },
  {
    id: 'secret-aws-key',
    severity: 'critical',
    category: 'secrets',
    title: 'Hardcoded AWS Access Key ID',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    advice: 'Deactivate this IAM access key and use environment variables or IAM roles.',
  },
  {
    id: 'secret-github-token',
    severity: 'critical',
    category: 'secrets',
    title: 'Hardcoded GitHub Token',
    pattern: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    advice: 'Revoke the token in GitHub Settings → Developer settings and inject via CI/host secrets.',
  },
  {
    id: 'secret-slack-token',
    severity: 'critical',
    category: 'secrets',
    title: 'Hardcoded Slack Token',
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
    advice: 'Rotate this Slack token and inject it via environment variables.',
  },
  {
    id: 'secret-google-api',
    severity: 'high',
    category: 'secrets',
    title: 'Hardcoded Google API Key',
    pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/g,
    advice: 'Restrict the key by HTTP referrer/IP or move it server-side into an env var.',
  },
  {
    id: 'secret-private-key',
    severity: 'critical',
    category: 'secrets',
    title: 'Embedded Private Key Block',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
    advice: 'Remove the private key from the repo and rotate it immediately.',
  },
  {
    id: 'secret-password-literal',
    severity: 'high',
    category: 'secrets',
    title: 'Hardcoded Password or Secret Assignment',
    pattern: /\b(?:password|passwd|db_pass|secret_key|jwt_secret)\s*[:=]\s*['"`](?!<|\$\{|process\.env|os\.getenv|your_|changeme|example|xxx|test\b)[^'"`\n]{8,120}['"`]/gi,
    advice: 'Move credentials to environment variables and rotate any exposed password.',
  },
];

export const SECURITY_RULES = [
  // ── Critical real code vulnerabilities (ReDoS-safe, bounded quantifiers) ───
  {
    id: 'sec-sql-injection',
    severity: 'critical',
    category: 'injection',
    title: 'SQL Injection via Unparameterized Query',
    pattern: /(?:f['"](?:SELECT\s+[^\n;]{1,120}\s+FROM\s+|INSERT\s+INTO\s+|UPDATE\s+[A-Za-z_][\w."`]{0,60}\s+SET\s+|DELETE\s+FROM\s+)[^\n'"]{0,180}\{[^}\n]{1,60}\}|(?:SELECT\s+[^\n;]{1,120}\s+FROM\s+|INSERT\s+INTO\s+|UPDATE\s+[A-Za-z_][\w."`]{0,60}\s+SET\s+|DELETE\s+FROM\s+)[^\n;]{0,180}(?:\$\{[^}\n]{1,80}\}|['"]\s*\+\s*[a-zA-Z_$][\w$.]{0,40}|%s[^\n;]{0,30}%\s*\(?[a-zA-Z_]))/gi,
    advice: 'Use parameterized queries / prepared statements ($1, ?) or an ORM query builder instead of interpolating user input into SQL.',
  },
  {
    id: 'sec-cmd-injection',
    severity: 'critical',
    category: 'rce',
    title: 'OS Command Injection (`shell=True` / Dynamic `exec`)',
    pattern: /(?:subprocess\.[a-zA-Z_]+\([^)\n]{0,160}shell\s*=\s*True|os\.system\s*\(\s*f?['"][^)\n]{0,160}\{|(?:child_process\.|(?<![.\w]))execSync\s*\(\s*`[^`\n]{0,160}\$\{|child_process\.exec\s*\(\s*`[^`\n]{0,160}\$\{)/g,
    advice: 'Pass arguments as an immutable array with shell=False / execFile() and strictly allowlist user parameters.',
  },
  {
    id: 'sec-path-traversal',
    severity: 'critical',
    category: 'file-access',
    title: 'Arbitrary File Read / Path Traversal',
    pattern: /(?:fs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream)|res\.sendFile|(?<![.\w])open)\s*\([^)\n]{0,160}(?:req\.(?:query|params|body)|request\.(?:args|form))/g,
    advice: 'Resolve with path.resolve(), verify the normalized path starts with your safe base directory, and reject ".." segments.',
  },
  {
    id: 'sec-jwt-unverified',
    severity: 'critical',
    category: 'auth',
    title: 'Unverified JWT Decode Used for Auth',
    pattern: /(?:jwt\.decode\s*\(|verify_signature['"]?\s*:\s*False|algorithms\s*:\s*\[\s*['"]none['"])/g,
    advice: 'Always call jwt.verify(token, SECRET) with an explicit algorithm allowlist; jwt.decode() does not check signatures and can be forged.',
  },
  {
    id: 'sec-rce-eval',
    severity: 'critical',
    category: 'rce',
    title: 'Remote Code Execution (`eval` / `new Function`)',
    pattern: /\b(?:eval\s*\(|new\s+Function\s*\()/g,
    advice: 'Never evaluate dynamic expressions from user input. Use JSON.parse() or a safe parser/dispatch table.',
  },
  {
    id: 'sec-unsafe-pickle',
    severity: 'critical',
    category: 'rce',
    title: 'Unsafe Deserialization (`pickle.loads` / `yaml.load`)',
    pattern: /\b(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)\n]*SafeLoader)[^)\n]{1,120}\))/g,
    autoFixable: true,
    advice: 'Deserializing untrusted pickle/YAML payloads enables arbitrary code execution. ShipSweep auto-hardens yaml.load() to yaml.safe_load() in clean-source.zip.',
  },
  {
    id: 'vibe-client-secret-leak',
    severity: 'critical',
    category: 'bundle-leak',
    title: 'Server Secret Exposed to Client Bundle (`NEXT_PUBLIC_` / `VITE_`)',
    pattern: /\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|API_KEY|DATABASE_URL|ACCESS_TOKEN|ADMIN_KEY)[A-Z0-9_]*\b/g,
    advice: 'Variables prefixed with NEXT_PUBLIC_ or VITE_ are inlined into public browser JavaScript. Move this secret to a server-only env var immediately.',
  },

  // ── High real code vulnerabilities ─────────────────────────────────────────
  {
    id: 'sec-xss-sink',
    severity: 'high',
    category: 'xss',
    title: 'Cross-Site Scripting Sink (`dangerouslySetInnerHTML` / `innerHTML`)',
    pattern: /(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()/g,
    advice: 'Sanitize untrusted HTML with DOMPurify before rendering, or render plain React text nodes.',
  },
  {
    id: 'sec-ssrf',
    severity: 'high',
    category: 'ssrf',
    title: 'Server-Side Request Forgery (Unvalidated Outbound Fetch)',
    pattern: /\b(?:fetch|axios\.(?:get|post)|requests\.(?:get|post))\s*\(\s*(?:req\.(?:body|query|params)\.[a-zA-Z0-9_.]+|user_?url|webhook_?url)/gi,
    advice: 'Validate URL protocol (https only), block private/loopback/metadata IPs (127.0.0.1, 169.254.169.254), and allowlist target domains.',
  },
  {
    id: 'sec-tls-disabled',
    severity: 'high',
    category: 'crypto',
    title: 'TLS Certificate Verification Disabled',
    pattern: /(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False)/g,
    autoFixable: true,
    advice: 'ShipSweep auto-hardens rejectUnauthorized: false to true in clean-source.zip so outbound requests resist MITM attacks.',
  },
  {
    id: 'sec-weak-hash',
    severity: 'high',
    category: 'crypto',
    title: 'Weak Hash Algorithm (`MD5` / `SHA1`) Used on Sensitive Data',
    pattern: /(?:createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\s*\()/gi,
    advice: 'Replace MD5/SHA1 with Argon2id or bcrypt for passwords, or SHA-256/HMAC-SHA256 for integrity checks.',
  },

  // ── Medium misconfigurations & exposures ───────────────────────────────────
  {
    id: 'sec-cors-wildcard',
    severity: 'medium',
    category: 'config',
    title: 'Wildcard CORS Origin (`*`)',
    pattern: /(?:Access-Control-Allow-Origin['"`]?\s*[:,]\s*['"`]\*['"`]|allow_origins\s*=\s*\[\s*['"`]\*['"`]\s*\]|cors\(\s*\{\s*origin\s*:\s*['"`]\*['"`])/gi,
    advice: 'Restrict CORS origins to your explicit production domain(s) before launch.',
  },
  {
    id: 'sec-insecure-cookie',
    severity: 'medium',
    category: 'auth',
    title: 'Insecure Cookie Flags (`httpOnly: false` / `secure: false`)',
    pattern: /(?:httpOnly\s*:\s*false|secure\s*:\s*false)/g,
    autoFixable: true,
    advice: 'ShipSweep auto-hardens httpOnly and secure flags to true in clean-source.zip to prevent session cookie theft.',
  },
  {
    id: 'sec-stack-exposure',
    severity: 'medium',
    category: 'exposure',
    title: 'Raw Stack Trace Returned to Client',
    pattern: /res\.(?:status\(\d+\)\.)?(?:json|send)\s*\([^)\n]{0,120}\berr\.stack\b/g,
    advice: 'Log err.stack server-side only and return a generic error ID/message to clients in production.',
  },
  {
    id: 'sec-debug-true',
    severity: 'medium',
    category: 'config',
    title: 'Debug Mode Hardcoded On',
    pattern: /\bDEBUG\s*[:=]\s*(?:True|true)\b/g,
    advice: 'Drive DEBUG from an environment variable and default to false in production.',
  },
];

export const HYGIENE_RULES = [
  {
    id: 'hygiene-debugger',
    severity: 'medium',
    category: 'hygiene',
    title: 'Leftover `debugger` Statement',
    pattern: /^\s*debugger\s*;?\s*$/gm,
    autoFixable: true,
    advice: 'Automatically stripped in clean-source.zip.',
  },
  {
    id: 'hygiene-localhost',
    severity: 'medium',
    category: 'hygiene',
    title: 'Hardcoded `localhost` / `127.0.0.1` Endpoint',
    pattern: /https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/g,
    advice: 'Replace with an environment variable (e.g., NEXT_PUBLIC_APP_URL) before deploying.',
  },
  {
    id: 'hygiene-console-log',
    severity: 'low',
    category: 'hygiene',
    title: 'Debug `console.log` / `console.debug` Statement',
    pattern: /\bconsole\.(?:log|debug|info)\s*\(/g,
    autoFixable: true,
    advice: 'Stripped automatically when console removal is enabled, or swap for a structured logger.',
  },
  {
    id: 'hygiene-todo',
    severity: 'info',
    category: 'hygiene',
    title: 'Unresolved `TODO` / `FIXME` / `HACK` Comment',
    pattern: /\b(?:TODO|FIXME|HACK|XXX)\b[:\s-]*(.*)$/gm,
    advice: 'Kept intact so pre-launch reminders are never silently lost; review before shipping.',
  },
];

export const ALL_RULES = [...SECURITY_RULES, ...SECRET_RULES, ...HYGIENE_RULES];

export const SEVERITY_WEIGHTS = {
  critical: 14,
  high: 8,
  medium: 3,
  low: 1,
  info: 0,
};

export function maskSecret(str) {
  if (!str || str.length <= 10) return '***';
  return `${str.slice(0, 6)}...${str.slice(-4)}`;
}

/**
 * Mask all known secret tokens, private keys, password literals, and .env values
 * inside any text snippet BEFORE storing in reports or transmitting to Detailed AI Review.
 */
export function redactSecretsInText(text, { isEnvFile = false } = {}) {
  if (!text) return '';
  let out = String(text);

  if (isEnvFile) {
    out = out
      .split('\n')
      .map((line) => {
        const m = line.match(/^(\s*(?:\d+\s*\|\s*)?(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)(.+)$/);
        if (!m) return line;
        const val = m[2].trim();
        if (!val || val.startsWith('#')) return line;
        return `${m[1]}[REDACTED]`;
      })
      .join('\n');
  }

  for (const rule of SECRET_RULES) {
    if (rule.id === 'secret-password-literal') {
      out = out.replace(
        /(\b(?:password|passwd|db_pass|secret_key|jwt_secret)\s*[:=]\s*['"`])([^'"`\n]{4,120})(['"`])/gi,
        '$1[REDACTED]$3'
      );
      continue;
    }
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    out = out.replace(re, (match) => maskSecret(match));
  }

  // Also mask credentials embedded in connection strings (postgres://user:pass@host)
  out = out.replace(/((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:/@\s]+:)([^@\s]+)(@)/gi, '$1[REDACTED]$3');
  return out;
}
