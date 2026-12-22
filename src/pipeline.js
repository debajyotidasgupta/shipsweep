import crypto from 'node:crypto';
import path from 'node:path';
import AdmZip from 'adm-zip';
import * as esbuild from 'esbuild';
import { createTwoFilesPatch } from 'diff';
import { cleanCStyleComments, cleanPythonComments } from './commentCleaner.js';
import { ALL_RULES, SECRET_RULES, SECURITY_RULES, HYGIENE_RULES, SEVERITY_WEIGHTS, maskSecret, redactSecretsInText } from './rules.js';
import { queryOsvDependencies } from './osvScanner.js';
import {
  verifyFileSyntax,
  verifyExportsPreserved,
  verifyPatchApplies,
  verifyNoRawSecretLeak,
  buildLocalVerifyPlan,
} from './buildVerifier.js';

const EXCLUDED_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  'dist',
  'build',
  'out',
  '.vercel',
  '.turbo',
  '__pycache__',
  '.venv',
  'venv',
  'coverage',
  '.cache',
  '.idea',
  '.vscode',
]);

const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.pdf', '.zip', '.tar', '.gz', '.mp4', '.mp3', '.wav',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.lock',
]);

const LOCKFILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'poetry.lock',
  'Cargo.lock',
  'uv.lock',
]);

const C_STYLE_EXTS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.css', '.scss', '.java', '.c', '.cpp']);
const CODE_SAST_EXTS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.go', '.rb', '.php', '.java', '.cs']);
const ESBUILD_LOADERS = {
  '.js': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.jsx': 'jsx',
  '.ts': 'ts',
  '.tsx': 'tsx',
  '.css': 'css',
};

const REQUIRED_GITIGNORE = ['.env', '.env.local', 'node_modules/', '.next/', 'dist/', '__pycache__/'];

function normalizePath(p) {
  const cleaned = String(p || '')
    .replace(/\\/g, '/')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const safeParts = cleaned
    .split('/')
    .filter((seg) => seg && seg !== '.' && seg !== '..');
  return safeParts.join('/');
}

function shouldExcludePath(filePath) {
  const norm = normalizePath(filePath);
  const parts = norm.split('/');
  const base = parts[parts.length - 1];
  if (!base) return { excluded: true, reason: 'directory' };
  if (norm.startsWith('__MACOSX/')) return { excluded: true, reason: 'macos-meta' };
  for (const seg of parts.slice(0, -1)) {
    if (EXCLUDED_DIRS.has(seg)) return { excluded: true, reason: `excluded-dir:${seg}` };
  }
  if (LOCKFILES.has(base)) return { excluded: true, reason: 'lockfile' };
  if (/\.min\.(js|css)$/i.test(base)) return { excluded: true, reason: 'already-minified' };
  const ext = path.extname(base).toLowerCase();
  if (BINARY_EXTS.has(ext)) return { excluded: true, reason: 'binary-asset' };
  return { excluded: false, reason: null };
}

function stripCommonRoot(entries) {
  if (!entries.length) return entries;
  const firstSegs = entries.map((e) => normalizePath(e.path).split('/')[0]);
  const allSame = firstSegs.every((s) => s && s === firstSegs[0]);
  const hasSlash = entries.every((e) => normalizePath(e.path).includes('/'));
  if (allSame && hasSlash) {
    const prefix = firstSegs[0] + '/';
    return entries.map((e) => ({
      ...e,
      path: normalizePath(e.path).slice(prefix.length),
    }));
  }
  return entries.map((e) => ({ ...e, path: normalizePath(e.path) }));
}

function getLineCol(content, index) {
  const before = content.slice(0, index);
  const lines = before.split('\n');
  return { line: lines.length, col: lines[lines.length - 1].length + 1 };
}

function extractSnippet(content, lineNumber, radius = 20, { isEnvFile = false } = {}) {
  const lines = content.split('\n');
  const start = Math.max(0, lineNumber - 1 - radius);
  const end = Math.min(lines.length, lineNumber + radius);
  const raw = lines
    .slice(start, end)
    .map((l, idx) => `${String(start + idx + 1).padStart(4, ' ')} | ${l}`)
    .join('\n');
  return redactSecretsInText(raw, { isEnvFile });
}

function approxTokens(charCountOrText) {
  const len = typeof charCountOrText === 'number' ? charCountOrText : (charCountOrText || '').length;
  return Math.max(1, Math.ceil(len / 4));
}

function buildRedactedEnvExample(envContent) {
  return String(envContent || '')
    .split('\n')
    .map((line) => {
      const m = line.match(/^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)(.*)$/);
      if (!m) return line;
      return `${m[1]}YOUR_${m[2].toUpperCase()}_HERE`;
    })
    .join('\n');
}

function runVibeLaunchGateChecks(file) {
  const findings = [];
  const { path: fp, content, ext } = file;
  const base = path.basename(fp).toLowerCase();

  // 1. Next.js / React `'use client'` importing server-only SDKs
  if ((ext === '.ts' || ext === '.tsx' || ext === '.js' || ext === '.jsx') && /^\s*['"]use client['"]/.test(content)) {
    const srvImport = content.match(/import\s+[^\n]*from\s+['"](?:stripe|openai|@anthropic-ai\/sdk|firebase-admin|@prisma\/client|pg|ioredis|fs|node:fs)['"]/);
    if (srvImport) {
      const { line } = getLineCol(content, srvImport.index);
      findings.push({
        id: `vibe-client-sdk:${fp}:${line}`,
        severity: 'critical',
        category: 'bundle-leak',
        ruleId: 'vibe-client-sdk-import',
        title: 'Server-Only SDK Imported in Client Component (`use client`)',
        file: fp,
        line,
        match: srvImport[0].slice(0, 90),
        snippet: extractSnippet(content, line, 12),
        autoFixable: false,
        advice: 'Move database, payment, or AI SDK calls into a Server Action or API route so server credentials never bundle into client JS.',
      });
    }
  }

  // 2. Supabase / Postgres SQL missing Row Level Security or permissive USING (true)
  if (ext === '.sql') {
    const createTableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."`]+)/gi;
    const hasEnableRls = /ENABLE\s+ROW\s+LEVEL\s+SECURITY/i.test(content);
    let m;
    while ((m = createTableRe.exec(content)) !== null) {
      if (!hasEnableRls) {
        const { line } = getLineCol(content, m.index);
        findings.push({
          id: `vibe-sql-rls:${fp}:${line}`,
          severity: 'critical',
          category: 'database-rls',
          ruleId: 'vibe-missing-rls',
          title: `Postgres Table Missing Row Level Security (${m[1]})`,
          file: fp,
          line,
          match: m[0].slice(0, 80),
          snippet: extractSnippet(content, line, 12),
          autoFixable: false,
          advice: `Add "ALTER TABLE ${m[1]} ENABLE ROW LEVEL SECURITY;" and explicit user-scoped policies before shipping.`,
        });
        break;
      }
    }
    const openPolicy = content.match(/CREATE\s+POLICY[^\n;]{0,120}(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i);
    if (openPolicy) {
      const { line } = getLineCol(content, openPolicy.index);
      findings.push({
        id: `vibe-open-rls:${fp}:${line}`,
        severity: 'critical',
        category: 'database-rls',
        ruleId: 'vibe-open-rls-policy',
        title: 'Overly Permissive RLS Policy (`USING (true)`)',
        file: fp,
        line,
        match: openPolicy[0].slice(0, 90),
        snippet: extractSnippet(content, line, 12),
        autoFixable: false,
        advice: 'Replace USING (true) with auth.uid() = user_id (or role-restricted checks) so anonymous clients cannot read or overwrite every row.',
      });
    }
  }

  // 3. Firebase Firestore open rules
  if (base === 'firestore.rules' || fp.endsWith('.rules')) {
    const openFs = content.match(/allow\s+(?:read\s*,\s*write|write)\s*:\s*if\s+true\b/i);
    if (openFs) {
      const { line } = getLineCol(content, openFs.index);
      findings.push({
        id: `vibe-firestore-open:${fp}:${line}`,
        severity: 'critical',
        category: 'database-rls',
        ruleId: 'vibe-firestore-open-rules',
        title: 'Open Firestore Security Rule (`allow write: if true`)',
        file: fp,
        line,
        match: openFs[0],
        snippet: extractSnippet(content, line, 10),
        autoFixable: false,
        advice: 'Require request.auth != null and document ownership validation before launching.',
      });
    }
  }

  // 4. Unprotected AI / Payment Wallet-Drain API Route
  if (CODE_SAST_EXTS.has(ext) && /(?:api\/|routes?\/|server\.|route\.(?:ts|js)$)/i.test(fp)) {
    const paidCall = content.match(/\b(?:openai\.chat\.completions|anthropic\.messages|stripe\.checkout\.sessions\.create|replicate\.run)\b/);
    const hasAuthOrLimit = /\b(?:getAuth|requireAuth|authMiddleware|clerkMiddleware|getServerSession|verifyToken|jwt\.verify|rateLimit|ratelimit|Ratelimit|resolveRequestUser)\b/i.test(content);
    if (paidCall && !hasAuthOrLimit) {
      const { line } = getLineCol(content, paidCall.index);
      findings.push({
        id: `vibe-wallet-drain:${fp}:${line}`,
        severity: 'high',
        category: 'wallet-drain',
        ruleId: 'vibe-unprotected-paid-route',
        title: 'Unprotected Paid AI / Billing API Call (Wallet-Drain Risk)',
        file: fp,
        line,
        match: paidCall[0],
        snippet: extractSnippet(content, line, 12),
        autoFixable: false,
        advice: 'Enforce authentication and per-IP/per-user rate limiting on routes invoking paid AI or payment APIs to prevent overnight quota exhaustion.',
      });
    }

    // 5. Payment / Auth Webhook without cryptographic signature verification
    const webhookPathMatch = /(?:^|\/)webhooks?(?:\/|\.|$)/i.test(fp) && /(?:req\.body|req\.json|checkout\.session|subscription\.|event\.type)/i.test(content);
    const webhookMatch = content.match(/(?:\/webhook|webhook\/(?:stripe|polar|clerk|lemon))/i) || (webhookPathMatch ? content.match(/(?:req\.body|req\.json|event\.type)/i) : null);
    const hasSigCheck = /\b(?:constructEvent|verifyWebhook|verifyStandardWebhookSignature|verifyStripeWebhookSignature|validateEvent|createHmac|timingSafeEqual|svix)\b/i.test(content);
    if (webhookMatch && !hasSigCheck) {
      const { line } = getLineCol(content, webhookMatch.index);
      findings.push({
        id: `vibe-webhook-nosig:${fp}:${line}`,
        severity: 'critical',
        category: 'auth',
        ruleId: 'vibe-unverified-webhook',
        title: 'Payment / Auth Webhook Missing Signature Verification',
        file: fp,
        line,
        match: webhookMatch[0],
        snippet: extractSnippet(content, line, 12),
        autoFixable: false,
        advice: 'Verify the raw request body HMAC signature (e.g. Stripe constructEvent or Standard Webhooks) before granting entitlements.',
      });
    }
  }

  return findings;
}

function detectStacks(paths) {
  const stacks = new Set();
  for (const p of paths) {
    const base = path.basename(p);
    const ext = path.extname(p).toLowerCase();
    if (base === 'package.json') stacks.add('Node.js / JS');
    if (base === 'tsconfig.json' || ext === '.ts' || ext === '.tsx') stacks.add('TypeScript');
    if (base.startsWith('next.config')) stacks.add('Next.js');
    if (base === 'requirements.txt' || base === 'pyproject.toml' || ext === '.py') stacks.add('Python');
    if (base === 'go.mod' || ext === '.go') stacks.add('Go');
    if (base === 'Dockerfile') stacks.add('Docker');
    if (base === 'supabase' || p.includes('supabase/')) stacks.add('Supabase');
  }
  return stacks.size ? [...stacks] : ['Generic Code'];
}

function detectUnusedDeps(files) {
  const pkgFile = files.find((f) => f.path === 'package.json');
  if (!pkgFile) return [];
  let pkg;
  try {
    pkg = JSON.parse(pkgFile.content);
  } catch {
    return [];
  }
  const deps = Object.keys(pkg.dependencies || {});
  if (!deps.length) return [];

  const allSource = files
    .filter((f) => C_STYLE_EXTS.has(path.extname(f.path).toLowerCase()) || f.path.endsWith('.json'))
    .filter((f) => f.path !== 'package.json')
    .map((f) => f.content)
    .join('\n');

  const ignoreBuiltins = new Set(['react-dom', 'next', 'typescript']);
  const unused = [];
  for (const dep of deps) {
    if (ignoreBuiltins.has(dep) || dep.startsWith('@types/')) continue;
    const escaped = dep.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`['"\`]${escaped}(?:/|['"\`])`, 'm');
    if (!re.test(allSource)) {
      unused.push(dep);
    }
  }
  return unused;
}

export const MAX_ZIP_FILES = 2500;
export const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB per file
export const MAX_TOTAL_UNCOMPRESSED_BYTES = 100 * 1024 * 1024; // 100 MB cumulative zip-bomb guard
const NON_CODE_DOC_EXTS = new Set(['.md', '.txt', '.json', '.csv', '.log', '.lock', '.svg', '.xml']);

export function extractFilesFromZip(zipBuffer, { maxFiles = MAX_ZIP_FILES, maxFileBytes = MAX_FILE_BYTES, maxTotalBytes = MAX_TOTAL_UNCOMPRESSED_BYTES } = {}) {
  const zip = new AdmZip(zipBuffer);
  const rawEntries = [];
  let totalDecompressedBytes = 0;
  let fileCount = 0;

  for (const entry of zip.getEntries()) {
    if (entry.isDirectory) continue;
    fileCount++;
    if (fileCount > maxFiles) {
      throw new Error(`Archive contains too many files (max ${maxFiles.toLocaleString()}). Remove node_modules or build artifacts and retry.`);
    }
    if (entry.header.size > maxFileBytes) continue;

    // Inflate once and enforce ACTUAL byte count (protects against spoofed header zip bombs)
    const data = entry.getData();
    if (data.length > maxFileBytes) continue;
    totalDecompressedBytes += data.length;
    if (totalDecompressedBytes > maxTotalBytes) {
      throw new Error(`Archive exceeds uncompressed size limit (${Math.round(maxTotalBytes / (1024 * 1024))} MB).`);
    }

    // Skip binary files containing null bytes in the first 4 KB
    const probeLen = Math.min(data.length, 4096);
    let isBinary = false;
    for (let i = 0; i < probeLen; i++) {
      if (data[i] === 0) {
        isBinary = true;
        break;
      }
    }
    if (isBinary) continue;

    rawEntries.push({
      path: entry.entryName,
      content: data.toString('utf8'),
    });
  }
  return stripCommonRoot(rawEntries);
}

export async function runPipeline(rawFiles, options = {}) {
  const startedAt = Date.now();
  const opts = {
    stripComments: options.stripComments !== false,
    keepDocstrings: options.keepDocstrings !== false,
    keepTodos: options.keepTodos !== false,
    stripConsole: Boolean(options.stripConsole),
    stripDebugger: options.stripDebugger !== false,
    fixGitignore: options.fixGitignore !== false,
    minify: options.minify !== false,
    projectName: options.projectName || 'repo',
  };

  // Real-time OSV.dev live CVE lookup on package-lock.json / package.json / requirements.txt (runs before lockfiles are excluded from LOC)
  const osvPromise = opts.skipOsv ? Promise.resolve([]) : queryOsvDependencies(rawFiles);

  // ── Stage 0: Triage & Exclusion ────────────────────────────────────────────
  const excludedStats = {};
  const sourceFiles = [];
  let totalSourceBytes = 0;
  let totalLoc = 0;

  for (const rawFile of rawFiles) {
    const f = { ...rawFile, path: normalizePath(rawFile.path) };
    if (!f.path) continue;
    const check = shouldExcludePath(f.path);
    if (check.excluded) {
      excludedStats[check.reason] = (excludedStats[check.reason] || 0) + 1;
      continue;
    }
    const bytes = Buffer.byteLength(f.content, 'utf8');
    const ext = path.extname(f.path).toLowerCase();
    // Count real non-blank source LOC (exclude docs/JSON/blank lines so small MVPs aren't inflated)
    const loc = NON_CODE_DOC_EXTS.has(ext)
      ? 0
      : f.content.split('\n').filter((line) => line.trim().length > 0).length;
    totalSourceBytes += bytes;
    totalLoc += loc;
    sourceFiles.push({ ...f, bytes, loc, ext });
  }

  const stacks = detectStacks(sourceFiles.map((f) => f.path));

  // ── Stage 1: Deterministic Static Harness ($0 tokens) ──────────────────────
  const findings = [];
  let totalWholeRepoChars = 0;

  for (const f of sourceFiles) {
    totalWholeRepoChars += f.content.length;
    const base = path.basename(f.path);

    // Flag tracked .env files (mask all values in snippet!)
    const isEnvFile = /^\.env(?:\.(?!example|sample|template).+)?$/i.test(base);
    if (isEnvFile) {
      findings.push({
        id: `env-tracked:${f.path}`,
        severity: 'critical',
        category: 'secrets',
        ruleId: 'tracked-env-file',
        title: `Committed Environment File (\`${base}\`)`,
        file: f.path,
        line: 1,
        match: base,
        snippet: extractSnippet(f.content, 1, 10, { isEnvFile: true }),
        autoFixable: true,
        advice: 'ShipSweep quarantined this .env file out of clean-source.zip and generated a redacted .env.example. Rotate all exposed secrets immediately.',
      });
    }

    // Modern SaaS / Vibe-Code Launch-Gate checks (Client bundle leaks, RLS, Wallet-drain, Webhooks)
    findings.push(...runVibeLaunchGateChecks(f));

    // Build a fast set of commented-out line numbers so code-vulnerability & debug rules
    // never fire false positives on commented-out lines (while secret rules STILL scan comments!).
    const commentedLines = new Set();
    if (CODE_SAST_EXTS.has(f.ext)) {
      const rawLines = f.content.split('\n');
      let inBlock = false;
      for (let idx = 0; idx < rawLines.length; idx++) {
        const trimmed = rawLines[idx].trim();
        const lineNo = idx + 1;
        if (inBlock) {
          commentedLines.add(lineNo);
          if (trimmed.includes('*/')) inBlock = false;
          continue;
        }
        if (f.ext === '.py' || f.ext === '.rb') {
          if (trimmed.startsWith('#')) commentedLines.add(lineNo);
        } else {
          if (trimmed.startsWith('//')) {
            commentedLines.add(lineNo);
          } else if (trimmed.startsWith('/*')) {
            commentedLines.add(lineNo);
            if (!trimmed.includes('*/')) inBlock = true;
          }
        }
      }
    }

    // Secrets scan ALL readable text files; code SAST & hygiene only scan source code files (avoids doc/HTML false positives)
    const activeRules = CODE_SAST_EXTS.has(f.ext) ? ALL_RULES : SECRET_RULES;
    for (const rule of activeRules) {
      rule.pattern.lastIndex = 0;
      let m;
      let perFileCap = 0;
      const seenLines = new Set();
      while ((m = rule.pattern.exec(f.content)) !== null) {
        if (perFileCap >= 8) break;
        const { line } = getLineCol(f.content, m.index);
        // Never flag commented-out code for vulnerability or debug-statement rules (secrets & TODOs still scan comments)
        if (rule.category !== 'secrets' && rule.id !== 'hygiene-todo' && commentedLines.has(line)) {
          continue;
        }
        if (seenLines.has(line)) continue;
        seenLines.add(line);
        perFileCap++;
        const matchPreview =
          rule.category === 'secrets' ? maskSecret(m[0]) : m[0].trim().slice(0, 90);
        findings.push({
          id: `${rule.id}:${f.path}:${line}:${perFileCap}`,
          severity: rule.severity,
          category: rule.category,
          ruleId: rule.id,
          title: rule.title,
          file: f.path,
          line,
          match: matchPreview,
          snippet:
            rule.severity === 'critical' || rule.severity === 'high'
              ? extractSnippet(f.content, line, 20, { isEnvFile })
              : extractSnippet(f.content, line, 3, { isEnvFile }),
          autoFixable: Boolean(rule.autoFixable),
          advice: rule.advice,
        });
      }
    }
  }

  // Unused dependencies hint
  const pkgSource = sourceFiles.find((f) => f.path === 'package.json')?.content || '';
  const unusedDeps = detectUnusedDeps(sourceFiles);
  for (const dep of unusedDeps) {
    const depLine = Math.max(1, pkgSource.split('\n').findIndex((l) => l.includes(`"${dep}"`)) + 1);
    findings.push({
      id: `unused-dep:${dep}`,
      severity: 'low',
      category: 'hygiene',
      ruleId: 'unused-dependency',
      title: `Possibly Unused Dependency: \`${dep}\``,
      file: 'package.json',
      line: depLine,
      match: dep,
      snippet: pkgSource ? extractSnippet(pkgSource, depLine, 5) : '',
      autoFixable: false,
      advice: `No static import found for "${dep}". Verify dynamic/config usage before uninstalling to slim your bundle.`,
    });
  }

  // Check .gitignore hygiene
  const gitignoreFile = sourceFiles.find((f) => f.path === '.gitignore');
  let missingGitignore = [];
  if (!gitignoreFile) {
    missingGitignore = [...REQUIRED_GITIGNORE];
    findings.push({
      id: 'missing-gitignore',
      severity: 'high',
      category: 'hygiene',
      ruleId: 'missing-gitignore',
      title: 'Missing `.gitignore` File',
      file: '.gitignore',
      line: 1,
      match: 'missing',
      snippet: REQUIRED_GITIGNORE.map((l, idx) => `${String(idx + 1).padStart(4, ' ')} | ${l}`).join('\n'),
      autoFixable: true,
      advice: 'ShipSweep generated a safe .gitignore protecting .env, node_modules/, dist/, and build outputs.',
    });
  } else {
    missingGitignore = REQUIRED_GITIGNORE.filter((entry) => {
      const bare = entry.replace(/\/$/, '');
      return !gitignoreFile.content.split('\n').some((l) => l.trim().replace(/\/$/, '') === bare);
    });
    if (missingGitignore.length) {
      findings.push({
        id: 'incomplete-gitignore',
        severity: missingGitignore.includes('.env') ? 'high' : 'medium',
        category: 'hygiene',
        ruleId: 'incomplete-gitignore',
        title: `Incomplete \`.gitignore\` (Missing: ${missingGitignore.join(', ')})`,
        file: '.gitignore',
        line: 1,
        match: missingGitignore.join(', '),
        snippet: gitignoreFile.content,
        autoFixable: true,
        advice: `ShipSweep appended ${missingGitignore.join(', ')} to .gitignore in clean-source output.`,
      });
    }
  }

  // Merge real-time OSV.dev CVE advisories (zero LLM hallucinations)
  const osvFindings = await osvPromise;
  if (osvFindings.length) findings.push(...osvFindings);

  // ── Stage 2: Clean Comments, Safe Fixes, Minify & Score ────────────────────
  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const countsBySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const fd of findings) countsBySeverity[fd.severity]++;

  const penalty = findings.reduce((acc, fd) => acc + (SEVERITY_WEIGHTS[fd.severity] || 0), 0);
  const score = Math.max(0, Math.min(100, 100 - Math.min(100, penalty)));

  const commentStats = {
    removedComments: 0,
    keptDirectives: 0,
    keptDocstrings: 0,
    keptTodos: 0,
    removedDeadCodeComments: 0,
    removedDebugger: 0,
    removedConsole: 0,
  };

  const cleanZip = new AdmZip();
  const minZip = new AdmZip();
  const diffs = [];
  const fileSizes = [];
  let totalCleanedBytes = 0;
  let totalMinifiedBytes = 0;
  let minifiedFilesCount = 0;
  let syntaxVerifiedCount = 0;
  let syntaxCheckedCount = 0;
  let symbolsCheckedCount = 0;
  let symbolsPreservedCount = 0;
  let patchDryRunPassed = 0;
  let patchDryRunTotal = 0;
  const revertedFiles = [];
  let quarantinedEnvCount = 0;
  let autoSecurityFixes = 0;
  const hasEnvExample = sourceFiles.some((sf) => path.basename(sf.path).toLowerCase() === '.env.example');
  const generatedEnvExamples = [];

  for (const f of sourceFiles) {
    const base = path.basename(f.path);
    const isTrackedEnv = /^\.env(?:\.(?!example|sample|template).+)?$/i.test(base);

    // Quarantine live .env files out of clean-source.zip and minified.zip, replacing with safe .env.example
    if (isTrackedEnv) {
      quarantinedEnvCount++;
      const redactedExample = buildRedactedEnvExample(f.content);
      const examplePath = f.path.replace(/[^/]+$/, '.env.example');
      if (!hasEnvExample && !generatedEnvExamples.includes(examplePath)) {
        generatedEnvExamples.push(examplePath);
        cleanZip.addFile(examplePath, Buffer.from(redactedExample, 'utf8'));
        minZip.addFile(examplePath, Buffer.from(redactedExample, 'utf8'));
        diffs.push({
          file: examplePath,
          patch: createTwoFilesPatch(`a/${examplePath}`, `b/${examplePath}`, '', redactedExample),
          beforeBytes: 0,
          afterBytes: Buffer.byteLength(redactedExample, 'utf8'),
        });
      }
      diffs.push({
        file: `${f.path} (quarantined)`,
        patch: createTwoFilesPatch(`a/${f.path}`, '/dev/null', redactSecretsInText(f.content, { isEnvFile: true }), ''),
        beforeBytes: f.bytes,
        afterBytes: 0,
      });
      continue;
    }

    let cleaned = f.content;

    if (C_STYLE_EXTS.has(f.ext)) {
      const isCss = f.ext === '.css' || f.ext === '.scss';
      const isJsx = f.ext === '.jsx' || f.ext === '.tsx';
      const res = cleanCStyleComments(cleaned, {
        keepDocstrings: opts.keepDocstrings,
        keepTodos: opts.keepTodos,
        stripComments: opts.stripComments,
        stripConsole: opts.stripConsole,
        stripDebugger: opts.stripDebugger,
        isCss,
        isJsx,
      });
      cleaned = res.code;
      for (const k of Object.keys(commentStats)) commentStats[k] += res.stats[k] || 0;

      // Safe deterministic security codemods for JS/TS
      if (!isCss) {
        const beforeSec = cleaned;
        cleaned = cleaned
          .replace(/\b(httpOnly\s*:\s*)false\b/g, '$1true')
          .replace(/\b(secure\s*:\s*)false\b/g, '$1true')
          .replace(/\b(rejectUnauthorized\s*:\s*)false\b/g, '$1true');
        if (cleaned !== beforeSec) autoSecurityFixes++;
      }
    } else if (f.ext === '.py') {
      const res = cleanPythonComments(cleaned, {
        keepTodos: opts.keepTodos,
        stripComments: opts.stripComments,
      });
      cleaned = res.code;
      for (const k of Object.keys(commentStats)) commentStats[k] += res.stats[k] || 0;

      // Safe deterministic Python codemod: yaml.load(x) -> yaml.safe_load(x)
      const beforePy = cleaned;
      cleaned = cleaned.replace(/\byaml\.load\s*\((?![^)\n]*SafeLoader)([^)\n]{1,120})\)/g, 'yaml.safe_load($1)');
      if (cleaned !== beforePy) autoSecurityFixes++;
    } else if (f.path === '.gitignore' && opts.fixGitignore && missingGitignore.length) {
      cleaned = `${cleaned.trimEnd()}\n\n# Added by ShipSweep\n${missingGitignore.join('\n')}\n`;
    }

    // Multi-Layer Build & Patch Safety Gate:
    // 1) Per-file syntax parsing (JS/TS/JSX/TSX/CSS/JSON/Python)
    // 2) Public export & symbol preservation check
    // Automatically rolls back any file that fails either check.
    const loader = ESBUILD_LOADERS[f.ext];
    const isVerifiableExt = Boolean(loader || f.ext === '.json' || f.ext === '.py');
    if (isVerifiableExt) {
      syntaxCheckedCount++;
      if (cleaned !== f.content) {
        const synCheck = await verifyFileSyntax(cleaned, f.ext, f.path);
        const symCheck = verifyExportsPreserved(f.content, cleaned, f.ext);
        if (symCheck.total > 0) symbolsCheckedCount += symCheck.total;

        if (!synCheck.ok) {
          cleaned = f.content;
          revertedFiles.push({ file: f.path, reason: 'syntax-error', detail: synCheck.error });
          if (symCheck.total > 0) symbolsPreservedCount += symCheck.total;
        } else if (!symCheck.ok) {
          cleaned = f.content;
          revertedFiles.push({ file: f.path, reason: 'symbol-mismatch', detail: `Missing: ${symCheck.missing.join(', ')}` });
          if (symCheck.total > 0) symbolsPreservedCount += symCheck.total;
        } else {
          syntaxVerifiedCount++;
          if (symCheck.total > 0) symbolsPreservedCount += symCheck.total;
        }
      } else {
        syntaxVerifiedCount++;
        const symCheck = verifyExportsPreserved(f.content, cleaned, f.ext);
        if (symCheck.total > 0) {
          symbolsCheckedCount += symCheck.total;
          symbolsPreservedCount += symCheck.total;
        }
      }
    }

    const cleanBytes = Buffer.byteLength(cleaned, 'utf8');
    totalCleanedBytes += cleanBytes;

    if (cleaned !== f.content) {
      const patch = createTwoFilesPatch(`a/${f.path}`, `b/${f.path}`, f.content, cleaned);
      patchDryRunTotal++;
      const dryRun = verifyPatchApplies(f.content, cleaned, patch);
      if (dryRun.ok) {
        patchDryRunPassed++;
        diffs.push({ file: f.path, patch, beforeBytes: f.bytes, afterBytes: cleanBytes });
      } else {
        // Never ship a diff that does not apply cleanly back to source
        cleaned = f.content;
        revertedFiles.push({ file: f.path, reason: 'patch-apply-failed', detail: dryRun.error });
      }
    }

    cleanZip.addFile(f.path, Buffer.from(cleaned, 'utf8'));

    // Optional real minification via esbuild on a COPY of the cleaned code (transpiled TS/JSX emitted as runnable .js)
    let minified = cleaned;
    let didMinify = false;
    let minPath = f.path;
    if (opts.minify && loader) {
      try {
        const result = await esbuild.transform(cleaned, {
          loader,
          jsx: 'automatic',
          minify: true,
          legalComments: 'inline',
          target: 'es2020',
        });
        minified = result.code;
        didMinify = true;
        minifiedFilesCount++;
        if (f.ext === '.ts' || f.ext === '.tsx' || f.ext === '.jsx') {
          minPath = f.path.replace(/\.(?:tsx|ts|jsx)$/i, '.js');
        }
      } catch {
        minified = cleaned;
      }
    }

    const minBytes = Buffer.byteLength(minified, 'utf8');
    totalMinifiedBytes += minBytes;
    minZip.addFile(minPath, Buffer.from(minified, 'utf8'));

    if (f.bytes !== cleanBytes || f.bytes !== minBytes) {
      fileSizes.push({
        file: f.path,
        originalBytes: f.bytes,
        cleanedBytes: cleanBytes,
        minifiedBytes: minBytes,
        didMinify,
        savedBytes: Math.max(0, f.bytes - minBytes),
        savedPct: f.bytes > 0 ? Math.round(((f.bytes - minBytes) / f.bytes) * 100) : 0,
      });
    }
  }

  // Create .gitignore if missing entirely
  if (!gitignoreFile && opts.fixGitignore) {
    const newGitignore = `# Generated by ShipSweep\n${REQUIRED_GITIGNORE.join('\n')}\n`;
    diffs.push({
      file: '.gitignore',
      patch: createTwoFilesPatch('a/.gitignore', 'b/.gitignore', '', newGitignore),
      beforeBytes: 0,
      afterBytes: Buffer.byteLength(newGitignore, 'utf8'),
    });
    cleanZip.addFile('.gitignore', Buffer.from(newGitignore, 'utf8'));
    minZip.addFile('.gitignore', Buffer.from(newGitignore, 'utf8'));
  }

  fileSizes.sort((a, b) => b.savedBytes - a.savedBytes);
  const fullPatch = diffs.map((d) => d.patch).join('\n');

  // ── Stage 3 Prep: Capped Snippet-Only AI Prompt Pack (deduped ranges) ──────
  const aiTargets = findings
    .filter((fd) => (fd.severity === 'critical' || fd.severity === 'high') && fd.snippet)
    .slice(0, 12);

  // Merge overlapping ±20-line windows per file so we never send duplicate code lines
  const fileLookup = new Map(sourceFiles.map((f) => [f.path, f.content]));
  const groupedRanges = new Map();
  for (const t of aiTargets) {
    const content = fileLookup.get(t.file);
    if (!content) continue;
    const totalLines = content.split('\n').length;
    const start = Math.max(1, t.line - 20);
    const end = Math.min(totalLines, t.line + 20);
    if (!groupedRanges.has(t.file)) groupedRanges.set(t.file, []);
    groupedRanges.get(t.file).push({ start, end, findings: [t] });
  }

  const mergedBlocks = [];
  for (const [file, ranges] of groupedRanges.entries()) {
    ranges.sort((a, b) => a.start - b.start);
    const merged = [];
    for (const r of ranges) {
      const prev = merged[merged.length - 1];
      if (prev && r.start <= prev.end + 1) {
        prev.end = Math.max(prev.end, r.end);
        prev.findings.push(...r.findings);
      } else {
        merged.push({ start: r.start, end: r.end, findings: [...r.findings] });
      }
    }
    const lines = fileLookup.get(file).split('\n');
    const isEnvBlock = /^\.env(?:\.(?!example|sample|template).+)?$/i.test(path.basename(file));
    for (const m of merged) {
      const rawCodeBlock = lines
        .slice(m.start - 1, m.end)
        .map((l, idx) => `${String(m.start + idx).padStart(4, ' ')} | ${l}`)
        .join('\n');
      // Never transmit raw secret tokens or .env values to upstream AI models
      const codeBlock = redactSecretsInText(rawCodeBlock, { isEnvFile: isEnvBlock });
      const labels = m.findings
        .map((fd) => `- [${fd.severity.toUpperCase()}] line ${fd.line}: ${fd.title}`)
        .join('\n');
      mergedBlocks.push(`### ${file} (lines ${m.start}-${m.end})\n${labels}\n\`\`\`\n${codeBlock}\n\`\`\``);
    }
  }

  const aiPrompt = mergedBlocks.length
    ? [
        'You are a concise senior security engineer performing a pre-launch audit.',
        'For each flagged code slice below:',
        '1. Confirm if each flag is a real issue or a false positive.',
        '2. Explain the risk in one plain-English sentence.',
        '3. Provide the minimal unified diff fix.',
        '',
        ...mergedBlocks,
      ].join('\n')
    : 'No critical or high-severity code findings require an AI pass. Zero tokens needed!';

  const wholeRepoTokens = approxTokens(totalWholeRepoChars);
  const rawSnippetTokens = mergedBlocks.length ? approxTokens(aiPrompt) : 0;
  // Never report a larger snippet cost than the whole repo
  const snippetTokens = Math.min(rawSnippetTokens, wholeRepoTokens);
  const tokenSavingsPct =
    wholeRepoTokens > 0 ? Math.max(0, Math.round(((wholeRepoTokens - snippetTokens) / wholeRepoTokens) * 100)) : 0;

  const scannedAtIso = new Date().toISOString();
  const estimatedAiCostUsd = Number(((snippetTokens / 1_000_000) * 0.1 + (1500 / 1_000_000) * 0.5).toFixed(4));
  const secretLeakAudit = verifyNoRawSecretLeak(findings, aiPrompt);
  const localVerify = buildLocalVerifyPlan(sourceFiles, stacks);

  // Include safe local build & test verification helper inside clean-source.zip
  cleanZip.addFile('shipsweep-verify.sh', Buffer.from(localVerify.script, 'utf8'));

  const verification = {
    passed: revertedFiles.length === 0 && patchDryRunPassed === patchDryRunTotal && secretLeakAudit.ok,
    syntaxChecked: syntaxCheckedCount,
    syntaxPassed: syntaxVerifiedCount,
    symbolsChecked: symbolsCheckedCount,
    symbolsPreserved: symbolsPreservedCount,
    patchDryRunTotal,
    patchDryRunPassed,
    revertedCount: revertedFiles.length,
    revertedFiles: revertedFiles.slice(0, 10),
    rawSecretsLeaked: secretLeakAudit.leakedCount,
    minifiedFilesVerified: minifiedFilesCount,
    localVerifyCommand: localVerify.command,
    detectedTestSuite: localVerify.detectedSuite,
  };

  const report = {
    meta: {
      projectName: opts.projectName,
      scannedAt: scannedAtIso,
      durationMs: Date.now() - startedAt,
      stacks,
      filesScanned: sourceFiles.length,
      totalLoc,
      syntaxVerifiedCount,
      quarantinedEnvCount,
      autoSecurityFixes,
      excludedStats,
      options: opts,
    },
    verification,
    score,
    grade:
      score >= 90 ? 'Ship Ready' : score >= 75 ? 'Almost Ready' : score >= 50 ? 'Needs Cleanup' : 'Do Not Ship Yet',
    countsBySeverity,
    commentStats,
    unusedDeps,
    sizeStats: {
      originalBytes: totalSourceBytes,
      cleanedBytes: totalCleanedBytes,
      minifiedBytes: totalMinifiedBytes,
      savedCleanPct:
        totalSourceBytes > 0 ? Math.max(0, Math.round(((totalSourceBytes - totalCleanedBytes) / totalSourceBytes) * 100)) : 0,
      savedMinPct:
        totalSourceBytes > 0 ? Math.max(0, Math.round(((totalSourceBytes - totalMinifiedBytes) / totalSourceBytes) * 100)) : 0,
      minifiedFilesCount,
      perFile: fileSizes.slice(0, 20),
    },
    aiBudget: {
      wholeRepoTokens,
      snippetTokens,
      tokenSavingsPct,
      targetsCount: aiTargets.length,
      estimatedCostUsd: aiTargets.length ? estimatedAiCostUsd : 0,
      promptPack: aiPrompt,
    },
    findings: findings.slice(0, 150),
    totalFindingsDetected: findings.length,
    truncatedFindings: findings.length > 150,
    diffs: diffs.slice(0, 25).map((d) => ({
      ...d,
      patch: redactSecretsInText(d.patch),
    })),
    truncatedDiffs: diffs.length > 25,
    totalFilesChanged: diffs.length,
  };

  return {
    report,
    artifacts: {
      cleanZipBuffer: cleanZip.toBuffer(),
      minifiedZipBuffer: minZip.toBuffer(),
      patchText: fullPatch,
    },
  };
}
