import path from 'node:path';
import AdmZip from 'adm-zip';
import * as esbuild from 'esbuild';
import { createTwoFilesPatch } from 'diff';
import { cleanCStyleComments, cleanPythonComments } from './commentCleaner.js';
import { ALL_RULES, SECRET_RULES, SECURITY_RULES, HYGIENE_RULES, SEVERITY_WEIGHTS, maskSecret } from './rules.js';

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

const C_STYLE_EXTS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.css', '.scss', '.java', '.go', '.rs', '.c', '.cpp']);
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
  return p.replace(/\\/g, '/').replace(/^\.?\//, '');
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

function extractSnippet(content, lineNumber, radius = 20) {
  const lines = content.split('\n');
  const start = Math.max(0, lineNumber - 1 - radius);
  const end = Math.min(lines.length, lineNumber + radius);
  return lines
    .slice(start, end)
    .map((l, idx) => `${String(start + idx + 1).padStart(4, ' ')} | ${l}`)
    .join('\n');
}

function approxTokens(text) {
  return Math.max(1, Math.ceil((text || '').length / 4));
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

  // ── Stage 0: Triage & Exclusion ────────────────────────────────────────────
  const excludedStats = {};
  const sourceFiles = [];
  let totalSourceBytes = 0;
  let totalLoc = 0;

  for (const f of stripCommonRoot(rawFiles)) {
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

    // Flag tracked .env files
    if (/^\.env(?:\.(?!example|sample|template).+)?$/i.test(base)) {
      findings.push({
        id: `env-tracked:${f.path}`,
        severity: 'critical',
        category: 'secrets',
        ruleId: 'tracked-env-file',
        title: `Committed Environment File (\`${base}\`)`,
        file: f.path,
        line: 1,
        match: base,
        snippet: extractSnippet(f.content, 1, 10),
        autoFixable: false,
        advice: 'Remove this file from version control, rotate any secrets inside it, and ensure .env is in .gitignore.',
      });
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
              ? extractSnippet(f.content, line, 20)
              : extractSnippet(f.content, line, 3),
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

  for (const f of sourceFiles) {
    let cleaned = f.content;

    if (C_STYLE_EXTS.has(f.ext)) {
      const res = cleanCStyleComments(cleaned, {
        keepDocstrings: opts.keepDocstrings,
        keepTodos: opts.keepTodos,
        stripComments: opts.stripComments,
        stripConsole: opts.stripConsole,
        stripDebugger: opts.stripDebugger,
      });
      cleaned = res.code;
      for (const k of Object.keys(commentStats)) commentStats[k] += res.stats[k] || 0;
    } else if (f.ext === '.py') {
      const res = cleanPythonComments(cleaned, {
        keepTodos: opts.keepTodos,
        stripComments: opts.stripComments,
      });
      cleaned = res.code;
      for (const k of Object.keys(commentStats)) commentStats[k] += res.stats[k] || 0;
    } else if (f.path === '.gitignore' && opts.fixGitignore && missingGitignore.length) {
      cleaned = `${cleaned.trimEnd()}\n\n# Added by ShipSweep\n${missingGitignore.join('\n')}\n`;
    }

    const cleanBytes = Buffer.byteLength(cleaned, 'utf8');
    totalCleanedBytes += cleanBytes;

    if (cleaned !== f.content) {
      const patch = createTwoFilesPatch(`a/${f.path}`, `b/${f.path}`, f.content, cleaned);
      diffs.push({ file: f.path, patch, beforeBytes: f.bytes, afterBytes: cleanBytes });
    }

    cleanZip.addFile(f.path, Buffer.from(cleaned, 'utf8'));

    // Optional real minification via esbuild on a COPY of the cleaned code
    let minified = cleaned;
    let didMinify = false;
    const loader = ESBUILD_LOADERS[f.ext];
    if (opts.minify && loader) {
      try {
        const result = await esbuild.transform(cleaned, {
          loader,
          minify: true,
          legalComments: 'inline',
          target: 'es2020',
        });
        minified = result.code;
        didMinify = true;
        minifiedFilesCount++;
      } catch {
        // Keep cleaned copy if a file uses experimental syntax esbuild rejects
        minified = cleaned;
      }
    }

    const minBytes = Buffer.byteLength(minified, 'utf8');
    totalMinifiedBytes += minBytes;
    minZip.addFile(f.path, Buffer.from(minified, 'utf8'));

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
    for (const m of merged) {
      const codeBlock = lines
        .slice(m.start - 1, m.end)
        .map((l, idx) => `${String(m.start + idx).padStart(4, ' ')} | ${l}`)
        .join('\n');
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

  const wholeRepoTokens = approxTokens('x'.repeat(totalWholeRepoChars));
  const rawSnippetTokens = mergedBlocks.length ? approxTokens(aiPrompt) : 0;
  // Never report a larger snippet cost than the whole repo
  const snippetTokens = Math.min(rawSnippetTokens, wholeRepoTokens);
  const tokenSavingsPct =
    wholeRepoTokens > 0 ? Math.max(0, Math.round(((wholeRepoTokens - snippetTokens) / wholeRepoTokens) * 100)) : 0;

  // gpt-6-luna standard pricing: $0.10 / 1M input, $0.50 / 1M output
  const estimatedAiCostUsd = Number(((snippetTokens / 1_000_000) * 0.1 + (1500 / 1_000_000) * 0.5).toFixed(4));

  const report = {
    meta: {
      projectName: opts.projectName,
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      stacks,
      filesScanned: sourceFiles.length,
      totalLoc,
      excludedStats,
      options: opts,
    },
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
    diffs: diffs.slice(0, 25),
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
