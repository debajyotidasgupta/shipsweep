#!/usr/bin/env node
/**
 * ShipSweep Local CLI
 * Usage:
 *   npx shipsweep scan ./my-app [--minify] [--strip-console] [--out ./swept] [--json]
 */
import fs from 'node:fs';
import path from 'node:path';
import { runPipeline } from '../src/pipeline.js';

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', 'dist', 'build', 'out',
  '.vercel', '.turbo', '__pycache__', '.venv', 'venv', 'coverage', '.cache',
]);

function walkDir(dir, baseDir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const ent of entries) {
    if (ent.isDirectory()) {
      if (SKIP_DIRS.has(ent.name)) continue;
      walkDir(path.join(dir, ent.name), baseDir, out);
    } else if (ent.isFile()) {
      const full = path.join(dir, ent.name);
      const stat = fs.statSync(full);
      if (stat.size > 2 * 1024 * 1024) continue;
      const rel = path.relative(baseDir, full).replace(/\\/g, '/');
      try {
        out.push({ path: rel, content: fs.readFileSync(full, 'utf8') });
      } catch {
        // skip unreadable binary files
      }
    }
  }
  return out;
}

function printHelp() {
  console.log(`
ShipSweep CLI — Deterministic pre-launch code sanitizer & minifier ($0 AI tokens)

Usage:
  shipsweep scan <directory> [options]

Options:
  --minify           Generate separate esbuild minified ZIP artifact
  --strip-console    Strip standalone console.log/debug/info statements
  --no-comments      Skip comment cleanup (audit only)
  --out <dir>        Write clean-source.zip, minified.zip, shipsweep.patch & report.json
  --json             Print normalized JSON report to stdout
  -h, --help         Show this help message
`);
}

async function main() {
  const args = process.argv.slice(2);
  if (!args.length || args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }

  let cmd = args[0];
  let targetArg = args[1];
  if (cmd !== 'scan') {
    targetArg = cmd;
    cmd = 'scan';
  }
  if (!targetArg || targetArg.startsWith('-')) {
    targetArg = '.';
  }

  const targetDir = path.resolve(process.cwd(), targetArg);
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Error: directory not found: ${targetDir}`);
    process.exit(1);
  }

  const hasFlag = (f) => args.includes(f);
  const outIdx = args.indexOf('--out');
  const outDir = outIdx !== -1 && args[outIdx + 1] ? path.resolve(process.cwd(), args[outIdx + 1]) : null;

  const files = walkDir(targetDir, targetDir);
  const { report, artifacts } = await runPipeline(files, {
    projectName: path.basename(targetDir),
    stripComments: !hasFlag('--no-comments'),
    keepDocstrings: true,
    keepTodos: true,
    stripConsole: hasFlag('--strip-console'),
    stripDebugger: true,
    fixGitignore: true,
    minify: hasFlag('--minify') || Boolean(outDir),
  });

  if (outDir) {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'clean-source.zip'), artifacts.cleanZipBuffer);
    fs.writeFileSync(path.join(outDir, 'minified.zip'), artifacts.minifiedZipBuffer);
    fs.writeFileSync(path.join(outDir, 'shipsweep.patch'), artifacts.patchText || '# No changes\n');
    fs.writeFileSync(path.join(outDir, 'report.json'), JSON.stringify(report, null, 2));
  }

  if (hasFlag('--json')) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.countsBySeverity.critical > 0 ? 2 : 0);
  }

  const c = report.countsBySeverity;
  console.log(`\nShipSweep Report — ${report.meta.projectName}`);
  console.log(`Score     : ${report.score}/100 (${report.grade})`);
  console.log(`Scanned   : ${report.meta.filesScanned} files · ${report.meta.totalLoc} LOC · ${report.meta.durationMs}ms · $0 AI tokens`);
  console.log(`Findings  : ${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low · ${c.info} info`);
  console.log(`Swept     : ${report.commentStats.removedComments} comments · ${report.commentStats.removedDebugger} debuggers · ${report.commentStats.removedConsole} console calls`);
  console.log(`Size      : ${report.sizeStats.originalBytes}B -> clean ${report.sizeStats.cleanedBytes}B (-${report.sizeStats.savedCleanPct}%) -> min ${report.sizeStats.minifiedBytes}B (-${report.sizeStats.savedMinPct}%)`);
  console.log(`AI Budget : ${report.aiBudget.snippetTokens} merged tokens vs ${report.aiBudget.wholeRepoTokens} full repo (${report.aiBudget.tokenSavingsPct}% saved)`);

  const topFindings = report.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').slice(0, 10);
  if (topFindings.length) {
    console.log('\nTop Critical & High Findings:');
    for (const f of topFindings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.file}:${f.line} — ${f.title.replace(/`/g, '')}`);
    }
  }
  if (outDir) {
    console.log(`\nArtifacts written to: ${outDir}`);
  }
  console.log('');
  process.exit(c.critical > 0 ? 2 : 0);
}

main().catch((err) => {
  console.error('ShipSweep CLI error:', err.message);
  process.exit(1);
});
