import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanCStyleComments, cleanPythonComments } from '../src/commentCleaner.js';
import { runPipeline } from '../src/pipeline.js';
import { SAMPLE_REPO_FILES } from '../src/sampleRepo.js';
import { verifyStandardWebhookSignature, verifyStripeWebhookSignature } from '../src/billing.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

let passed = 0;
async function test(name, fn) {
  await fn();
  console.log(`  ✓ ${name}`);
  passed++;
}

console.log('\nRunning ShipSweep test suite...\n');

await test('C-style comment cleaner preserves URLs, strings, directives, docstrings & TODOs while stripping noise', () => {
  const src = [
    '// Banner noise to delete',
    '/*! @license MIT */',
    '/** Keep this JSDoc */',
    'export function ping() {',
    '  // @ts-ignore keep directive',
    '  // TODO: keep todo marker',
    '  const url = "https://example.com/path // not a comment";',
    '  // const dead = 1;',
    '  console.log("debug");',
    '  debugger;',
    '  return url;',
    '}',
  ].join('\n');

  const { code, stats } = cleanCStyleComments(src, {
    stripComments: true,
    keepDocstrings: true,
    keepTodos: true,
    stripConsole: true,
    stripDebugger: true,
  });

  assert.ok(code.includes('https://example.com/path // not a comment'), 'URL inside string must remain intact');
  assert.ok(code.includes('@license MIT'), 'License header preserved');
  assert.ok(code.includes('/** Keep this JSDoc */'), 'JSDoc preserved');
  assert.ok(code.includes('@ts-ignore'), 'TS directive preserved');
  assert.ok(code.includes('TODO: keep todo marker'), 'TODO preserved');
  assert.ok(!code.includes('Banner noise'), 'Noise comment stripped');
  assert.ok(!code.includes('const dead = 1'), 'Commented dead code stripped');
  assert.ok(!code.includes('console.log'), 'Standalone console.log stripped');
  assert.ok(!code.includes('debugger'), 'debugger stripped');
  assert.equal(stats.removedDebugger, 1);
  assert.equal(stats.removedConsole, 1);
});

await test('Python comment cleaner preserves shebang, directives, docstrings & strings with #', () => {
  const src = [
    '#!/usr/bin/env python3',
    '# Noise comment',
    'def demo():',
    '    """Keep docstring."""',
    '    color = "#ff0000"  # noqa: E501',
    '    # FIXME: keep fixme',
    '    return color',
  ].join('\n');

  const { code } = cleanPythonComments(src, { stripComments: true, keepTodos: true });
  assert.ok(code.startsWith('#!/usr/bin/env python3'));
  assert.ok(code.includes('"""Keep docstring."""'));
  assert.ok(code.includes('"#ff0000"'));
  assert.ok(code.includes('# noqa: E501'));
  assert.ok(code.includes('FIXME: keep fixme'));
  assert.ok(!code.includes('# Noise comment'));
});

await test('Pipeline detects real Critical/High/Medium vulnerabilities & produces smaller minified output', async () => {
  const { report, artifacts } = await runPipeline(SAMPLE_REPO_FILES, {
    projectName: 'sample-test',
    stripConsole: true,
    minify: true,
  });

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  for (const required of [
    'sec-sql-injection',
    'sec-jwt-unverified',
    'sec-path-traversal',
    'sec-rce-eval',
    'sec-cmd-injection',
    'sec-unsafe-pickle',
    'secret-stripe-live',
    'sec-xss-sink',
    'sec-ssrf',
    'sec-weak-hash',
    'sec-tls-disabled',
    'sec-cors-wildcard',
    'sec-insecure-cookie',
    'sec-stack-exposure',
  ]) {
    assert.ok(ruleIds.has(required), `Expected rule ${required} to fire on sample repo`);
  }

  assert.ok(report.sizeStats.minifiedBytes < report.sizeStats.originalBytes, 'Minified bytes should be smaller');
  assert.ok(artifacts.cleanZipBuffer.length > 100, 'clean-source.zip generated');
  assert.ok(artifacts.minifiedZipBuffer.length > 100, 'minified.zip generated');
  assert.ok(artifacts.patchText.includes('--- a/'), 'Unified patch generated');
  assert.ok(report.aiBudget.snippetTokens <= report.aiBudget.wholeRepoTokens, 'Merged snippet tokens never exceed whole repo');
});

await test('Stripe webhook HMAC-SHA256 verification accepts valid signatures and rejects tampered payloads', () => {
  process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test_shipsweep_secret';
  const payload = JSON.stringify({ type: 'checkout.session.completed', data: { object: { metadata: { scanId: 'abc' } } } });
  const ts = Math.floor(Date.now() / 1000);
  const sig = crypto.createHmac('sha256', process.env.STRIPE_WEBHOOK_SECRET).update(`${ts}.${payload}`).digest('hex');

  assert.equal(verifyStripeWebhookSignature(payload, `t=${ts},v1=${sig}`), true);
  assert.equal(verifyStripeWebhookSignature(payload + 'tamper', `t=${ts},v1=${sig}`), false);
  delete process.env.STRIPE_WEBHOOK_SECRET;
});

await test('Polar / Dodo Standard Webhooks HMAC-SHA256 verification accepts valid and rejects tampered payloads', () => {
  const rawSecret = Buffer.from('shipsweep-polar-test-secret-key').toString('base64');
  const whsec = `whsec_${rawSecret}`;
  const msgId = 'msg_test_001';
  const msgTs = String(Math.floor(Date.now() / 1000));
  const payload = JSON.stringify({ type: 'order.paid', data: { metadata: { scanId: 'scan123' } } });
  const sigB64 = crypto
    .createHmac('sha256', Buffer.from(rawSecret, 'base64'))
    .update(`${msgId}.${msgTs}.${payload}`, 'utf8')
    .digest('base64');

  const validHeaders = {
    'webhook-id': msgId,
    'webhook-timestamp': msgTs,
    'webhook-signature': `v1,${sigB64}`,
  };
  assert.equal(verifyStandardWebhookSignature(payload, validHeaders, whsec), true);
  assert.equal(verifyStandardWebhookSignature(payload + 'tamper', validHeaders, whsec), false);
});

await test('Local CLI binary runs cleanly on bin/ directory with exit code 0', () => {
  const out = execFileSync(process.execPath, [path.join(ROOT, 'bin/shipsweep.js'), 'scan', path.join(ROOT, 'bin'), '--json'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.meta.filesScanned, 1, 'CLI scanned bin/shipsweep.js');
  assert.equal(parsed.countsBySeverity.critical, 0, 'CLI binary itself has 0 critical issues');
});

console.log(`\nAll ${passed} tests passed.\n`);
