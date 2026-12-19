import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import AdmZip from 'adm-zip';
import { cleanCStyleComments, cleanPythonComments } from '../src/commentCleaner.js';
import { runPipeline } from '../src/pipeline.js';
import { SAMPLE_REPO_FILES } from '../src/sampleRepo.js';
import { verifyStandardWebhookSignature, verifyStripeWebhookSignature } from '../src/billing.js';
import { signReceiptToken } from '../src/store.js';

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

await test('E2E anonymous payment handover: ZIP upload -> 402 gate -> Polar webhook unlock -> reload restore -> downloads -> credit redemption', async () => {
  const testPort = 4299;
  const rawSecret = Buffer.from('shipsweep-e2e-polar-webhook-key').toString('base64');
  const whsec = `whsec_${rawSecret}`;
  const serverProc = spawn(process.execPath, [path.join(ROOT, 'src/server.js')], {
    env: {
      ...process.env,
      PORT: String(testPort),
      POLAR_ACCESS_TOKEN: 'polar_test_dummy_token',
      POLAR_ENVIRONMENT: 'sandbox',
      POLAR_PRODUCT_ID_INDIE: 'prod_indie_test',
      POLAR_PRODUCT_ID_AGENCY: 'prod_agency_test',
      POLAR_WEBHOOK_SECRET: whsec,
      RECEIPT_SIGNING_SECRET: whsec,
      OPENAI_API_KEY: '',
    },
    stdio: 'pipe',
  });

  const base = `http://127.0.0.1:${testPort}`;
  try {
    // Wait for server boot
    for (let i = 0; i < 30; i++) {
      try {
        const h = await fetch(`${base}/api/health`);
        if (h.ok) break;
      } catch { /* wait */ }
      await new Promise((r) => setTimeout(r, 150));
    }

    // 1. Build a real ZIP in memory and upload it
    const zip = new AdmZip();
    zip.addFile('app/index.js', Buffer.from('// noisy comment\nconst q = `SELECT * FROM u WHERE id = ${id}`;\nconsole.log(q);\ndebugger;\n'));
    const fd = new FormData();
    fd.append('repo', new Blob([zip.toBuffer()], { type: 'application/zip' }), 'demo-app.zip');
    fd.append('stripConsole', 'true');

    const scanRes = await fetch(`${base}/api/scan/zip`, { method: 'POST', body: fd });
    assert.equal(scanRes.status, 200);
    const scanData = await scanRes.json();
    assert.equal(scanData.unlocked, false, 'Uploaded scan must start locked when Polar billing is active');
    assert.equal(scanData.tier.id, 'indie');

    // 2. Downloads are gated (402), while report.json is free (200)
    const lockedDl = await fetch(`${base}/api/scan/${scanData.scanId}/download/clean-zip`);
    assert.equal(lockedDl.status, 402);
    const freeReport = await fetch(`${base}/api/scan/${scanData.scanId}/download/report`);
    assert.equal(freeReport.status, 200);

    // 3. Fire a real Standard-Webhooks signed Polar order.paid event
    const payload = JSON.stringify({
      type: 'order.paid',
      data: { id: 'ord_e2e_1', checkout_id: 'chk_e2e_1', paid: true, metadata: { scanId: scanData.scanId } },
    });
    const msgId = 'msg_e2e_01';
    const msgTs = String(Math.floor(Date.now() / 1000));
    const sig = crypto.createHmac('sha256', Buffer.from(rawSecret, 'base64')).update(`${msgId}.${msgTs}.${payload}`).digest('base64');

    const whRes = await fetch(`${base}/api/webhook/polar`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': msgId,
        'webhook-timestamp': msgTs,
        'webhook-signature': `v1,${sig}`,
      },
      body: payload,
    });
    assert.equal(whRes.status, 200);
    const whJson = await whRes.json();
    assert.equal(whJson.matchedScan, true, 'Webhook matched and unlocked the scan');

    // 4. Reload restore (GET /api/scan/:id) + verify endpoint both confirm unlocked
    const restoreRes = await fetch(`${base}/api/scan/${scanData.scanId}`);
    assert.equal(restoreRes.status, 200);
    const restoreData = await restoreRes.json();
    assert.equal(restoreData.unlocked, true);

    const verifyRes = await fetch(`${base}/api/scan/${scanData.scanId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: 'chk_e2e_1' }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.equal(verifyData.unlocked, true);
    assert.ok(verifyData.receiptToken, 'Returns signed receipt token');

    // 5. All artifact downloads now return 200 with non-empty data
    for (const art of ['clean-zip', 'minified-zip', 'patch']) {
      const r = await fetch(`${base}/api/scan/${scanData.scanId}/download/${art}`);
      assert.equal(r.status, 200, `${art} should return 200 after unlock`);
      const buf = Buffer.from(await r.arrayBuffer());
      assert.ok(buf.length > 20, `${art} should be non-empty`);
    }

    // 6. Restart-recovery credit redemption works once (and cannot be replayed twice!)
    process.env.RECEIPT_SIGNING_SECRET = whsec;
    const creditToken = signReceiptToken({ scanId: 'expired123456789', checkoutId: 'chk_credit_once', tierId: 'indie' });
    const fd2 = new FormData();
    fd2.append('repo', new Blob([zip.toBuffer()], { type: 'application/zip' }), 'reupload.zip');
    const redeem1 = await fetch(`${base}/api/scan/zip`, {
      method: 'POST',
      headers: { 'x-shipsweep-credit': creditToken },
      body: fd2,
    });
    const redeem1Json = await redeem1.json();
    assert.equal(redeem1Json.unlocked, true, 'Valid signed credit unlocks fresh upload');
    assert.equal(redeem1Json.redeemedCredit, true);

    // Replay same credit token -> must NOT unlock a second scan
    const fd3 = new FormData();
    fd3.append('repo', new Blob([zip.toBuffer()], { type: 'application/zip' }), 'replay.zip');
    const redeem2 = await fetch(`${base}/api/scan/zip`, {
      method: 'POST',
      headers: { 'x-shipsweep-credit': creditToken },
      body: fd3,
    });
    const redeem2Json = await redeem2.json();
    assert.equal(redeem2Json.unlocked, false, 'Replayed credit token must be rejected');
    delete process.env.RECEIPT_SIGNING_SECRET;
  } finally {
    serverProc.kill();
  }
});

console.log(`\nAll ${passed} tests passed.\n`);
