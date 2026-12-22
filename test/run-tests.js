import http from 'node:http';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import AdmZip from 'adm-zip';
import { cleanCStyleComments, cleanPythonComments } from '../src/commentCleaner.js';
import { runPipeline } from '../src/pipeline.js';
import { SAMPLE_REPO_FILES } from '../src/sampleRepo.js';
import { determineTier, resolvePolarProductId, sanitizeRefCode, verifyStandardWebhookSignature, verifyStripeWebhookSignature } from '../src/billing.js';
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

await test('E2E subscription handover & license keys: ZIP -> 402 -> webhook -> downloads -> license auto-unlock -> in-place unlock', async () => {
  const testPort = 4299;
  const rawSecret = Buffer.from('shipsweep-e2e-polar-webhook-key').toString('base64');
  const whsec = `whsec_${rawSecret}`;
  const serverProc = spawn(process.execPath, [path.join(ROOT, 'src/server.js')], {
    env: {
      ...process.env,
      PORT: String(testPort),
      POLAR_ACCESS_TOKEN: 'polar_test_dummy_token',
      POLAR_ENVIRONMENT: 'sandbox',
      POLAR_ORGANIZATION_ID: 'org_test_123',
      POLAR_PRODUCT_ID_PRO_MONTHLY: 'prod_pro_m',
      POLAR_PRODUCT_ID_PRO_ANNUAL: 'prod_pro_y',
      POLAR_PRODUCT_ID_STUDIO_MONTHLY: 'prod_std_m',
      POLAR_PRODUCT_ID_STUDIO_ANNUAL: 'prod_std_y',
      POLAR_BENEFIT_ID_PRO: 'ben_pro',
      POLAR_BENEFIT_ID_STUDIO: 'ben_std',
      POLAR_WEBHOOK_SECRET: whsec,
      RECEIPT_SIGNING_SECRET: whsec,
      TEST_LICENSE_PRO: 'SWEEPPRO-TEST-KEY-0001',
      TEST_LICENSE_STUDIO: 'SWEEPSTD-TEST-KEY-0002',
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

    // 0. Check /api/config reflects subscription tiers and annual default
    const cfgRes = await fetch(`${base}/api/config`);
    assert.equal(cfgRes.status, 200);
    const cfg = await cfgRes.json();
    assert.equal(cfg.billingModel, 'subscription');
    assert.equal(cfg.defaultInterval, 'annual');
    assert.equal(cfg.tiers.pro.monthlyPriceCents, 1500);
    assert.equal(cfg.tiers.pro.annualPriceCents, 13900);
    assert.equal(cfg.tiers.studio.monthlyPriceCents, 3500);
    assert.equal(cfg.tiers.studio.annualPriceCents, 32900);

    // 1. Build a real ZIP in memory and upload it (unauthenticated)
    const zip = new AdmZip();
    zip.addFile('app/index.js', Buffer.from('// noisy comment\nconst q = `SELECT * FROM u WHERE id = ${id}`;\nconsole.log(q);\ndebugger;\n'));
    const fd = new FormData();
    fd.append('repo', new Blob([zip.toBuffer()], { type: 'application/zip' }), 'demo-app.zip');
    fd.append('stripConsole', 'true');

    const scanRes = await fetch(`${base}/api/scan/zip`, { method: 'POST', body: fd });
    assert.equal(scanRes.status, 200);
    const scanData = await scanRes.json();
    assert.equal(scanData.unlocked, false, 'Uploaded scan must start locked when Polar billing is active');
    assert.equal(scanData.tier.id, 'pro');
    assert.equal(scanData.report.aiBudget.promptPack, undefined, 'AI promptPack must never be exposed publicly');
    assert.equal(scanData.report.diffsLocked, true, 'Unified diffs must be locked on free tier');
    assert.equal(scanData.report.diffs.length, 0, 'Diff contents must be empty on free tier');
    const lockedCritAll = scanData.report.findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
    const proofFindings = lockedCritAll.filter((f) => f.isProofPreview && !f.redacted);
    const redactedFindings = lockedCritAll.filter((f) => f.redacted === true);
    assert.equal(proofFindings.length, 1, 'Exactly 1 real Critical/High proof finding must remain unblurred on free tier');
    assert.equal(redactedFindings.length, lockedCritAll.length - 1, 'All remaining Critical/High findings must be redacted on free tier');
    for (const rf of redactedFindings) {
      assert.equal(rf.snippet, '', 'Redacted findings must not leak source snippet');
    }

    // 2. ALL 4 downloads are gated (402) on free tier (including report.json)
    for (const art of ['clean-zip', 'minified-zip', 'patch', 'report']) {
      const lockedDl = await fetch(`${base}/api/scan/${scanData.scanId}/download/${art}`);
      assert.equal(lockedDl.status, 402, `${art} must return 402 when locked`);
    }

    // 2b. Free BYO API key bypass must be blocked (402)
    const bypassRes = await fetch(`${base}/api/scan/${scanData.scanId}/ai-review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ apiKey: 'sk-fake-bypass-attempt' }),
    });
    assert.ok(bypassRes.status === 402 || bypassRes.status === 400, 'BYO key must not bypass paywall');

    // 3. Fire a real Standard-Webhooks signed Polar subscription.active event
    const payload = JSON.stringify({
      type: 'subscription.active',
      data: { id: 'sub_e2e_1', checkout_id: 'chk_e2e_1', metadata: { scanId: scanData.scanId } },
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

    // 6. License Key validation + automatic unlock on upload + in-place unlock
    const licOkRes = await fetch(`${base}/api/license/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: 'SWEEPPRO-TEST-KEY-0001' }),
    });
    assert.equal(licOkRes.status, 200);
    const licOk = await licOkRes.json();
    assert.equal(licOk.valid, true);
    assert.equal(licOk.tier.id, 'pro');
    assert.equal(licOk.aiUsage.limit, 25);

    const licBadRes = await fetch(`${base}/api/license/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: 'bad' }),
    });
    assert.equal(licBadRes.status, 403);

    const fdLic = new FormData();
    fdLic.append('repo', new Blob([zip.toBuffer()], { type: 'application/zip' }), 'lic-app.zip');
    const licScanRes = await fetch(`${base}/api/scan/zip`, {
      method: 'POST',
      headers: { 'x-shipsweep-license': 'SWEEPPRO-TEST-KEY-0001' },
      body: fdLic,
    });
    const licScan = await licScanRes.json();
    assert.equal(licScan.unlocked, true, 'Active license key auto-unlocks new ZIP upload');
    assert.equal(licScan.unlockedByLicense, true);

    // Upload without key, then unlock in place using Studio license key
    const fdLate = new FormData();
    fdLate.append('repo', new Blob([zip.toBuffer()], { type: 'application/zip' }), 'late-unlock.zip');
    const lateScan = await (await fetch(`${base}/api/scan/zip`, { method: 'POST', body: fdLate })).json();
    assert.equal(lateScan.unlocked, false);

    const unlockInPlaceRes = await fetch(`${base}/api/scan/${lateScan.scanId}/unlock-with-license`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: 'SWEEPSTD-TEST-KEY-0002' }),
    });
    assert.equal(unlockInPlaceRes.status, 200);
    const unlockInPlace = await unlockInPlaceRes.json();
    assert.equal(unlockInPlace.unlocked, true);
    assert.equal(unlockInPlace.tier.id, 'studio');

    // 7. Restart-recovery credit redemption works once (and cannot be replayed twice!)
    process.env.RECEIPT_SIGNING_SECRET = whsec;
    const creditToken = signReceiptToken({ scanId: 'expired123456789', checkoutId: 'chk_credit_once', tierId: 'pro' });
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

await test('Polar subscription product ID resolver maps all 6 plan/interval SKUs and affiliate refs cleanly', () => {
  process.env.POLAR_PRODUCT_ID_PRO_MONTHLY = 'pm_1';
  process.env.POLAR_PRODUCT_ID_PRO_ANNUAL = 'py_1';
  process.env.POLAR_PRODUCT_ID_STUDIO_MONTHLY = 'sm_1';
  process.env.POLAR_PRODUCT_ID_STUDIO_ANNUAL = 'sy_1';
  process.env.POLAR_PRODUCT_ID_SCALE_MONTHLY = 'scm_1';
  process.env.POLAR_PRODUCT_ID_SCALE_ANNUAL = 'scy_1';
  assert.equal(resolvePolarProductId('pro', 'monthly'), 'pm_1');
  assert.equal(resolvePolarProductId('pro', 'annual'), 'py_1');
  assert.equal(resolvePolarProductId('studio', 'monthly'), 'sm_1');
  assert.equal(resolvePolarProductId('studio', 'annual'), 'sy_1');
  assert.equal(resolvePolarProductId('scale', 'monthly'), 'scm_1');
  assert.equal(resolvePolarProductId('scale', 'annual'), 'scy_1');
  assert.equal(resolvePolarProductId('pro'), 'py_1'); // annual default
  assert.equal(determineTier(5_000).id, 'pro');
  assert.equal(determineTier(40_000).id, 'studio');
  assert.equal(determineTier(150_000).id, 'scale');
  assert.equal(sanitizeRefCode('alex_dev!@#'), 'alex_dev');
  assert.equal(sanitizeRefCode(''), '');
});

await test('E2E authenticated Clerk + Polar in-app billing: auto-unlock, billing/me, cancel, resume & portal session', async () => {
  let cancelAtPeriodEnd = false;
  const mockPolar = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'GET' && req.url === '/customers/external/user_clerk_e2e/state') {
        return res.end(
          JSON.stringify({
            id: 'cus_polar_e2e',
            external_id: 'user_clerk_e2e',
            active_subscriptions: [
              {
                id: 'sub_polar_e2e',
                product_id: 'prod_pro_y',
                status: 'active',
                recurring_interval: 'year',
                amount: 13900,
                currency: 'usd',
                current_period_end: '2027-12-19T00:00:00Z',
                cancel_at_period_end: cancelAtPeriodEnd,
              },
            ],
          })
        );
      }
      if (req.method === 'PATCH' && req.url === '/subscriptions/sub_polar_e2e') {
        const parsed = JSON.parse(body || '{}');
        cancelAtPeriodEnd = Boolean(parsed.cancel_at_period_end);
        return res.end(JSON.stringify({ id: 'sub_polar_e2e', cancel_at_period_end: cancelAtPeriodEnd }));
      }
      if (req.method === 'POST' && req.url === '/customer-sessions/') {
        return res.end(JSON.stringify({ customer_portal_url: 'https://polar.sh/reveo-labs/portal?token=mock_session_123' }));
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ detail: 'Not found' }));
    });
  });

  await new Promise((r) => mockPolar.listen(0, '127.0.0.1', r));
  const polarPort = mockPolar.address().port;
  const appPort = 4301;
  const serverProc = spawn(process.execPath, [path.join(ROOT, 'src/server.js')], {
    env: {
      ...process.env,
      PORT: String(appPort),
      POLAR_ACCESS_TOKEN: 'polar_mock_token',
      POLAR_API_BASE_URL: `http://127.0.0.1:${polarPort}`,
      POLAR_PRODUCT_ID_PRO_MONTHLY: 'prod_pro_m',
      POLAR_PRODUCT_ID_PRO_ANNUAL: 'prod_pro_y',
      POLAR_PRODUCT_ID_STUDIO_MONTHLY: 'prod_std_m',
      POLAR_PRODUCT_ID_STUDIO_ANNUAL: 'prod_std_y',
      TEST_AUTH_TOKEN: 'clerk_e2e_jwt',
      TEST_AUTH_USER_ID: 'user_clerk_e2e',
      TEST_AUTH_USER_EMAIL: 'builder@reveolabs.com',
      OPENAI_API_KEY: '',
    },
    stdio: 'pipe',
  });

  const base = `http://127.0.0.1:${appPort}`;
  const authHeader = { Authorization: 'Bearer clerk_e2e_jwt' };
  try {
    for (let i = 0; i < 30; i++) {
      try {
        const h = await fetch(`${base}/api/health`);
        if (h.ok) break;
      } catch { /* wait */ }
      await new Promise((r) => setTimeout(r, 150));
    }

    // 1. Unauthenticated billing calls must return 401
    const unauth = await fetch(`${base}/api/billing/me`);
    assert.equal(unauth.status, 401);

    // 2. Authenticated billing/me returns active Pro Annual subscription
    const meRes = await fetch(`${base}/api/billing/me`, { headers: authHeader });
    assert.equal(meRes.status, 200);
    const me = await meRes.json();
    assert.equal(me.billing.active, true);
    assert.equal(me.billing.planId, 'pro');
    assert.equal(me.billing.interval, 'annual');
    assert.equal(me.billing.subscription.cancelAtPeriodEnd, false);
    assert.equal(me.aiUsage.limit, 25);

    // 3. Authenticated ZIP upload auto-unlocks via Clerk + Polar without license keys!
    const zip = new AdmZip();
    zip.addFile('src/main.js', Buffer.from('const x = 1;\n'));
    const fd = new FormData();
    fd.append('repo', new Blob([zip.toBuffer()], { type: 'application/zip' }), 'acct-app.zip');
    const scanRes = await fetch(`${base}/api/scan/zip`, { method: 'POST', headers: authHeader, body: fd });
    const scan = await scanRes.json();
    assert.equal(scan.unlocked, true, 'Subscribed Clerk user automatically unlocks scans');
    assert.equal(scan.unlockedByAccount, true);

    // 4. In-app Cancel sets cancelAtPeriodEnd=true while preserving active access
    const cancelRes = await fetch(`${base}/api/billing/cancel`, { method: 'POST', headers: authHeader });
    assert.equal(cancelRes.status, 200);
    const canceled = await cancelRes.json();
    assert.equal(canceled.billing.active, true);
    assert.equal(canceled.billing.subscription.cancelAtPeriodEnd, true);

    // 5. In-app Resume flips cancelAtPeriodEnd back to false
    const resumeRes = await fetch(`${base}/api/billing/resume`, { method: 'POST', headers: authHeader });
    assert.equal(resumeRes.status, 200);
    const resumed = await resumeRes.json();
    assert.equal(resumed.billing.subscription.cancelAtPeriodEnd, false);

    // 6. Portal session returns pre-authenticated Polar portal URL
    const portalRes = await fetch(`${base}/api/billing/portal`, { method: 'POST', headers: authHeader });
    assert.equal(portalRes.status, 200);
    const portal = await portalRes.json();
    assert.ok(portal.url.includes('mock_session_123'));
  } finally {
    serverProc.kill();
    mockPolar.close();
  }
});

console.log(`\nAll ${passed} tests passed.\n`);
