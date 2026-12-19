import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import multer from 'multer';
import { extractFilesFromZip, runPipeline } from './pipeline.js';
import { SAMPLE_REPO_FILES } from './sampleRepo.js';
import {
  TIERS,
  createCheckoutSession,
  determineTier,
  getBillingProvider,
  isBillingEnabled,
  verifyCheckoutSession,
  verifyStandardWebhookSignature,
  verifyStripeWebhookSignature,
} from './billing.js';
import { DEFAULT_OPENAI_MODEL, isServerAiEnabled, runStructuredAiReview } from './aiReview.js';
import {
  attachCheckoutId,
  createScanEntry,
  getScanEntry,
  isCheckoutAlreadyRedeemed,
  markCheckoutRedeemed,
  resolveScanIdByCheckout,
  saveAiReviewOnScan,
  signReceiptToken,
  unlockScanEntry,
  verifyReceiptToken,
} from './store.js';
import { runDeepHealthCheck } from './health.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT || 4177);
const MAX_ZIP_BYTES = 25 * 1024 * 1024;

// Disable Express fingerprint & attach baseline security headers
app.disable('x-powered-by');
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Lightweight sliding-window IP rate limiter
const rateBuckets = new Map();
function rateLimit(maxHits = 30, windowMs = 10 * 60 * 1000) {
  return (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const list = (rateBuckets.get(ip) || []).filter((ts) => now - ts < windowMs);
    if (list.length >= maxHits) {
      return res.status(429).json({ error: 'Rate limit exceeded. Please wait a few minutes before retrying.' });
    }
    list.push(now);
    rateBuckets.set(ip, list);
    next();
  };
}

function saveScanWithOptionalCredit(result, { isSample = false, creditToken = '' } = {}) {
  const tier = determineTier(result.report.meta.totalLoc);
  let unlocked = isSample || !isBillingEnabled();
  let redeemedCredit = false;
  let receiptToken = null;

  // If user paid earlier and their scan expired across a server restart, redeem their signed credit token!
  if (!unlocked && creditToken) {
    const credit = verifyReceiptToken(creditToken);
    if (credit && !isCheckoutAlreadyRedeemed(credit.checkoutId)) {
      const tierCovers = credit.tierId === 'agency' || tier.id === 'indie';
      if (tierCovers) {
        unlocked = true;
        redeemedCredit = true;
        markCheckoutRedeemed(credit.checkoutId);
      }
    }
  }

  const entry = createScanEntry(result, { isSample, tier, unlocked });
  if (redeemedCredit) {
    receiptToken = signReceiptToken({ scanId: entry.id, checkoutId: `redeemed_${entry.id}`, tierId: tier.id });
  }
  return { id: entry.id, tier, unlocked, redeemedCredit, receiptToken };
}

// Raw body endpoints for Merchant of Record webhooks (must precede express.json)
app.post('/api/webhook/polar', express.raw({ type: 'application/json', limit: '1mb' }), (req, res) => {
  const rawBody = req.body instanceof Buffer ? req.body.toString('utf8') : '';
  if (!verifyStandardWebhookSignature(rawBody, req.headers, process.env.POLAR_WEBHOOK_SECRET)) {
    return res.status(400).json({ error: 'Invalid Polar webhook signature.' });
  }
  try {
    const evt = JSON.parse(rawBody);
    const type = evt.type;
    const checkoutId = evt.data?.checkout_id || (type?.startsWith('checkout.') ? evt.data?.id : null);
    const scanId = evt.data?.metadata?.scanId || resolveScanIdByCheckout(checkoutId);
    const isPaidEvent =
      type === 'order.paid' ||
      (type === 'order.created' && evt.data?.paid === true) ||
      (type === 'checkout.updated' && (evt.data?.status === 'succeeded' || evt.data?.status === 'confirmed'));

    if (scanId && isPaidEvent) {
      unlockScanEntry(scanId, checkoutId);
    }
    return res.json({ received: true, matchedScan: Boolean(scanId && isPaidEvent) });
  } catch {
    return res.status(400).json({ error: 'Malformed webhook payload.' });
  }
});

app.post('/api/webhook/dodo', express.raw({ type: 'application/json', limit: '1mb' }), (req, res) => {
  const rawBody = req.body instanceof Buffer ? req.body.toString('utf8') : '';
  if (!verifyStandardWebhookSignature(rawBody, req.headers, process.env.DODO_WEBHOOK_SECRET)) {
    return res.status(400).json({ error: 'Invalid Dodo webhook signature.' });
  }
  try {
    const evt = JSON.parse(rawBody);
    const checkoutId = evt.data?.payment_id || evt.data?.checkout_session_id || null;
    const scanId = evt.data?.metadata?.scanId || resolveScanIdByCheckout(checkoutId);
    if (scanId && evt.type === 'payment.succeeded') {
      unlockScanEntry(scanId, checkoutId);
    }
    return res.json({ received: true });
  } catch {
    return res.status(400).json({ error: 'Malformed webhook payload.' });
  }
});

app.post('/api/webhook/stripe', express.raw({ type: 'application/json', limit: '1mb' }), (req, res) => {
  const rawBody = req.body instanceof Buffer ? req.body.toString('utf8') : '';
  const sig = req.headers['stripe-signature'];
  if (!verifyStripeWebhookSignature(rawBody, sig)) {
    return res.status(400).json({ error: 'Invalid webhook signature.' });
  }
  try {
    const evt = JSON.parse(rawBody);
    if (evt.type === 'checkout.session.completed') {
      const checkoutId = evt.data?.object?.id || null;
      const scanId = evt.data?.object?.metadata?.scanId || resolveScanIdByCheckout(checkoutId);
      if (scanId) unlockScanEntry(scanId, checkoutId);
    }
    return res.json({ received: true });
  } catch {
    return res.status(400).json({ error: 'Malformed webhook payload.' });
  }
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_ZIP_BYTES },
});

app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));

function parseOptions(body = {}) {
  const toBool = (val, fallback) => {
    if (val === undefined || val === null || val === '') return fallback;
    if (typeof val === 'boolean') return val;
    return val === 'true' || val === '1' || val === 'on';
  };
  return {
    stripComments: toBool(body.stripComments, true),
    keepDocstrings: toBool(body.keepDocstrings, true),
    keepTodos: toBool(body.keepTodos, true),
    stripConsole: toBool(body.stripConsole, false),
    stripDebugger: toBool(body.stripDebugger, true),
    fixGitignore: toBool(body.fixGitignore, true),
    minify: toBool(body.minify, true),
  };
}

function parseGithubRepo(input) {
  const raw = String(input || '').trim().replace(/\.git$/, '').replace(/\/+$/, '');
  const m = raw.match(
    /^(?:https?:\/\/(?:www\.)?github\.com\/)?([A-Za-z0-9_.-]{1,100})\/([A-Za-z0-9_.-]{1,100})(?:\/tree\/([A-Za-z0-9_./-]{1,120}))?$/
  );
  if (!m) return null;
  const [, owner, repo, branch] = m;
  if (owner.includes('..') || repo.includes('..') || (branch && branch.includes('..'))) return null;
  return { owner, repo, branch: branch || '' };
}

async function fetchGithubZipball({ owner, repo, branch }) {
  const endpoint = branch
    ? `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/zipball/${encodeURIComponent(branch)}`
    : `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/zipball`;

  const headers = { 'User-Agent': 'ShipSweep/0.1', Accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;

  const res = await fetch(endpoint, { headers, redirect: 'follow' });
  if (res.status === 404) throw new Error('Public GitHub repository or branch not found.');
  if (res.status === 403) throw new Error('GitHub API rate limit reached. Try uploading a ZIP directly.');
  if (!res.ok) throw new Error(`GitHub download failed (HTTP ${res.status}).`);

  const reader = res.body?.getReader();
  if (!reader) {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_ZIP_BYTES) throw new Error('Repository archive exceeds 25 MB limit.');
    return buf;
  }

  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_ZIP_BYTES) {
      await reader.cancel();
      throw new Error('Repository archive exceeds 25 MB limit.');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

// ── Health & Component Monitoring Endpoints ──────────────────────────────────
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'ShipSweep',
    version: '0.1.0',
    billingEnabled: isBillingEnabled(),
    billingProvider: getBillingProvider(),
    aiEnabled: isServerAiEnabled(),
    aiModel: DEFAULT_OPENAI_MODEL,
  });
});

app.get('/api/health/deep', rateLimit(40, 5 * 60 * 1000), async (req, res) => {
  try {
    const force = req.query.fresh === '1' || req.query.fresh === 'true';
    const health = await runDeepHealthCheck({ force });
    return res.status(health.ok ? 200 : 503).json(health);
  } catch (err) {
    return res.status(503).json({ ok: false, status: 'error', error: err.message });
  }
});

app.get('/api/config', (_req, res) => {
  res.json({
    billingEnabled: isBillingEnabled(),
    billingProvider: getBillingProvider(),
    aiEnabled: isServerAiEnabled(),
    aiModel: DEFAULT_OPENAI_MODEL,
    tiers: TIERS,
  });
});

// ── Scan Creation & Session Restore Endpoints ────────────────────────────────
app.post('/api/scan/sample', async (req, res) => {
  try {
    const opts = { ...parseOptions(req.body), projectName: 'vibe-saas-demo' };
    const result = await runPipeline(SAMPLE_REPO_FILES, opts);
    const { id, tier, unlocked } = saveScanWithOptionalCredit(result, { isSample: true });
    res.json({ scanId: id, tier, unlocked, isSample: true, billingEnabled: isBillingEnabled(), report: result.report });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Sample scan failed.' });
  }
});

app.post('/api/scan/zip', rateLimit(30), upload.single('repo'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Please upload a .zip repository archive.' });
    if (!req.file.originalname.toLowerCase().endsWith('.zip')) {
      return res.status(400).json({ error: 'Only .zip files are supported.' });
    }
    const files = extractFilesFromZip(req.file.buffer);
    if (!files.length) return res.status(400).json({ error: 'No readable source files found inside that ZIP.' });
    const projectName = req.file.originalname.replace(/\.zip$/i, '');
    const opts = { ...parseOptions(req.body), projectName };
    const result = await runPipeline(files, opts);
    const creditToken = req.headers['x-shipsweep-credit'] || req.body?.creditToken || '';
    const saved = saveScanWithOptionalCredit(result, { isSample: false, creditToken });
    res.json({
      scanId: saved.id,
      tier: saved.tier,
      unlocked: saved.unlocked,
      redeemedCredit: saved.redeemedCredit,
      receiptToken: saved.receiptToken,
      isSample: false,
      billingEnabled: isBillingEnabled(),
      report: result.report,
    });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to process ZIP archive.' });
  }
});

app.post('/api/scan/github', rateLimit(20), async (req, res) => {
  try {
    const parsed = parseGithubRepo(req.body?.repoUrl);
    if (!parsed) {
      return res.status(400).json({ error: 'Enter a valid public GitHub repo (e.g. owner/repo or https://github.com/owner/repo).' });
    }
    const zipBuffer = await fetchGithubZipball(parsed);
    const files = extractFilesFromZip(zipBuffer);
    if (!files.length) return res.status(400).json({ error: 'No readable source files found in that repository.' });
    const opts = { ...parseOptions(req.body), projectName: `${parsed.owner}/${parsed.repo}` };
    const result = await runPipeline(files, opts);
    const creditToken = req.headers['x-shipsweep-credit'] || req.body?.creditToken || '';
    const saved = saveScanWithOptionalCredit(result, { isSample: false, creditToken });
    res.json({
      scanId: saved.id,
      tier: saved.tier,
      unlocked: saved.unlocked,
      redeemedCredit: saved.redeemedCredit,
      receiptToken: saved.receiptToken,
      isSample: false,
      billingEnabled: isBillingEnabled(),
      report: result.report,
    });
  } catch (err) {
    res.status(400).json({ error: err.message || 'Failed to fetch GitHub repository.' });
  }
});

// Restore an existing scan session (e.g., after page refresh or canceled checkout return)
app.get('/api/scan/:id', (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });
  return res.json({
    scanId: entry.id,
    tier: entry.tier,
    unlocked: entry.unlocked,
    isSample: entry.isSample,
    billingEnabled: isBillingEnabled(),
    report: entry.report,
    aiReview: entry.aiReview || null,
  });
});

// ── Checkout, Payment Verification & Artifact Downloads ──────────────────────
app.post('/api/scan/:id/checkout', async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found. Please re-run the scan first.' });
  if (entry.unlocked) return res.json({ alreadyUnlocked: true });
  try {
    const origin = `${req.protocol}://${req.get('host')}`;
    const session = await createCheckoutSession({
      scanId: req.params.id,
      projectName: entry.report.meta.projectName,
      totalLoc: entry.report.meta.totalLoc,
      origin,
    });
    if (session.sessionId) attachCheckoutId(req.params.id, session.sessionId);
    res.json(session);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to start checkout.' });
  }
});

app.post('/api/scan/:id/verify', async (req, res) => {
  const scanId = req.params.id;
  const sessionId = typeof req.body?.sessionId === 'string' ? req.body.sessionId.trim() : '';
  const entry = getScanEntry(scanId);

  // Fast path: already unlocked via webhook
  if (entry && entry.unlocked) {
    const receiptToken = signReceiptToken({
      scanId: entry.id,
      checkoutId: entry.checkoutId || sessionId || entry.id,
      tierId: entry.tier?.id || 'indie',
    });
    return res.json({
      unlocked: true,
      scanId: entry.id,
      report: entry.report,
      tier: entry.tier,
      aiReview: entry.aiReview || null,
      receiptToken,
    });
  }

  // Verify directly with Polar / Stripe
  const check = await verifyCheckoutSession(sessionId, scanId);
  if (!check.paid) {
    return res.status(402).json({
      unlocked: false,
      status: check.status,
      retryable: check.status === 'open' || check.status === 'pending',
      error: 'Payment is still confirming with Polar. Retrying...',
    });
  }

  // Payment IS confirmed!
  if (entry) {
    const unlockedEntry = unlockScanEntry(scanId, check.checkoutId || sessionId);
    const receiptToken = signReceiptToken({
      scanId: unlockedEntry.id,
      checkoutId: check.checkoutId || sessionId,
      tierId: unlockedEntry.tier?.id || check.tierId || 'indie',
    });
    return res.json({
      unlocked: true,
      scanId: unlockedEntry.id,
      report: unlockedEntry.report,
      tier: unlockedEntry.tier,
      aiReview: unlockedEntry.aiReview || null,
      receiptToken,
    });
  }

  // Recovery path: payment succeeded, but server restarted / scan expired during checkout!
  // Issue a signed one-use paid credit token so the user can re-upload and unlock immediately at $0.
  const creditToken = signReceiptToken({
    scanId,
    checkoutId: check.checkoutId || sessionId,
    tierId: check.tierId || 'indie',
  });
  return res.json({
    unlocked: true,
    needsReupload: true,
    creditToken,
    tierId: check.tierId || 'indie',
    message: 'Payment verified! Your previous temporary archive expired during checkout. Re-upload your ZIP or paste your GitHub URL to unlock immediately at $0 extra cost.',
  });
});

app.get('/api/scan/:id/download/:artifact', (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found. Please run a new scan.' });

  const { artifact } = req.params;
  if (!entry.unlocked && artifact !== 'report') {
    return res.status(402).json({
      error: `Unlock full exports (${entry.tier.label} one-time) to download ${artifact}.`,
      tier: entry.tier,
    });
  }

  const safeName = (entry.report.meta.projectName || 'repo').replace(/[^a-zA-Z0-9_-]/g, '-');
  if (artifact === 'clean-zip') {
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}-clean-source.zip"`);
    return res.send(entry.artifacts.cleanZipBuffer);
  }
  if (artifact === 'minified-zip') {
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}-minified.zip"`);
    return res.send(entry.artifacts.minifiedZipBuffer);
  }
  if (artifact === 'patch') {
    res.setHeader('Content-Type', 'text/x-diff; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}-shipsweep.patch"`);
    return res.send(entry.artifacts.patchText || '# No changes generated\n');
  }
  if (artifact === 'report') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}-report.json"`);
    return res.send(JSON.stringify(entry.report, null, 2));
  }
  return res.status(400).json({ error: 'Unknown artifact type.' });
});

app.post('/api/scan/:id/ai-review', rateLimit(15), async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });

  const userKey = typeof req.body?.apiKey === 'string' ? req.body.apiKey.trim() : '';
  if (!userKey && entry.aiReview) {
    return res.json({ ...entry.aiReview, cached: true });
  }

  if (!userKey) {
    if (!isServerAiEnabled()) {
      return res.status(400).json({ error: 'Server AI key not configured yet. Provide your own OpenAI key or copy the prompt pack free.' });
    }
    if (isBillingEnabled() && (entry.isSample || !entry.unlocked)) {
      return res.status(402).json({
        error: entry.isSample
          ? 'Included AI audit runs on your uploaded ZIP or GitHub scan. You can also test below with your own OpenAI key.'
          : `Unlock this sweep (${entry.tier.label}) to run the included AI audit, or paste your own key below.`,
        tier: entry.tier,
      });
    }
  }

  const promptPack = entry.report.aiBudget.promptPack;
  if (!entry.report.aiBudget.targetsCount) {
    return res.json({
      structured: { summary: 'No critical or high-severity findings required an AI review.', findings: [] },
      raw: '',
      model: DEFAULT_OPENAI_MODEL,
      usage: null,
    });
  }

  try {
    const result = await runStructuredAiReview({
      promptPack,
      apiKey: userKey || undefined,
      maxOutputTokens: entry.tier?.id === 'agency' ? 3200 : 2000,
    });
    if (!userKey) saveAiReviewOnScan(entry.id, result);
    return res.json(result);
  } catch (err) {
    return res.status(500).json({ error: err.message || 'AI review request failed.' });
  }
});

app.listen(PORT, () => {
  const provider = getBillingProvider();
  const mode =
    provider === 'none'
      ? 'Free Demo Mode (set POLAR_ACCESS_TOKEN or DODO_API_KEY to enable checkout)'
      : `Billing Active (${provider})`;
  console.log(`\n  ShipSweep running at http://localhost:${PORT} [${mode}]\n`);
});
