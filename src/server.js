import crypto from 'node:crypto';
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

// Ephemeral in-memory store (auto-pruned after 30 minutes)
const scans = new Map();
const MAX_SCANS = 40;
const TTL_MS = 30 * 60 * 1000;

function saveScan(result, { isSample = false } = {}) {
  const id = crypto.randomBytes(8).toString('hex');
  const tier = determineTier(result.report.meta.totalLoc);
  const unlocked = isSample || !isBillingEnabled();
  scans.set(id, { ...result, createdAt: Date.now(), isSample, tier, unlocked });

  const now = Date.now();
  for (const [key, val] of scans.entries()) {
    if (now - val.createdAt > TTL_MS || scans.size > MAX_SCANS) {
      scans.delete(key);
    }
  }
  return { id, tier, unlocked };
}

// Lightweight sliding-window IP rate limiter for scan endpoints
const rateBuckets = new Map();
function rateLimit(maxHits = 30, windowMs = 10 * 60 * 1000) {
  return (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const list = (rateBuckets.get(ip) || []).filter((ts) => now - ts < windowMs);
    if (list.length >= maxHits) {
      return res.status(429).json({ error: 'Rate limit exceeded. Please wait a few minutes before running more scans.' });
    }
    list.push(now);
    rateBuckets.set(ip, list);
    next();
  };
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
    const scanId = evt.data?.metadata?.scanId;
    if (scanId && scans.has(scanId)) {
      if (
        type === 'order.paid' ||
        type === 'order.created' ||
        (type === 'checkout.updated' && (evt.data?.status === 'succeeded' || evt.data?.status === 'confirmed'))
      ) {
        scans.get(scanId).unlocked = true;
      }
    }
    return res.json({ received: true });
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
    const scanId = evt.data?.metadata?.scanId;
    if (scanId && scans.has(scanId) && evt.type === 'payment.succeeded') {
      scans.get(scanId).unlocked = true;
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
      const scanId = evt.data?.object?.metadata?.scanId;
      if (scanId && scans.has(scanId)) {
        scans.get(scanId).unlocked = true;
      }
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

/**
 * SSRF-safe GitHub repo specifier parser.
 * Accepts "owner/repo" or "https://github.com/owner/repo(/tree/branch)".
 */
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

  const headers = {
    'User-Agent': 'ShipSweep/0.1',
    Accept: 'application/vnd.github+json',
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  const res = await fetch(endpoint, { headers, redirect: 'follow' });
  if (res.status === 404) throw new Error('Public GitHub repository or branch not found.');
  if (res.status === 403) throw new Error('GitHub API rate limit reached. Try uploading a ZIP directly.');
  if (!res.ok) throw new Error(`GitHub download failed (HTTP ${res.status}).`);

  const reader = res.body?.getReader();
  if (!reader) {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_ZIP_BYTES) throw new Error('Repository archive exceeds 25 MB MVP cap.');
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

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'ShipSweep',
    version: '0.1.0',
    billingEnabled: isBillingEnabled(),
    billingProvider: getBillingProvider(),
  });
});

app.get('/api/config', (_req, res) => {
  res.json({ billingEnabled: isBillingEnabled(), billingProvider: getBillingProvider(), tiers: TIERS });
});

app.post('/api/scan/sample', async (req, res) => {
  try {
    const opts = { ...parseOptions(req.body), projectName: 'vibe-saas-demo' };
    const result = await runPipeline(SAMPLE_REPO_FILES, opts);
    const { id, tier, unlocked } = saveScan(result, { isSample: true });
    res.json({ scanId: id, tier, unlocked, billingEnabled: isBillingEnabled(), report: result.report });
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
    const { id, tier, unlocked } = saveScan(result, { isSample: false });
    res.json({ scanId: id, tier, unlocked, billingEnabled: isBillingEnabled(), report: result.report });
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
    const { id, tier, unlocked } = saveScan(result, { isSample: false });
    res.json({ scanId: id, tier, unlocked, billingEnabled: isBillingEnabled(), report: result.report });
  } catch (err) {
    res.status(400).json({ error: err.message || 'Failed to fetch GitHub repository.' });
  }
});

app.post('/api/scan/:id/checkout', async (req, res) => {
  const entry = scans.get(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });
  if (entry.unlocked) return res.json({ alreadyUnlocked: true });
  try {
    const origin = `${req.protocol}://${req.get('host')}`;
    const session = await createCheckoutSession({
      scanId: req.params.id,
      projectName: entry.report.meta.projectName,
      totalLoc: entry.report.meta.totalLoc,
      origin,
    });
    res.json(session);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to start checkout.' });
  }
});

app.post('/api/scan/:id/verify', async (req, res) => {
  const entry = scans.get(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });
  if (entry.unlocked) return res.json({ unlocked: true, scanId: req.params.id, report: entry.report, tier: entry.tier });
  const paid = await verifyCheckoutSession(req.body?.sessionId, req.params.id);
  if (paid) {
    entry.unlocked = true;
    return res.json({ unlocked: true, scanId: req.params.id, report: entry.report, tier: entry.tier });
  }
  return res.status(402).json({ error: 'Payment not confirmed yet.' });
});

app.get('/api/scan/:id/download/:artifact', (req, res) => {
  const entry = scans.get(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found. Please run a new scan.' });

  const { artifact } = req.params;
  // Always allow free report.json preview; gate ZIP/patch artifacts when Stripe billing is enabled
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
  const entry = scans.get(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });

  const { apiKey, provider = 'openai' } = req.body || {};
  if (!apiKey || typeof apiKey !== 'string') {
    return res.status(400).json({ error: 'Provide your own API key (never stored on server).' });
  }

  const prompt = entry.report.aiBudget.promptPack;
  try {
    if (provider === 'openai') {
      const model = process.env.OPENAI_MODEL || 'gpt-6-luna';
      const r = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey.trim()}`,
        },
        body: JSON.stringify({
          model,
          max_completion_tokens: 1200,
          messages: [{ role: 'user', content: prompt }],
        }),
      });
      const data = await r.json();
      if (!r.ok) return res.status(r.status).json({ error: data?.error?.message || 'OpenAI request failed.' });
      return res.json({ review: data.choices?.[0]?.message?.content || '', usage: data.usage || null, model });
    }
    return res.status(400).json({ error: 'Supported BYO-key provider: openai.' });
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
