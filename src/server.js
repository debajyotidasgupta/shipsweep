import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import multer from 'multer';
import { extractFilesFromZip, runPipeline } from './pipeline.js';
import { SAMPLE_REPO_FILES } from './sampleRepo.js';
import {
  attachClerkMiddleware,
  getClerkFrontendApi,
  getClerkPublishableKey,
  isClerkEnabled,
  resolveRequestUser,
  saveUserReferralCode,
} from './auth.js';
import {
  TIERS,
  clearUserSubscriptionCache,
  createCheckoutSession,
  createCustomerPortalSession,
  determineTier,
  getBillingProvider,
  getPolarPortalUrl,
  getReferralStats,
  getUserSubscriptionState,
  isBillingEnabled,
  normalizeInterval,
  normalizePlanId,
  planRank,
  sanitizeRefCode,
  tierCoversLoc,
  updateUserSubscriptionCancellation,
  validateLicenseKey,
  verifyCheckoutSession,
  verifyStandardWebhookSignature,
  verifyStripeWebhookSignature,
} from './billing.js';
import { isServerAiEnabled, runStructuredAiReview } from './aiReview.js';
import {
  attachCheckoutId,
  consumeLicenseAiUsage,
  createScanEntry,
  getLicenseAiUsage,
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
app.set('trust proxy', 1);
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

// Bounded sliding-window IP rate limiter (prunes stale buckets automatically)
const rateBuckets = new Map();
const MAX_RATE_BUCKETS = 10_000;
function rateLimit(maxHits = 30, windowMs = 10 * 60 * 1000) {
  return (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    if (rateBuckets.size > MAX_RATE_BUCKETS) {
      for (const [k, list] of rateBuckets.entries()) {
        const fresh = list.filter((ts) => now - ts < windowMs);
        if (!fresh.length) rateBuckets.delete(k);
        else rateBuckets.set(k, fresh);
      }
    }
    const list = (rateBuckets.get(ip) || []).filter((ts) => now - ts < windowMs);
    if (list.length >= maxHits) {
      return res.status(429).json({ error: 'Rate limit exceeded. Please wait a few minutes before retrying.' });
    }
    list.push(now);
    rateBuckets.set(ip, list);
    next();
  };
}

function maskFileHint(filePath) {
  const s = String(filePath || '');
  const dot = s.lastIndexOf('.');
  const ext = dot > -1 ? s.slice(dot) : '';
  return `••••/••••${ext}`;
}

/**
 * Strip proprietary AI prompt packs from ALL public responses.
 * On locked (free-tier) user scans:
 *   - Reveal exactly 1 highest-severity Critical/High finding as real proof
 *   - Redact ALL remaining Critical/High findings server-side
 *   - Lock unified diffs (diffsLocked: true, diffs: [])
 */
function sanitizeReportForClient(report, { unlocked = false, isSample = false } = {}) {
  if (!report) return report;
  const { aiBudget = {}, findings = [], diffs = [], ...rest } = report;
  const safeAiBudget = {
    targetsCount: aiBudget.targetsCount ?? 0,
    wholeRepoTokens: aiBudget.wholeRepoTokens ?? 0,
    snippetTokens: aiBudget.snippetTokens ?? 0,
    tokenSavingsPct: aiBudget.tokenSavingsPct ?? 0,
    estimatedCostUsd: aiBudget.estimatedCostUsd ?? 0,
  };

  if (unlocked || isSample) {
    return { ...rest, findings, diffs, aiBudget: safeAiBudget };
  }

  // Pick 1 real proof finding (prefer critical, then high)
  let proofIdx = findings.findIndex((f) => f.severity === 'critical');
  if (proofIdx === -1) proofIdx = findings.findIndex((f) => f.severity === 'high');

  const safeFindings = findings.map((f, idx) => {
    if (f.severity !== 'critical' && f.severity !== 'high') return f;
    if (idx === proofIdx) return { ...f, isProofPreview: true };
    return {
      ruleId: 'redacted',
      severity: f.severity,
      category: f.category || 'security',
      title: f.severity === 'critical'
        ? 'Critical vulnerability detected (upgrade to reveal)'
        : 'High-severity issue detected (upgrade to reveal)',
      file: maskFileHint(f.file),
      line: 0,
      match: '',
      snippet: '',
      contextLines: [
        { num: 1, text: 'const handler = async (req, res) => {', hot: false },
        { num: 2, text: '  // redacted sensitive code path', hot: true },
        { num: 3, text: '  return executeProtectedOperation(input);', hot: false },
        { num: 4, text: '};', hot: false },
      ],
      remediation: 'Subscribe to Pro, Studio, or Scale to reveal this vulnerability, affected file and line, and run Detailed AI Review for a drop-in fix.',
      advice: 'Subscribe to Pro, Studio, or Scale to reveal this vulnerability, affected file and line, and run Detailed AI Review for a drop-in fix.',
      redacted: true,
    };
  });

  const critHighCount = findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
  const lockedCritHighCount = safeFindings.filter((f) => f.redacted).length;

  return {
    ...rest,
    findings: safeFindings,
    diffs: [],
    diffsLocked: true,
    proofPreviewCount: proofIdx === -1 ? 0 : 1,
    lockedCritHighCount,
    critHighCount,
    requiresEnterprise: (rest.meta?.totalLoc || 0) > TIERS.scale.maxLoc,
    aiBudget: safeAiBudget,
  };
}

async function saveScanWithAccess(result, { isSample = false, user = null, creditToken = '', licenseKey = '' } = {}) {
  const tier = determineTier(result.report.meta.totalLoc);
  let unlocked = isSample || !isBillingEnabled();
  let unlockedByAccount = false;
  let unlockedByLicense = false;
  let upgradeNeeded = false;
  let quotaOwnerId = null;
  let activePlanId = null;
  let redeemedCredit = false;
  let receiptToken = null;

  // 1. Primary path: signed-in Clerk user with active Polar subscription (automatic!)
  if (!unlocked && user?.userId) {
    const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email });
    if (sub.active && sub.planId) {
      if (tierCoversLoc(sub.planId, result.report.meta.totalLoc)) {
        unlocked = true;
        unlockedByAccount = true;
        quotaOwnerId = `usr_${user.userId}`;
        activePlanId = sub.planId;
      } else {
        upgradeNeeded = true;
      }
    }
  }

  // 2. Secondary path: active Polar subscription license key (CLI / optional manual unlock)
  if (!unlocked && licenseKey) {
    const lic = await validateLicenseKey(licenseKey);
    if (lic.valid) {
      if (tierCoversLoc(lic.tier.id, result.report.meta.totalLoc)) {
        unlocked = true;
        unlockedByLicense = true;
        quotaOwnerId = lic.keyId;
        activePlanId = lic.tier.id;
      } else {
        upgradeNeeded = true;
      }
    }
  }

  // 3. Fallback: signed one-use credit token if a user's scan expired across a restart mid-checkout
  if (!unlocked && creditToken) {
    const credit = verifyReceiptToken(creditToken);
    if (credit && !isCheckoutAlreadyRedeemed(credit.checkoutId)) {
      const creditPlan = normalizePlanId(credit.tierId);
      const tierCovers = tierCoversLoc(creditPlan, result.report.meta.totalLoc);
      if (tierCovers) {
        unlocked = true;
        redeemedCredit = true;
        markCheckoutRedeemed(credit.checkoutId);
      }
    }
  }

  const entry = createScanEntry(result, { isSample, tier, unlocked });
  if (quotaOwnerId) {
    entry.licenseKeyId = quotaOwnerId;
    entry.licenseTierId = activePlanId;
  }
  if (redeemedCredit) {
    receiptToken = signReceiptToken({ scanId: entry.id, checkoutId: `redeemed_${entry.id}`, tierId: tier.id });
  }
  return {
    id: entry.id,
    tier,
    unlocked,
    unlockedByAccount,
    unlockedByLicense,
    licenseUpgradeNeeded: upgradeNeeded,
    redeemedCredit,
    receiptToken,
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
    const checkoutId = evt.data?.checkout_id || (type?.startsWith('checkout.') ? evt.data?.id : null);
    const scanId = evt.data?.metadata?.scanId || resolveScanIdByCheckout(checkoutId);
    const extUserId = evt.data?.customer?.external_id || evt.data?.metadata?.userId || null;

    if (extUserId) {
      clearUserSubscriptionCache(extUserId);
    }

    const isPaidEvent =
      type === 'order.paid' ||
      type === 'subscription.active' ||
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
attachClerkMiddleware(app);
app.get('/dashboard', (_req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'dashboard.html'));
});
app.get('/affiliates', (_req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'affiliates.html'));
});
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

// ── Health & Public Config Endpoints ─────────────────────────────────────────
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'ShipSweep',
    version: '0.1.0',
    authEnabled: isClerkEnabled(),
    billingEnabled: isBillingEnabled(),
    billingProvider: getBillingProvider(),
    billingModel: 'subscription',
    aiEnabled: isServerAiEnabled(),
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
  const publishableKey = getClerkPublishableKey();
  res.json({
    clerkEnabled: isClerkEnabled(),
    clerkPublishableKey: isClerkEnabled() ? publishableKey : '',
    clerkFrontendApi: isClerkEnabled() ? getClerkFrontendApi(publishableKey) : '',
    billingEnabled: isBillingEnabled(),
    billingProvider: getBillingProvider(),
    billingModel: 'subscription',
    defaultInterval: 'annual',
    portalUrl: getPolarPortalUrl(),
    aiEnabled: isServerAiEnabled(),
    tiers: TIERS,
  });
});

// ── Authenticated Account Billing & In-App Subscription Cancellation ─────────
app.get('/api/billing/me', rateLimit(60), async (req, res) => {
  const user = await resolveRequestUser(req);
  if (!user) return res.status(401).json({ error: 'Sign in required.' });

  const fresh = req.query.fresh === '1' || req.query.fresh === 'true';
  const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email, skipCache: fresh });
  const quotaLimit = sub.active && sub.tier ? sub.tier.monthlyAiQuota : 0;
  const aiUsage = sub.active ? getLicenseAiUsage(`usr_${user.userId}`, quotaLimit) : { used: 0, limit: 0, remaining: 0 };

  return res.json({
    user: { id: user.userId, email: user.email, name: user.name },
    billing: sub,
    aiUsage,
  });
});

app.post('/api/billing/cancel', rateLimit(15), async (req, res) => {
  const user = await resolveRequestUser(req);
  if (!user) return res.status(401).json({ error: 'Sign in required.' });

  try {
    const updated = await updateUserSubscriptionCancellation({
      userId: user.userId,
      email: user.email,
      cancelAtPeriodEnd: true,
    });
    const aiUsage = updated.active ? getLicenseAiUsage(`usr_${user.userId}`, updated.tier.monthlyAiQuota) : { used: 0, limit: 0, remaining: 0 };
    return res.json({ ok: true, billing: updated, aiUsage });
  } catch (err) {
    return res.status(400).json({ error: err.message || 'Unable to cancel subscription.' });
  }
});

app.post('/api/billing/resume', rateLimit(15), async (req, res) => {
  const user = await resolveRequestUser(req);
  if (!user) return res.status(401).json({ error: 'Sign in required.' });

  try {
    const updated = await updateUserSubscriptionCancellation({
      userId: user.userId,
      email: user.email,
      cancelAtPeriodEnd: false,
    });
    const aiUsage = updated.active ? getLicenseAiUsage(`usr_${user.userId}`, updated.tier.monthlyAiQuota) : { used: 0, limit: 0, remaining: 0 };
    return res.json({ ok: true, billing: updated, aiUsage });
  } catch (err) {
    return res.status(400).json({ error: err.message || 'Unable to resume subscription.' });
  }
});

app.post('/api/billing/portal', rateLimit(20), async (req, res) => {
  const user = await resolveRequestUser(req);
  if (!user) return res.status(401).json({ error: 'Sign in required.' });

  const session = await createCustomerPortalSession({ userId: user.userId, email: user.email });
  return res.json(session);
});

// ── Authenticated Affiliate Referral Tracking (backed by Polar metadata.ref) ─
app.get('/api/affiliates/me', rateLimit(60), async (req, res) => {
  const user = await resolveRequestUser(req);
  if (!user) return res.status(401).json({ error: 'Sign in required.' });

  const fresh = req.query.fresh === '1' || req.query.fresh === 'true';
  const queryRef = sanitizeRefCode(req.query.ref);
  const refCode = queryRef || sanitizeRefCode(user.refCode);
  const baseUrl = (process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
  const stats = await getReferralStats(refCode, { skipCache: fresh });
  return res.json({
    refCode,
    savedRefCode: sanitizeRefCode(user.refCode),
    referralUrl: refCode ? `${baseUrl}/?ref=${refCode}` : '',
    stats,
  });
});

app.post('/api/affiliates/me', rateLimit(20), async (req, res) => {
  const user = await resolveRequestUser(req);
  if (!user) return res.status(401).json({ error: 'Sign in required.' });

  const refCode = sanitizeRefCode(req.body?.refCode);
  if (!refCode || refCode.length < 2) {
    return res.status(400).json({ error: 'Enter a referral code (at least 2 letters, numbers, _ or -).' });
  }
  try {
    await saveUserReferralCode(user.userId, refCode);
    const baseUrl = (process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
    const stats = await getReferralStats(refCode, { skipCache: true });
    return res.json({
      ok: true,
      refCode,
      savedRefCode: refCode,
      referralUrl: `${baseUrl}/?ref=${refCode}`,
      stats,
    });
  } catch (err) {
    return res.status(500).json({ error: err.message || 'Unable to save referral code.' });
  }
});

// ── Optional License Key Validation (CLI / Manual Fallback) & Direct Checkout ─
app.post('/api/license/validate', rateLimit(30), async (req, res) => {
  const key = String(req.body?.licenseKey || req.headers['x-shipsweep-license'] || '').trim();
  const result = await validateLicenseKey(key, { skipCache: Boolean(req.body?.fresh) });
  if (!result.valid) {
    return res.status(403).json({ valid: false, reason: result.reason, error: result.error });
  }
  const aiUsage = getLicenseAiUsage(result.keyId, result.tier.monthlyAiQuota);
  return res.json({
    valid: true,
    keyId: result.keyId,
    displayKey: result.displayKey,
    status: result.status,
    expiresAt: result.expiresAt,
    tier: result.tier,
    aiUsage,
    portalUrl: getPolarPortalUrl(),
  });
});

app.post('/api/checkout', rateLimit(20), async (req, res) => {
  try {
    const user = await resolveRequestUser(req);
    const plan = normalizePlanId(req.body?.plan || 'pro');
    const interval = normalizeInterval(req.body?.interval || 'annual');
    const scanId = typeof req.body?.scanId === 'string' ? req.body.scanId.trim() : '';
    const entry = scanId ? getScanEntry(scanId) : null;
    const origin = `${req.protocol}://${req.get('host')}`;

    // Double-purchase guard: do not open duplicate checkout if user already has an active covering plan
    if (user?.userId) {
      const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email });
      if (sub.active && planRank(sub.planId) >= planRank(plan)) {
        return res.json({ alreadyUnlocked: true, alreadySubscribed: true, tier: sub.tier });
      }
    }

    const ref = sanitizeRefCode(req.body?.ref || req.headers['x-shipsweep-ref']);
    const session = await createCheckoutSession({
      scanId: entry && !entry.isSample ? entry.id : '',
      projectName: entry?.report?.meta?.projectName || '',
      totalLoc: entry?.report?.meta?.totalLoc || 0,
      plan,
      interval,
      customerId: user?.userId || '',
      customerEmail: user?.email || '',
      ref,
      origin,
    });
    if (entry && !entry.isSample && session.sessionId) {
      attachCheckoutId(entry.id, session.sessionId);
    }
    return res.json(session);
  } catch (err) {
    return res.status(500).json({ error: err.message || 'Failed to start subscription checkout.' });
  }
});

// ── Scan Creation & Session Restore Endpoints ────────────────────────────────
app.post('/api/scan/sample', async (req, res) => {
  try {
    const opts = { ...parseOptions(req.body), projectName: 'vibe-saas-demo' };
    const result = await runPipeline(SAMPLE_REPO_FILES, opts);
    const { id, tier, unlocked } = await saveScanWithAccess(result, { isSample: true });
    res.json({ scanId: id, tier, unlocked, isSample: true, billingEnabled: isBillingEnabled(), report: sanitizeReportForClient(result.report, { unlocked: true, isSample: true }) });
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
    let files;
    try {
      files = extractFilesFromZip(req.file.buffer);
    } catch (zipErr) {
      return res.status(400).json({ error: zipErr.message || 'Invalid or unsupported ZIP archive.' });
    }
    if (!files.length) return res.status(400).json({ error: 'No readable source files found inside that ZIP.' });
    const projectName = req.file.originalname.replace(/\.zip$/i, '');
    const opts = { ...parseOptions(req.body), projectName };
    const result = await runPipeline(files, opts);
    const user = await resolveRequestUser(req);
    const creditToken = req.headers['x-shipsweep-credit'] || req.body?.creditToken || '';
    const licenseKey = req.headers['x-shipsweep-license'] || req.body?.licenseKey || '';
    const saved = await saveScanWithAccess(result, { isSample: false, user, creditToken, licenseKey });
    res.json({
      scanId: saved.id,
      tier: saved.tier,
      unlocked: saved.unlocked,
      unlockedByAccount: saved.unlockedByAccount,
      unlockedByLicense: saved.unlockedByLicense,
      licenseUpgradeNeeded: saved.licenseUpgradeNeeded,
      redeemedCredit: saved.redeemedCredit,
      receiptToken: saved.receiptToken,
      isSample: false,
      billingEnabled: isBillingEnabled(),
      report: sanitizeReportForClient(result.report, { unlocked: saved.unlocked, isSample: false }),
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
    const user = await resolveRequestUser(req);
    const creditToken = req.headers['x-shipsweep-credit'] || req.body?.creditToken || '';
    const licenseKey = req.headers['x-shipsweep-license'] || req.body?.licenseKey || '';
    const saved = await saveScanWithAccess(result, { isSample: false, user, creditToken, licenseKey });
    res.json({
      scanId: saved.id,
      tier: saved.tier,
      unlocked: saved.unlocked,
      unlockedByAccount: saved.unlockedByAccount,
      unlockedByLicense: saved.unlockedByLicense,
      licenseUpgradeNeeded: saved.licenseUpgradeNeeded,
      redeemedCredit: saved.redeemedCredit,
      receiptToken: saved.receiptToken,
      isSample: false,
      billingEnabled: isBillingEnabled(),
      report: sanitizeReportForClient(result.report, { unlocked: saved.unlocked, isSample: false }),
    });
  } catch (err) {
    res.status(400).json({ error: err.message || 'Failed to fetch GitHub repository.' });
  }
});

// Restore an existing scan session
app.get('/api/scan/:id', (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });
  return res.json({
    scanId: entry.id,
    tier: entry.tier,
    unlocked: entry.unlocked,
    isSample: entry.isSample,
    billingEnabled: isBillingEnabled(),
    report: sanitizeReportForClient(entry.report, { unlocked: entry.unlocked, isSample: entry.isSample }),
    aiReview: entry.unlocked || entry.isSample ? entry.aiReview || null : null,
  });
});

// Unlock an existing scan automatically when a subscribed user signs in!
app.post('/api/scan/:id/unlock-with-account', rateLimit(30), async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });
  const user = await resolveRequestUser(req);
  if (!user) return res.status(401).json({ unlocked: false, error: 'Sign in required.' });

  const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email, skipCache: Boolean(req.body?.fresh) });
  if (!sub.active || !sub.planId) {
    return res.status(402).json({ unlocked: false, error: 'No active subscription found on this account.' });
  }
  const totalLoc = entry.report?.meta?.totalLoc || 0;
  if (!tierCoversLoc(sub.planId, totalLoc)) {
    const isEnterprise = totalLoc > TIERS.scale.maxLoc;
    const neededTier = determineTier(totalLoc);
    return res.status(403).json({
      unlocked: false,
      upgradeRequired: true,
      requiredTier: isEnterprise ? 'enterprise' : neededTier.id,
      error: isEnterprise
        ? `This repository (${totalLoc.toLocaleString()} LOC) exceeds Scale's ${TIERS.scale.maxLoc.toLocaleString()} LOC cap. Contact support@reveolabs.com for an Enterprise quota.`
        : `This repository (${totalLoc.toLocaleString()} LOC) exceeds ${sub.tier.name}'s ${sub.tier.maxLoc.toLocaleString()} LOC cap. Upgrade to ${neededTier.name} (${neededTier.maxLoc.toLocaleString()} LOC) to unlock.`,
    });
  }
  const unlockedEntry = unlockScanEntry(entry.id, `acct_${user.userId}`);
  unlockedEntry.licenseKeyId = `usr_${user.userId}`;
  unlockedEntry.licenseTierId = sub.planId;
  return res.json({
    unlocked: true,
    scanId: unlockedEntry.id,
    tier: sub.tier,
    aiUsage: getLicenseAiUsage(`usr_${user.userId}`, sub.tier.monthlyAiQuota),
    report: sanitizeReportForClient(unlockedEntry.report, { unlocked: true, isSample: false }),
  });
});

// Unlock an existing scan with an optional license key
app.post('/api/scan/:id/unlock-with-license', rateLimit(30), async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });
  const key = String(req.body?.licenseKey || req.headers['x-shipsweep-license'] || '').trim();
  const lic = await validateLicenseKey(key);
  if (!lic.valid) {
    return res.status(403).json({ unlocked: false, error: lic.error || 'Invalid or inactive license key.' });
  }
  const totalLoc = entry.report?.meta?.totalLoc || 0;
  if (!tierCoversLoc(lic.tier.id, totalLoc)) {
    const isEnterprise = totalLoc > TIERS.scale.maxLoc;
    const neededTier = determineTier(totalLoc);
    return res.status(403).json({
      unlocked: false,
      upgradeRequired: true,
      requiredTier: isEnterprise ? 'enterprise' : neededTier.id,
      error: isEnterprise
        ? `This repository (${totalLoc.toLocaleString()} LOC) exceeds Scale's ${TIERS.scale.maxLoc.toLocaleString()} LOC cap. Contact support@reveolabs.com for an Enterprise quota.`
        : `This repository (${totalLoc.toLocaleString()} LOC) exceeds ${lic.tier.name}'s ${lic.tier.maxLoc.toLocaleString()} LOC cap. Upgrade to ${neededTier.name} (${neededTier.maxLoc.toLocaleString()} LOC) to unlock.`,
    });
  }
  const unlockedEntry = unlockScanEntry(entry.id, `lic_${lic.keyId}`);
  unlockedEntry.licenseKeyId = lic.keyId;
  unlockedEntry.licenseTierId = lic.tier.id;
  return res.json({
    unlocked: true,
    scanId: unlockedEntry.id,
    tier: lic.tier,
    aiUsage: getLicenseAiUsage(lic.keyId, lic.tier.monthlyAiQuota),
    report: sanitizeReportForClient(unlockedEntry.report, { unlocked: true, isSample: false }),
  });
});

// ── Checkout, Payment Verification & Artifact Downloads ──────────────────────
app.post('/api/scan/:id/checkout', async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found. Please re-run the scan first.' });
  if (entry.unlocked) return res.json({ alreadyUnlocked: true });
  if ((entry.report?.meta?.totalLoc || 0) > TIERS.scale.maxLoc) {
    return res.status(400).json({
      error: `This repository (${entry.report.meta.totalLoc.toLocaleString()} source LOC) exceeds Scale's ${TIERS.scale.maxLoc.toLocaleString()} LOC cap. Contact support@reveolabs.com for an Enterprise quota.`,
    });
  }
  try {
    const user = await resolveRequestUser(req);
    const origin = `${req.protocol}://${req.get('host')}`;
    const plan = req.body?.plan ? normalizePlanId(req.body.plan) : entry.tier.id;
    const interval = normalizeInterval(req.body?.interval || 'annual');

    if (user?.userId) {
      const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email });
      if (sub.active && planRank(sub.planId) >= planRank(plan)) {
        unlockScanEntry(entry.id, `acct_${user.userId}`);
        return res.json({ alreadyUnlocked: true, alreadySubscribed: true, tier: sub.tier });
      }
    }

    const ref = sanitizeRefCode(req.body?.ref || req.headers['x-shipsweep-ref']);
    const session = await createCheckoutSession({
      scanId: req.params.id,
      projectName: entry.report.meta.projectName,
      totalLoc: entry.report.meta.totalLoc,
      plan,
      interval,
      customerId: user?.userId || '',
      customerEmail: user?.email || '',
      ref,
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
  const user = await resolveRequestUser(req);

  if (user?.userId) clearUserSubscriptionCache(user.userId);

  // Fast path: already unlocked via webhook
  if (entry && entry.unlocked) {
    const receiptToken = signReceiptToken({
      scanId: entry.id,
      checkoutId: entry.checkoutId || sessionId || entry.id,
      tierId: entry.tier?.id || 'pro',
    });
    return res.json({
      unlocked: true,
      scanId: entry.id,
      report: sanitizeReportForClient(entry.report, { unlocked: true, isSample: entry.isSample }),
      tier: entry.tier,
      aiReview: entry.aiReview || null,
      receiptToken,
      portalUrl: getPolarPortalUrl(),
    });
  }

  // Verify directly with Polar / Stripe
  const check = await verifyCheckoutSession(sessionId, scanId);
  if (!check.paid) {
    return res.status(402).json({
      unlocked: false,
      status: check.status,
      retryable: check.status === 'open' || check.status === 'pending',
      error: 'Subscription is still confirming with Polar. Retrying...',
    });
  }

  if (check.userId) clearUserSubscriptionCache(check.userId);

  // Payment IS confirmed!
  if (entry) {
    const unlockedEntry = unlockScanEntry(scanId, check.checkoutId || sessionId);
    if (user?.userId) {
      unlockedEntry.licenseKeyId = `usr_${user.userId}`;
      unlockedEntry.licenseTierId = check.tierId || unlockedEntry.tier?.id || 'pro';
    }
    const receiptToken = signReceiptToken({
      scanId: unlockedEntry.id,
      checkoutId: check.checkoutId || sessionId,
      tierId: unlockedEntry.tier?.id || check.tierId || 'pro',
    });
    return res.json({
      unlocked: true,
      scanId: unlockedEntry.id,
      report: sanitizeReportForClient(unlockedEntry.report, { unlocked: true, isSample: false }),
      tier: unlockedEntry.tier,
      aiReview: unlockedEntry.aiReview || null,
      receiptToken,
      portalUrl: getPolarPortalUrl(),
    });
  }

  // Recovery path: payment succeeded, but scan expired during checkout
  const creditToken = signReceiptToken({
    scanId,
    checkoutId: check.checkoutId || sessionId,
    tierId: check.tierId || 'pro',
  });
  return res.json({
    unlocked: true,
    needsReupload: true,
    creditToken,
    tierId: check.tierId || 'pro',
    portalUrl: getPolarPortalUrl(),
    message: 'Subscription verified! Re-upload your repository to unlock immediately.',
  });
});

app.get('/api/scan/:id/download/:artifact', (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found. Please run a new scan.' });

  const { artifact } = req.params;
  if (!entry.unlocked && !entry.isSample) {
    return res.status(402).json({
      error: `Subscribe to ShipSweep ${entry.tier.name} (${entry.tier.annualMonthlyLabel}/mo billed annually, or ${entry.tier.monthlyLabel}/mo) to download ${artifact}.`,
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
    return res.send(JSON.stringify(sanitizeReportForClient(entry.report, { unlocked: entry.unlocked, isSample: entry.isSample }), null, 2));
  }
  return res.status(400).json({ error: 'Unknown artifact type.' });
});

app.post('/api/scan/:id/ai-review', rateLimit(15), async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });

  if (!isServerAiEnabled()) {
    return res.status(400).json({ error: 'Detailed AI Review is temporarily unavailable. Please try again later.' });
  }

  let quotaOwnerId = entry.licenseKeyId || entry.checkoutId || null;
  let quotaTier = TIERS[normalizePlanId(entry.licenseTierId || entry.tier?.id || 'pro')];

  // 1. Check signed-in user subscription on the fly for non-sample scans
  const user = await resolveRequestUser(req);
  if (isBillingEnabled() && !entry.isSample && user?.userId) {
    const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email });
    if (sub.active && tierCoversLoc(sub.planId, entry.report?.meta?.totalLoc || 0)) {
      if (!entry.unlocked) unlockScanEntry(entry.id, `acct_${user.userId}`);
      entry.licenseKeyId = `usr_${user.userId}`;
      entry.licenseTierId = sub.planId;
      quotaOwnerId = `usr_${user.userId}`;
      quotaTier = sub.tier;
    }
  }

  // 2. Optional license key header fallback
  const licenseKey = String(req.headers['x-shipsweep-license'] || req.body?.licenseKey || '').trim();
  if (isBillingEnabled() && !entry.unlocked && !entry.isSample && licenseKey) {
    const lic = await validateLicenseKey(licenseKey);
    if (lic.valid && tierCoversLoc(lic.tier.id, entry.report?.meta?.totalLoc || 0)) {
      unlockScanEntry(entry.id, `lic_${lic.keyId}`);
      entry.licenseKeyId = lic.keyId;
      entry.licenseTierId = lic.tier.id;
      quotaOwnerId = lic.keyId;
      quotaTier = lic.tier;
    }
  }

  // Strict paywall: NO free BYO API key bypass on locked scans or sample scans
  if (isBillingEnabled() && (entry.isSample || !entry.unlocked)) {
    return res.status(402).json({
      error: entry.isSample
        ? 'Detailed AI Review runs on your uploaded ZIP or GitHub scan with an active Pro, Studio, or Scale plan.'
        : `Subscribe to ${entry.tier.name} to unlock Detailed AI Review (verified verdicts and drop-in fixes).`,
      tier: entry.tier,
    });
  }

  if (entry.aiReview) {
    return res.json({ ...entry.aiReview, cached: true });
  }

  const promptPack = entry.report.aiBudget.promptPack;
  if (!entry.report.aiBudget.targetsCount) {
    return res.json({
      structured: { summary: 'No critical or high-severity findings required a Detailed AI Review.', findings: [] },
      raw: '',
      usage: null,
    });
  }

  if (isBillingEnabled() && quotaOwnerId) {
    const currentUsage = getLicenseAiUsage(quotaOwnerId, quotaTier.monthlyAiQuota);
    if (currentUsage.remaining <= 0) {
      return res.status(429).json({
        error: `Monthly Detailed AI Review quota reached (${currentUsage.used}/${currentUsage.limit} reviews this month). Need more? Contact support@reveolabs.com.`,
        aiUsage: currentUsage,
      });
    }
  }

  try {
    const result = await runStructuredAiReview({
      promptPack,
      maxOutputTokens: quotaTier.id === 'scale' ? 10000 : quotaTier.id === 'studio' ? 8000 : 6000,
    });
    const aiUsage = isBillingEnabled() && quotaOwnerId
      ? consumeLicenseAiUsage(quotaOwnerId, quotaTier.monthlyAiQuota)
      : null;
    const publicResult = {
      structured: result.structured,
      raw: result.raw,
      usage: result.usage,
      ...(aiUsage ? { aiUsage } : {}),
    };
    saveAiReviewOnScan(entry.id, publicResult);
    return res.json(publicResult);
  } catch (err) {
    return res.status(500).json({ error: err.message || 'Detailed AI Review request failed.' });
  }
});

app.listen(PORT, () => {
  const provider = getBillingProvider();
  const mode =
    provider === 'none'
      ? 'Free Demo Mode (set POLAR_ACCESS_TOKEN or DODO_API_KEY to enable checkout)'
      : `Subscription Billing Active (${provider})`;
  const authMode = isClerkEnabled() ? 'Clerk Auth ON' : 'Auth Optional';
  console.log(`\n  ShipSweep running at http://localhost:${PORT} [${mode} · ${authMode}]\n`);
});
