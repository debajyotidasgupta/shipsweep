import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import express from 'express';
import multer from 'multer';
import { extractFilesFromZip, runPipeline } from './pipeline.js';
import { runLiveUrlProbe } from './urlScanner.js';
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
  upgradeUserSubscription,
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
  refundLicenseAiUsage,
  resolveScanIdByCheckout,
  saveAiReviewOnScan,
  signReceiptToken,
  signSessionCookie,
  unlockScanEntry,
  updateScanMeta,
  verifyReceiptToken,
  verifySessionCookie,
} from './store.js';
import { analytics } from '@heycatch/sdk';
import { runDeepHealthCheck } from './health.js';
import {
  flushMetricsSync,
  formatMetricsCsv,
  getMetricsSummary,
  isBotRequest,
  recordEvent,
  recordPageView,
} from './metrics.js';

analytics.init({ projectKey: 'hck_pk_8ul7GkTV401HXFkgkzhUVAbvyfoKFHn6' });

function getGa4Id() {
  const raw = String(process.env.GA4_MEASUREMENT_ID || '').trim();
  return /^G-[A-Z0-9]{4,20}$/i.test(raw) ? raw : '';
}

function getCookieValue(req, name) {
  const raw = String(req?.headers?.cookie || '');
  const m = raw.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return m ? decodeURIComponent(m[1]) : '';
}

function safeTokenEqual(a, b) {
  if (!a || !b) return false;
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function getAdminCandidateKey(req) {
  const auth = String(req?.headers?.authorization || '');
  if (/^Bearer\s+/i.test(auth)) return auth.replace(/^Bearer\s+/i, '').trim();
  const hdr = String(req?.headers?.['x-admin-key'] || '').trim();
  if (hdr) return hdr;
  const qry = String(req?.query?.key || '').trim();
  if (qry) return qry;
  return getCookieValue(req, 'ss_admin_metrics').trim();
}

function isAdminMetricsAuthorized(req) {
  const expected = String(process.env.METRICS_ADMIN_KEY || '').trim();
  if (!expected) return false;
  return safeTokenEqual(getAdminCandidateKey(req), expected);
}

function injectGa4Snippet(html, ga4Id) {
  if (!ga4Id || !html.includes('</head>') || html.includes('googletagmanager.com/')) {
    return html;
  }
  const snippet = [
    `<!-- Google tag (gtag.js) -->`,
    `<script async src="https://www.googletagmanager.com/gtag/js?id=${ga4Id}"></script>`,
    `<script>`,
    `window.dataLayer = window.dataLayer || [];`,
    `function gtag(){dataLayer.push(arguments);}`,
    `gtag('js', new Date());`,
    `gtag('config', '${ga4Id}');`,
    `</script>`,
  ].join('\n');
  return html.replace('</head>', `${snippet}\n</head>`);
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);
const PORT = Number(process.env.PORT || 4177);
const MAX_ZIP_BYTES = 25 * 1024 * 1024;
const inFlightAiReviews = new Map();

// Disable Express fingerprint & attach strict baseline security headers
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://esm.sh https://www.googletagmanager.com https://www.redditstatic.com https://bzrcdn.openai.com https://static.ads-twitter.com https://analytics.twitter.com https://clerk.shipsweep.reveolabs.com https://*.clerk.accounts.dev https://*.clerk.com https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: https:; connect-src 'self' https://in.heycatch.ai https://www.googletagmanager.com https://www.google-analytics.com https://*.google-analytics.com https://*.analytics.google.com https://www.redditstatic.com https://alb.reddit.com https://events.reddit.com https://pixel-config.reddit.com https://conversions-config.reddit.com https://bzrcdn.openai.com https://bzr.openai.com https://analytics.twitter.com https://t.co https://static.ads-twitter.com https://clerk.shipsweep.reveolabs.com https://*.clerk.accounts.dev https://*.clerk.com https://api.polar.sh https://sandbox-api.polar.sh; frame-src 'self' https://clerk.shipsweep.reveolabs.com https://challenges.cloudflare.com; worker-src 'self' blob:;"
  );
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  if (req.path.startsWith('/api/') || req.path === '/dashboard' || req.path.startsWith('/admin/')) {
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  }
  next();
});

// Zero-dependency Brotli / Gzip HTTP response compression for text, HTML, CSS, JS, JSON, SVG, XML
const COMPRESSIBLE_RE = /^(?:text\/|application\/(?:javascript|json|xml|manifest\+json)|image\/svg\+xml)/i;
app.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'POST') return next();
  const ae = String(req.headers['accept-encoding'] || '');
  const enc = ae.includes('br') ? 'br' : ae.includes('gzip') ? 'gzip' : '';
  if (!enc) return next();

  const origSend = res.send.bind(res);
  res.send = (body) => {
    if (res.headersSent || res.getHeader('Content-Encoding')) return origSend(body);
    const ct = String(res.getHeader('Content-Type') || '');
    const buf = Buffer.isBuffer(body)
      ? body
      : typeof body === 'string'
        ? Buffer.from(body, 'utf8')
        : null;
    if (!buf || buf.length < 1024 || (ct && !COMPRESSIBLE_RE.test(ct))) {
      return origSend(body);
    }
    try {
      const compressed =
        enc === 'br'
          ? zlib.brotliCompressSync(buf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } })
          : zlib.gzipSync(buf, { level: 6 });
      res.setHeader('Content-Encoding', enc);
      res.setHeader('Vary', 'Accept-Encoding');
      res.removeHeader('Content-Length');
      return origSend(compressed);
    } catch {
      return origSend(body);
    }
  };
  next();
});

// Per-route bounded sliding-window IP rate limiter (separate buckets per route)
const rateBuckets = new Map();
const MAX_RATE_BUCKETS = 15_000;
function rateLimit(maxHits = 30, windowMs = 10 * 60 * 1000, bucketName = '') {
  return (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const routeKey = bucketName || `${req.method}:${req.route?.path || req.path}`;
    const key = `${routeKey}:${ip}`;
    const now = Date.now();
    if (rateBuckets.size > MAX_RATE_BUCKETS) {
      for (const [k, rec] of rateBuckets.entries()) {
        const fresh = rec.ts.filter((t) => now - t < rec.win);
        if (!fresh.length) rateBuckets.delete(k);
        else rateBuckets.set(k, { ts: fresh, win: rec.win });
      }
    }
    const existing = rateBuckets.get(key);
    const list = (existing ? existing.ts : []).filter((t) => now - t < windowMs);
    if (list.length >= maxHits) {
      return res.status(429).json({ error: 'Rate limit exceeded. Please wait a few minutes before retrying.' });
    }
    list.push(now);
    rateBuckets.set(key, { ts: list, win: windowMs });
    next();
  };
}

function getRequestSessionId(req) {
  const rawCookie = String(req.headers.cookie || '');
  const m = rawCookie.match(/(?:^|;\s*)ss_sid=([^;]+)/);
  if (!m) return null;
  return verifySessionCookie(decodeURIComponent(m[1]));
}

function ensureScanSession(req, res) {
  const existing = getRequestSessionId(req);
  if (existing) return existing;
  const sid = crypto.randomBytes(16).toString('hex');
  const signed = signSessionCookie(sid);
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.setHeader(
    'Set-Cookie',
    `ss_sid=${encodeURIComponent(signed)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400${isHttps ? '; Secure' : ''}`
  );
  return sid;
}

function canAccessScan(entry, user, reqSid) {
  if (!entry || entry.isSample) return true;
  if (entry.ownerUserId && user?.userId && entry.ownerUserId === user.userId) return true;
  if (entry.ownerSessionId && reqSid && entry.ownerSessionId === reqSid) return true;
  // Deny cross-account access when scan is explicitly owned by a different signed-in user
  if (entry.ownerUserId && user?.userId && entry.ownerUserId !== user.userId) return false;
  // Deny unauthenticated theft of another user's private signed-in scan
  if (entry.ownerUserId && !user?.userId) return false;
  // For anonymous browser sessions that presented a different ss_sid cookie, block access
  if (entry.ownerSessionId && reqSid && entry.ownerSessionId !== reqSid) return false;
  return true;
}

function getSafePublicOrigin(req) {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/$/, '');
  return `${req.protocol}://${req.get('host')}`;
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

  // Lock & redact 100% of Critical and High findings on Free Tier
  const safeFindings = findings.map((f) => {
    if (f.severity !== 'critical' && f.severity !== 'high') return f;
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
    proofPreviewCount: 0,
    lockedCritHighCount,
    critHighCount,
    requiresEnterprise: (rest.meta?.totalLoc || 0) > TIERS.scale.maxLoc,
    aiBudget: safeAiBudget,
  };
}

async function saveScanWithAccess(result, { isSample = false, user = null, sessionId = null, creditToken = '', licenseKey = '' } = {}) {
  const tier = determineTier(result.report.meta.totalLoc);
  let unlocked = isSample || !isBillingEnabled();
  let unlockedByAccount = false;
  let unlockedByLicense = false;
  let upgradeNeeded = false;
  let quotaOwnerId = null;
  let activePlanId = null;
  let activeTier = null;
  let redeemedCredit = false;
  let redeemedCheckoutId = null;

  // 1. Primary path: signed-in Clerk user with active Polar subscription (automatic!)
  if (!unlocked && user?.userId) {
    const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email });
    if (sub.active && sub.planId) {
      if (tierCoversLoc(sub.planId, result.report.meta.totalLoc)) {
        unlocked = true;
        unlockedByAccount = true;
        quotaOwnerId = `usr_${user.userId}`;
        activePlanId = sub.planId;
        activeTier = sub.tier;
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
        activeTier = lic.tier;
      } else {
        upgradeNeeded = true;
      }
    }
  }

  // 3. Fallback: signed one-use credit token if a user's scan expired across a restart mid-checkout
  if (!unlocked && creditToken) {
    const credit = verifyReceiptToken(creditToken);
    if (credit && credit.checkoutId && !isCheckoutAlreadyRedeemed(credit.checkoutId)) {
      const creditPlan = normalizePlanId(credit.tierId);
      if (tierCoversLoc(creditPlan, result.report.meta.totalLoc)) {
        unlocked = true;
        redeemedCredit = true;
        redeemedCheckoutId = credit.checkoutId;
        quotaOwnerId = `chk_${credit.checkoutId}`;
        activePlanId = creditPlan;
        activeTier = TIERS[creditPlan];
        markCheckoutRedeemed(credit.checkoutId);
      }
    }
  }

  const entry = createScanEntry(result, {
    isSample,
    tier,
    unlocked,
    ownerUserId: user?.userId || null,
    ownerSessionId: sessionId || null,
  });
  if (quotaOwnerId) {
    entry.licenseKeyId = quotaOwnerId;
    entry.licenseTierId = activePlanId;
    if (redeemedCheckoutId) entry.checkoutId = redeemedCheckoutId;
    updateScanMeta(entry);
  }
  return {
    id: entry.id,
    tier,
    unlockedTier: activeTier || tier,
    unlocked,
    unlockedByAccount,
    unlockedByLicense,
    licenseUpgradeNeeded: upgradeNeeded,
    redeemedCredit,
    receiptToken: null,
  };
}

// Raw body endpoints for Merchant of Record webhooks (must precede express.json)
app.post('/api/webhook/polar', express.raw({ type: 'application/json', limit: '1mb' }), async (req, res) => {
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

    const paidTier = normalizePlanId(evt.data?.metadata?.tier || 'pro');

    if (scanId && isPaidEvent) {
      const targetEntry = getScanEntry(scanId);
      if (targetEntry && !targetEntry.isSample && tierCoversLoc(paidTier, targetEntry.report?.meta?.totalLoc || 0)) {
        const unlockedEntry = unlockScanEntry(scanId, checkoutId);
        if (unlockedEntry) {
          unlockedEntry.licenseKeyId = extUserId ? `usr_${extUserId}` : `chk_${checkoutId || scanId}`;
          unlockedEntry.licenseTierId = paidTier;
          updateScanMeta(unlockedEntry);
        }
      }
    }

    if (isPaidEvent) {
      recordEvent(req, 'conversion');
    }

    if (type === 'subscription.active') {
      const subId = evt.data?.id || checkoutId || '';
      const publicBase = String(process.env.PUBLIC_URL || 'https://shipsweep.reveolabs.com').replace(/\/+$/, '');
      void sendOpenAiCapiEvent('subscription_created', {
        eventId: subId ? `oai_sub_${subId}` : undefined,
        actionSource: 'web',
        sourceUrl: `${publicBase}/dashboard`,
        dataType: 'plan_enrollment',
      });
    }

    if (isPaidEvent && extUserId) {
      await analytics.setIdentity(extUserId, { plan: paidTier });
      if (type === 'subscription.active') {
        await analytics.trackEvent('subscription_started', { plan: paidTier }, { userId: extUserId });
      }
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
    const isPaid = evt.type === 'payment.succeeded';
    if (scanId && isPaid) {
      unlockScanEntry(scanId, checkoutId);
    }
    if (isPaid) {
      const publicBase = String(process.env.PUBLIC_URL || 'https://shipsweep.reveolabs.com').replace(/\/+$/, '');
      void sendOpenAiCapiEvent('subscription_created', {
        eventId: checkoutId ? `oai_sub_${checkoutId}` : undefined,
        actionSource: 'web',
        sourceUrl: `${publicBase}/dashboard`,
        dataType: 'plan_enrollment',
      });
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
      const publicBase = String(process.env.PUBLIC_URL || 'https://shipsweep.reveolabs.com').replace(/\/+$/, '');
      void sendOpenAiCapiEvent('subscription_created', {
        eventId: checkoutId ? `oai_sub_${checkoutId}` : undefined,
        actionSource: 'web',
        sourceUrl: `${publicBase}/dashboard`,
        dataType: 'plan_enrollment',
      });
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

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const STATIC_CACHE_HEADERS = (res, filePath) => {
  if (/\.(?:png|jpg|jpeg|webp|svg|ico)$/i.test(filePath)) {
    res.setHeader('Cache-Control', 'public, max-age=604800, stale-while-revalidate=86400');
  } else {
    res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
  }
};

function sendCompressedPublicFile(fileName, contentType = 'text/html; charset=utf-8') {
  const fullPath = path.join(PUBLIC_DIR, fileName);
  const isHtml = contentType.startsWith('text/html');
  const trackPageView = isHtml && fileName !== '404.html' && fileName !== 'admin-metrics.html';
  return (req, res) => {
    try {
      let content = fs.readFileSync(fullPath, 'utf8');
      if (trackPageView) {
        const pv = recordPageView(req, req.path || '/');
        if (pv && pv.counted && pv.source) {
          const existingSrc = getCookieValue(req, 'ss_src').trim().toLowerCase();
          if (!existingSrc || (existingSrc === 'direct' && pv.source !== 'direct')) {
            const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
            res.append(
              'Set-Cookie',
              `ss_src=${encodeURIComponent(pv.source)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${isHttps ? '; Secure' : ''}`
            );
          }
        }
      }
      if (isHtml && fileName !== 'admin-metrics.html') {
        content = injectGa4Snippet(content, getGa4Id());
      }
      res.setHeader('Content-Type', contentType);
      res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
      return res.send(content);
    } catch {
      return res.status(404).send('Not found');
    }
  };
}

app.use(express.json({ limit: '2mb' }));

const HEYCATCH_PLATFORMS = {
  x: 'x',
  f: 'facebook',
  i: 'instagram',
  r: 'reddit',
  l: 'linkedin',
  t: 'tiktok',
  y: 'youtube',
  h: 'threads',
  p: 'pinterest',
};

app.get(/^\/([a-z0-9])$/, (req, res) => {
  const ch = req.params[0];
  const platform = HEYCATCH_PLATFORMS[ch];
  const srcVal = platform || ch;
  recordEvent(req, 'shortlink', srcVal);
  if (!isBotRequest(req)) {
    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
    res.append(
      'Set-Cookie',
      `ss_src=${encodeURIComponent(srcVal)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${isHttps ? '; Secure' : ''}`
    );
  }
  const destination = platform
    ? `/?utm_source=${platform}&utm_campaign=heycatch&utm_content=${ch}`
    : `/?utm_campaign=heycatch&utm_content=${ch}`;
  return res.redirect(302, destination);
});

// ── Private Founder Metrics Routes ───────────────────────────────────────────
app.get('/admin/metrics', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  const queryKey = String(req.query?.key || '').trim();
  const expected = String(process.env.METRICS_ADMIN_KEY || '').trim();

  if (queryKey && expected && safeTokenEqual(queryKey, expected)) {
    const isSecure = req.secure || req.headers['x-forwarded-proto'] === 'https';
    res.setHeader(
      'Set-Cookie',
      `ss_admin_metrics=${encodeURIComponent(expected)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${isSecure ? '; Secure' : ''}`
    );
    return res.redirect(302, '/admin/metrics');
  }

  if (!isAdminMetricsAuthorized(req)) {
    return res.status(401).type('text/html; charset=utf-8').send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Admin Metrics · Auth Required</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#f7f8fc;color:#0b0d21;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px}form{background:#fff;border:1px solid #e2e5f0;border-radius:16px;padding:28px;max-width:380px;width:100%;box-shadow:0 8px 28px rgba(11,13,33,.06)}h1{font-size:18px;margin:0 0 8px}p{font-size:13px;color:#4c5270;margin:0 0 16px}input{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cfd4e6;border-radius:9px;font-size:14px;margin-bottom:12px}button{width:100%;background:#0b0d21;color:#fff;border:0;border-radius:9px;padding:10px 14px;font-size:14px;font-weight:600;cursor:pointer}</style></head>
<body><form method="GET" action="/admin/metrics"><h1>Founder Metrics</h1><p>Enter your admin key to view daily traffic &amp; DAU.</p><input type="password" name="key" placeholder="METRICS_ADMIN_KEY" required autofocus /><button type="submit">Unlock Dashboard</button></form></body></html>`);
  }

  try {
    const html = fs.readFileSync(path.join(PUBLIC_DIR, 'admin-metrics.html'), 'utf8');
    return res.type('text/html; charset=utf-8').send(html);
  } catch {
    return res.status(404).send('Dashboard file not found');
  }
});

app.get('/api/admin/metrics', rateLimit(120, 10 * 60 * 1000, 'admin-metrics'), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  if (!isAdminMetricsAuthorized(req)) {
    return res.status(401).json({ error: 'Unauthorized.' });
  }
  const days = Math.max(1, Math.min(365, Math.floor(Number(req.query?.days) || 30)));
  return res.json(getMetricsSummary(days));
});

app.get('/api/admin/metrics.csv', rateLimit(60, 10 * 60 * 1000, 'admin-metrics-csv'), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  if (!isAdminMetricsAuthorized(req)) {
    return res.status(401).json({ error: 'Unauthorized.' });
  }
  const days = Math.max(1, Math.min(365, Math.floor(Number(req.query?.days) || 90)));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="shipsweep-daily-metrics.csv"');
  return res.send(formatMetricsCsv(days));
});

async function sendOpenAiCapiEvent(type = 'app_opened', opts = {}) {
  const apiKey = String(process.env.OPENAI_ADS_CAPI_KEY || '').trim();
  const pixelId = String(process.env.OPENAI_ADS_PIXEL_ID || 'Piux2ERPDaEKrnUAVcpBXA').trim();
  const actionSource = String(opts.actionSource || process.env.OPENAI_ADS_ACTION_SOURCE || 'mobile_app').trim();
  const dataType = String(opts.dataType || 'customer_action').trim();
  const sourceUrl = opts.sourceUrl ? String(opts.sourceUrl).trim() : '';
  if (!apiKey || !pixelId) return;
  const id = opts.eventId || crypto.randomUUID();
  const eventObj = {
    id,
    type,
    timestamp_ms: Date.now(),
    action_source: actionSource,
    data: { type: dataType },
  };
  if (sourceUrl) eventObj.source_url = sourceUrl;
  try {
    const resp = await fetch(`https://bzr.openai.com/v1/events?pid=${encodeURIComponent(pixelId)}`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        validate_only: false,
        events: [eventObj],
      }),
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) {
      console.warn(`OpenAI CAPI ${type} returned HTTP ${resp.status}`);
    }
  } catch (err) {
    console.warn(`OpenAI CAPI ${type} failed:`, err?.message || err);
  }
}

function trackAppOpenedIfNeeded(req, res, next) {
  try {
    const ua = String(req.headers['user-agent'] || '');
    const isBot = /bot|crawler|spider|headless|curl|wget|uptime|monitor/i.test(ua);
    const cookieHeader = String(req.headers.cookie || '');
    const alreadyTracked = /(?:^|;\s*)ss_oai_open=1(?:;|$)/.test(cookieHeader);
    if (!isBot && !alreadyTracked) {
      const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
      res.append('Set-Cookie', `ss_oai_open=1; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400${isHttps ? '; Secure' : ''}`);
      void sendOpenAiCapiEvent('app_opened');
    }
  } catch {}
  next();
}

attachClerkMiddleware(app);
app.get('/', trackAppOpenedIfNeeded, sendCompressedPublicFile('index.html'));
app.get('/dashboard', trackAppOpenedIfNeeded, sendCompressedPublicFile('dashboard.html'));
app.get('/affiliates', sendCompressedPublicFile('affiliates.html'));
app.get('/compare', sendCompressedPublicFile('compare.html'));
app.get('/checklist', sendCompressedPublicFile('checklist.html'));
app.get('/benchmarks', sendCompressedPublicFile('benchmarks.html'));
app.get('/security', sendCompressedPublicFile('security.html'));
app.get('/status', sendCompressedPublicFile('status.html'));
app.get('/api/benchmarks', (_req, res) => {
  const realPath = path.join(__dirname, '..', 'benchmarks', 'real-world-results.json');
  const ctrlPath = path.join(__dirname, '..', 'benchmarks', 'results.json');
  const realWorld = fs.existsSync(realPath) ? JSON.parse(fs.readFileSync(realPath, 'utf8')) : null;
  const controlled = fs.existsSync(ctrlPath) ? JSON.parse(fs.readFileSync(ctrlPath, 'utf8')) : null;
  if (!realWorld && !controlled) return res.status(404).json({ error: 'Benchmark artifacts not found.' });
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=300');
  return res.json({ realWorld, controlled });
});
app.get('/terms', sendCompressedPublicFile('terms.html'));
app.get('/privacy', sendCompressedPublicFile('privacy.html'));
app.get('/refunds', sendCompressedPublicFile('refunds.html'));
app.get('/llms.txt', sendCompressedPublicFile('llms.txt', 'text/plain; charset=utf-8'));
app.get('/llms-full.txt', sendCompressedPublicFile('llms-full.txt', 'text/plain; charset=utf-8'));
app.get('/sitemap.xml', sendCompressedPublicFile('sitemap.xml', 'application/xml; charset=utf-8'));
app.get('/robots.txt', sendCompressedPublicFile('robots.txt', 'text/plain; charset=utf-8'));
app.get('/styles.css', (_req, res) => {
  res.setHeader('Content-Type', 'text/css; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
  res.send(fs.readFileSync(path.join(PUBLIC_DIR, 'styles.css'), 'utf8'));
});
app.get('/editorial.css', (_req, res) => {
  res.setHeader('Content-Type', 'text/css; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
  res.send(fs.readFileSync(path.join(PUBLIC_DIR, 'editorial.css'), 'utf8'));
});
app.get('/app.js', (_req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
  res.send(fs.readFileSync(path.join(PUBLIC_DIR, 'app.js'), 'utf8'));
});
app.get('/dashboard.js', (_req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
  res.send(fs.readFileSync(path.join(PUBLIC_DIR, 'dashboard.js'), 'utf8'));
});
app.get('/heycatch.js', (_req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
  res.send(fs.readFileSync(path.join(PUBLIC_DIR, 'heycatch.js'), 'utf8'));
});
app.use(express.static(PUBLIC_DIR, { setHeaders: STATIC_CACHE_HEADERS }));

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
  const safeBranch = branch
    ? branch.split('/').map(encodeURIComponent).join('/')
    : '';
  const endpoint = safeBranch
    ? `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/zipball/${safeBranch}`
    : `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/zipball`;

  const headers = { 'User-Agent': 'ShipSweep/0.1', Accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;

  const res = await fetch(endpoint, { headers, redirect: 'follow', signal: AbortSignal.timeout(25_000) });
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
  // Strictly scoped to the signed-in user's own saved refCode (prevents cross-affiliate snooping / IDOR)
  const refCode = sanitizeRefCode(user.refCode);
  const baseUrl = getSafePublicOrigin(req);
  const stats = await getReferralStats(refCode, { skipCache: fresh });
  return res.json({
    refCode,
    savedRefCode: refCode,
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
    const baseUrl = getSafePublicOrigin(req);
    const stats = await getReferralStats(refCode, { skipCache: true });
    return res.json({
      ok: true,
      refCode,
      savedRefCode: refCode,
      referralUrl: `${baseUrl}/?ref=${refCode}`,
      stats,
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({ error: err.message || 'Unable to save referral code.' });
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
    const origin = getSafePublicOrigin(req);

    // Double-purchase guard & in-place prorated upgrade (prevents duplicate Polar subscriptions!)
    if (user?.userId) {
      const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email });
      if (sub.active) {
        if (planRank(sub.planId) >= planRank(plan)) {
          return res.json({ alreadyUnlocked: true, alreadySubscribed: true, tier: sub.tier });
        }
        // Upgrade existing Polar subscription in-place (prorated) instead of opening a 2nd concurrent subscription
        const upgraded = await upgradeUserSubscription({
          userId: user.userId,
          email: user.email,
          targetPlan: plan,
          interval,
        });
        if (upgraded?.active) {
          return res.json({ alreadyUnlocked: true, upgraded: true, tier: upgraded.tier });
        }
      }
    }

    let ref = sanitizeRefCode(req.body?.ref || req.headers['x-shipsweep-ref']);
    // Block self-referral fraud
    if (ref && user?.refCode && ref === sanitizeRefCode(user.refCode)) {
      ref = '';
    }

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
    recordEvent(req, 'checkout');
    void sendOpenAiCapiEvent('checkout_started', {
      eventId: session.sessionId ? `oai_chk_${session.sessionId}` : undefined,
      actionSource: 'web',
      sourceUrl: String(req.headers.referer || `${origin}/`),
      dataType: 'contents',
    });
    return res.json(session);
  } catch (err) {
    return res.status(500).json({ error: err.message || 'Failed to start subscription checkout.' });
  }
});

// ── Scan Creation & Session Restore Endpoints ────────────────────────────────
app.post('/api/scan/sample', rateLimit(60), async (req, res) => {
  try {
    const opts = { ...parseOptions(req.body), projectName: 'vibe-saas-demo' };
    const result = await runPipeline(SAMPLE_REPO_FILES, opts);
    const { id, tier, unlocked } = await saveScanWithAccess(result, { isSample: true });
    if (!req.body?.preload) {
      recordEvent(req, 'scan', 'sample');
    }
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
    const sid = ensureScanSession(req, res);
    const creditToken = req.headers['x-shipsweep-credit'] || req.body?.creditToken || '';
    const licenseKey = req.headers['x-shipsweep-license'] || req.body?.licenseKey || '';
    const saved = await saveScanWithAccess(result, { isSample: false, user, sessionId: sid, creditToken, licenseKey });
    recordEvent(req, 'scan', 'zip');
    res.json({
      scanId: saved.id,
      tier: saved.tier,
      unlockedTier: saved.unlockedTier,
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

app.post('/api/scan/url', rateLimit(15), async (req, res) => {
  try {
    const targetUrl = String(req.body?.url || '').trim();
    if (!targetUrl) {
      return res.status(400).json({ error: 'Enter a live staging or production URL (e.g. https://myapp.vercel.app).' });
    }
    const result = await runLiveUrlProbe(targetUrl);
    const user = await resolveRequestUser(req);
    const sid = ensureScanSession(req, res);
    const creditToken = req.headers['x-shipsweep-credit'] || req.body?.creditToken || '';
    const licenseKey = req.headers['x-shipsweep-license'] || req.body?.licenseKey || '';
    const saved = await saveScanWithAccess(result, { isSample: false, user, sessionId: sid, creditToken, licenseKey });
    recordEvent(req, 'scan', 'url');
    return res.json({
      scanId: saved.id,
      tier: saved.tier,
      unlockedTier: saved.unlockedTier,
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
    return res.status(400).json({ error: err.message || 'Live URL security probe failed.' });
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
    const sid = ensureScanSession(req, res);
    const creditToken = req.headers['x-shipsweep-credit'] || req.body?.creditToken || '';
    const licenseKey = req.headers['x-shipsweep-license'] || req.body?.licenseKey || '';
    const saved = await saveScanWithAccess(result, { isSample: false, user, sessionId: sid, creditToken, licenseKey });
    recordEvent(req, 'scan', 'github');
    res.json({
      scanId: saved.id,
      tier: saved.tier,
      unlockedTier: saved.unlockedTier,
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

// Restore an existing scan session (enforces scan ownership!)
app.get('/api/scan/:id', rateLimit(120), async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found.' });
  const user = await resolveRequestUser(req);
  if (!canAccessScan(entry, user, getRequestSessionId(req))) {
    return res.status(403).json({ error: 'You do not have access to this scan.' });
  }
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
  unlockedEntry.ownerUserId = user.userId;
  unlockedEntry.licenseKeyId = `usr_${user.userId}`;
  unlockedEntry.licenseTierId = sub.planId;
  updateScanMeta(unlockedEntry);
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
  updateScanMeta(unlockedEntry);
  return res.json({
    unlocked: true,
    scanId: unlockedEntry.id,
    tier: lic.tier,
    aiUsage: getLicenseAiUsage(lic.keyId, lic.tier.monthlyAiQuota),
    report: sanitizeReportForClient(unlockedEntry.report, { unlocked: true, isSample: false }),
  });
});

// ── Checkout, Payment Verification & Artifact Downloads ──────────────────────
app.post('/api/scan/:id/checkout', rateLimit(20), async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found. Please re-run the scan first.' });
  if (entry.isSample) return res.status(400).json({ error: 'Sample scans are already unlocked for preview.' });
  if (entry.unlocked) return res.json({ alreadyUnlocked: true });
  const totalLoc = entry.report?.meta?.totalLoc || 0;
  if (totalLoc > TIERS.scale.maxLoc) {
    return res.status(400).json({
      error: `This repository (${totalLoc.toLocaleString()} source LOC) exceeds Scale's ${TIERS.scale.maxLoc.toLocaleString()} LOC cap. Contact support@reveolabs.com for an Enterprise quota.`,
    });
  }
  try {
    const user = await resolveRequestUser(req);
    if (!canAccessScan(entry, user, getRequestSessionId(req))) {
      return res.status(403).json({ error: 'You do not have access to this scan.' });
    }
    const origin = getSafePublicOrigin(req);
    const requestedPlan = req.body?.plan ? normalizePlanId(req.body.plan) : entry.tier.id;
    // Enforce minimum plan covering the repo's LOC (closes tier/LOC paywall bypass!)
    const plan = planRank(requestedPlan) >= planRank(entry.tier.id) ? requestedPlan : entry.tier.id;
    const interval = normalizeInterval(req.body?.interval || 'annual');

    if (user?.userId) {
      const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email });
      if (sub.active) {
        if (tierCoversLoc(sub.planId, totalLoc) && planRank(sub.planId) >= planRank(plan)) {
          const unlockedEntry = unlockScanEntry(entry.id, `acct_${user.userId}`);
          unlockedEntry.ownerUserId = user.userId;
          unlockedEntry.licenseKeyId = `usr_${user.userId}`;
          unlockedEntry.licenseTierId = sub.planId;
          updateScanMeta(unlockedEntry);
          return res.json({ alreadyUnlocked: true, alreadySubscribed: true, tier: sub.tier });
        }
        // In-place prorated upgrade of existing Polar subscription (zero double-billing!)
        const upgraded = await upgradeUserSubscription({
          userId: user.userId,
          email: user.email,
          targetPlan: plan,
          interval,
        });
        if (upgraded?.active && tierCoversLoc(upgraded.planId, totalLoc)) {
          const unlockedEntry = unlockScanEntry(entry.id, `acct_${user.userId}`);
          unlockedEntry.ownerUserId = user.userId;
          unlockedEntry.licenseKeyId = `usr_${user.userId}`;
          unlockedEntry.licenseTierId = upgraded.planId;
          updateScanMeta(unlockedEntry);
          return res.json({ alreadyUnlocked: true, upgraded: true, tier: upgraded.tier });
        }
      }
    }

    let ref = sanitizeRefCode(req.body?.ref || req.headers['x-shipsweep-ref']);
    if (ref && user?.refCode && ref === sanitizeRefCode(user.refCode)) {
      ref = '';
    }
    const session = await createCheckoutSession({
      scanId: req.params.id,
      projectName: entry.report.meta.projectName,
      totalLoc,
      plan,
      interval,
      customerId: user?.userId || '',
      customerEmail: user?.email || '',
      ref,
      origin,
    });
    if (session.sessionId) attachCheckoutId(req.params.id, session.sessionId);
    recordEvent(req, 'checkout');
    void sendOpenAiCapiEvent('checkout_started', {
      eventId: session.sessionId ? `oai_chk_${session.sessionId}` : undefined,
      actionSource: 'web',
      sourceUrl: String(req.headers.referer || `${origin}/`),
      dataType: 'contents',
    });
    res.json(session);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to start checkout.' });
  }
});

app.post('/api/scan/:id/verify', rateLimit(40), async (req, res) => {
  const scanId = req.params.id;
  const sessionId = typeof req.body?.sessionId === 'string' ? req.body.sessionId.trim() : '';
  const entry = getScanEntry(scanId);
  const user = await resolveRequestUser(req);

  // Never allow verifying or minting receipt tokens from sample scans (closes P0 receipt-minting bypass!)
  if (entry && entry.isSample) {
    return res.status(400).json({ unlocked: false, error: 'Sample scans cannot be verified for paid receipts.' });
  }

  if (user?.userId) clearUserSubscriptionCache(user.userId);

  // Fast path: already unlocked via webhook or account (never mint reusable credit from caller sessionId)
  if (entry && entry.unlocked) {
    if (!canAccessScan(entry, user, getRequestSessionId(req))) {
      return res.status(403).json({ unlocked: false, error: 'You do not have access to this scan.' });
    }
    const receiptToken = entry.checkoutId
      ? signReceiptToken({
          scanId: entry.id,
          checkoutId: entry.checkoutId,
          tierId: entry.licenseTierId || entry.tier?.id || 'pro',
        })
      : null;
    return res.json({
      unlocked: true,
      scanId: entry.id,
      report: sanitizeReportForClient(entry.report, { unlocked: true, isSample: false }),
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
  const paidPlan = normalizePlanId(check.tierId || 'pro');

  // Payment IS confirmed! Enforce that paid tier covers this scan's LOC before unlocking.
  if (entry) {
    const totalLoc = entry.report?.meta?.totalLoc || 0;
    if (!tierCoversLoc(paidPlan, totalLoc)) {
      return res.status(403).json({
        unlocked: false,
        upgradeRequired: true,
        error: `This repository (${totalLoc.toLocaleString()} LOC) exceeds the purchased ${TIERS[paidPlan].name} plan cap.`,
      });
    }
    const unlockedEntry = unlockScanEntry(scanId, check.checkoutId || sessionId);
    unlockedEntry.ownerUserId = user?.userId || check.userId || unlockedEntry.ownerUserId;
    unlockedEntry.licenseKeyId = user?.userId ? `usr_${user.userId}` : `chk_${check.checkoutId || sessionId}`;
    unlockedEntry.licenseTierId = paidPlan;
    updateScanMeta(unlockedEntry);
    const receiptToken = signReceiptToken({
      scanId: unlockedEntry.id,
      checkoutId: check.checkoutId || sessionId,
      tierId: paidPlan,
    });
    return res.json({
      unlocked: true,
      scanId: unlockedEntry.id,
      report: sanitizeReportForClient(unlockedEntry.report, { unlocked: true, isSample: false }),
      tier: TIERS[paidPlan],
      aiReview: unlockedEntry.aiReview || null,
      receiptToken,
      portalUrl: getPolarPortalUrl(),
    });
  }

  // Recovery path: payment succeeded, but scan expired during checkout
  const creditToken = signReceiptToken({
    scanId,
    checkoutId: check.checkoutId || sessionId,
    tierId: paidPlan,
  });
  return res.json({
    unlocked: true,
    needsReupload: true,
    creditToken,
    tierId: paidPlan,
    portalUrl: getPolarPortalUrl(),
    message: 'Subscription verified! Re-upload your repository to unlock immediately.',
  });
});

app.get('/api/scan/:id/download/:artifact', rateLimit(60), async (req, res) => {
  const entry = getScanEntry(req.params.id);
  if (!entry) return res.status(404).json({ error: 'Scan expired or not found. Please run a new scan.' });

  const user = await resolveRequestUser(req);
  if (!canAccessScan(entry, user, getRequestSessionId(req))) {
    return res.status(403).json({ error: 'You do not have access to download artifacts from this scan.' });
  }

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

  const user = await resolveRequestUser(req);
  if (!canAccessScan(entry, user, getRequestSessionId(req))) {
    return res.status(403).json({ error: 'You do not have access to this scan.' });
  }

  let quotaOwnerId = entry.licenseKeyId || entry.checkoutId || null;
  let quotaTier = TIERS[normalizePlanId(entry.licenseTierId || entry.tier?.id || 'pro')];

  // 1. Check signed-in user subscription on the fly for non-sample scans
  if (isBillingEnabled() && !entry.isSample && user?.userId) {
    const sub = await getUserSubscriptionState({ userId: user.userId, email: user.email });
    if (sub.active && tierCoversLoc(sub.planId, entry.report?.meta?.totalLoc || 0)) {
      if (!entry.unlocked) unlockScanEntry(entry.id, `acct_${user.userId}`);
      entry.ownerUserId = user.userId;
      entry.licenseKeyId = `usr_${user.userId}`;
      entry.licenseTierId = sub.planId;
      updateScanMeta(entry);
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
      updateScanMeta(entry);
      quotaOwnerId = lic.keyId;
      quotaTier = lic.tier;
    }
  }

  // Strict paywall: NO free BYO API key bypass on locked scans or sample scans
  if (isBillingEnabled() && (entry.isSample || !entry.unlocked || !quotaOwnerId)) {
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

  // Deduplicate concurrent in-flight AI reviews for the same scanId (closes TOCTOU race!)
  if (inFlightAiReviews.has(entry.id)) {
    try {
      const shared = await inFlightAiReviews.get(entry.id);
      return res.json({ ...shared, cached: true });
    } catch (err) {
      return res.status(500).json({ error: err.message || 'Detailed AI Review request failed.' });
    }
  }

  const promptPack = entry.report.aiBudget.promptPack;
  if (!entry.report.aiBudget.targetsCount) {
    return res.json({
      structured: { summary: 'No critical or high-severity findings required a Detailed AI Review.', findings: [] },
      raw: '',
      usage: null,
    });
  }

  // Synchronously reserve 1 quota unit before awaiting OpenAI; refund automatically on upstream error
  let aiUsage = null;
  if (isBillingEnabled() && quotaOwnerId) {
    const reserved = consumeLicenseAiUsage(quotaOwnerId, quotaTier.monthlyAiQuota);
    if (!reserved.allowed) {
      return res.status(429).json({
        error: `Monthly Detailed AI Review quota reached (${reserved.used}/${reserved.limit} reviews this month). Need more? Contact support@reveolabs.com.`,
        aiUsage: reserved,
      });
    }
    aiUsage = reserved;
  }

  const runPromise = (async () => {
    const result = await runStructuredAiReview({
      promptPack,
      maxOutputTokens: quotaTier.id === 'scale' ? 10000 : quotaTier.id === 'studio' ? 8000 : 6000,
    });
    const publicResult = {
      structured: result.structured,
      raw: result.raw,
      usage: result.usage,
      ...(aiUsage ? { aiUsage } : {}),
    };
    saveAiReviewOnScan(entry.id, publicResult);
    return publicResult;
  })();

  inFlightAiReviews.set(entry.id, runPromise);
  try {
    const publicResult = await runPromise;
    recordEvent(req, 'ai_review');
    return res.json(publicResult);
  } catch (err) {
    if (isBillingEnabled() && quotaOwnerId) {
      refundLicenseAiUsage(quotaOwnerId, quotaTier.monthlyAiQuota);
    }
    return res.status(500).json({ error: err.message || 'Detailed AI Review request failed.' });
  } finally {
    inFlightAiReviews.delete(entry.id);
  }
});

// Branded 404 fallback (clean JSON for /api/*, Swiss monochrome 404.html for browser routes)
app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API endpoint not found.' });
  }
  res.status(404).setHeader('Content-Type', 'text/html; charset=utf-8');
  try {
    return res.send(fs.readFileSync(path.join(PUBLIC_DIR, '404.html'), 'utf8'));
  } catch {
    return res.send('404 Not Found');
  }
});

// Express JSON error handler (converts Multer LIMIT_FILE_SIZE into clean HTTP 413 JSON instead of HTML 500)
app.use((err, _req, res, _next) => {
  if (err && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'ZIP archive exceeds the 25 MB upload limit. Remove node_modules or build artifacts and retry.' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request payload too large.' });
  }
  return res.status(500).json({ error: err?.message || 'Internal server error.' });
});

const server = app.listen(PORT, () => {
  const provider = getBillingProvider();
  const mode =
    provider === 'none'
      ? 'Free Demo Mode (set POLAR_ACCESS_TOKEN or DODO_API_KEY to enable checkout)'
      : `Subscription Billing Active (${provider})`;
  const authMode = isClerkEnabled() ? 'Clerk Auth ON' : 'Auth Optional';
  console.log(`\n  ShipSweep running at http://localhost:${PORT} [${mode} · ${authMode}]\n`);
});

for (const sig of ['SIGTERM', 'SIGINT']) {
  process.once(sig, () => {
    flushMetricsSync();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  });
}
