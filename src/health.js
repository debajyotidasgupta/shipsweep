import { runPipeline } from './pipeline.js';
import { arePolarSubscriptionProductsConfigured, getBillingProvider, isBillingEnabled } from './billing.js';
import { isClerkEnabled } from './auth.js';
import { DEFAULT_OPENAI_MODEL, isServerAiEnabled } from './aiReview.js';
import { getStoreStats } from './store.js';

/**
 * Deep Component Health Monitor (zero AI token cost!).
 * Checks: Core static/esbuild engine, Temp persistence store, Polar API auth,
 * OpenAI API key + model availability, and GitHub API quota.
 * Cached for 30s to prevent upstream rate-limit abuse.
 */

let cachedResult = null;
let cachedAt = 0;
const CACHE_TTL_MS = 30_000;

async function timedCheck(fn) {
  const t0 = Date.now();
  try {
    const details = await fn();
    return { ok: true, latencyMs: Date.now() - t0, ...details };
  } catch (err) {
    return { ok: false, latencyMs: Date.now() - t0, error: err.message || 'Check failed' };
  }
}

async function checkEngine() {
  const { report, artifacts } = await runPipeline(
    [{ path: 'probe.js', content: '// noise\nconst x = eval(input);\nconsole.log(x);\n' }],
    { projectName: 'health-probe', stripComments: true, stripConsole: true, minify: true }
  );
  if (!report.findings.some((f) => f.ruleId === 'sec-rce-eval')) {
    throw new Error('SAST probe failed to detect synthetic eval()');
  }
  if (!artifacts.minifiedZipBuffer?.length) {
    throw new Error('Artifact ZIP export empty');
  }
  return {
    status: 'operational',
    minifiedBytes: report.sizeStats.minifiedBytes,
    findingsDetected: report.findings.length,
  };
}

async function checkPolar() {
  const provider = getBillingProvider();
  if (provider === 'none') {
    return { status: 'disabled', provider: 'none', note: 'Running in Free Demo Mode' };
  }
  if (provider !== 'polar') {
    return { status: 'configured', provider };
  }
  const env = process.env.POLAR_ENVIRONMENT || process.env.POLAR_SERVER || 'production';
  const baseUrl = env === 'sandbox' ? 'https://sandbox-api.polar.sh/v1' : 'https://api.polar.sh/v1';
  const hasProducts = arePolarSubscriptionProductsConfigured();
  const hasLicenseConfig = Boolean(
    process.env.POLAR_ORGANIZATION_ID &&
      process.env.POLAR_BENEFIT_ID_PRO &&
      process.env.POLAR_BENEFIT_ID_STUDIO
  );
  const hasWebhook = Boolean(process.env.POLAR_WEBHOOK_SECRET);

  // Uses checkouts:read scope (matches our least-privilege token!)
  const res = await fetch(`${baseUrl}/checkouts/?limit=1`, {
    headers: { Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}` },
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Polar API HTTP ${res.status}${body ? `: ${body.slice(0, 120)}` : ''}`);
  }
  if (!hasProducts) throw new Error('Missing one or more Polar subscription product IDs');

  // Check whether token has subscription management scopes (non-fatal probe)
  let subscriptionsScopeReady = false;
  try {
    const subRes = await fetch(`${baseUrl}/subscriptions/?limit=1`, {
      headers: { Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}` },
      signal: AbortSignal.timeout(4000),
    });
    subscriptionsScopeReady = subRes.ok;
  } catch {
    subscriptionsScopeReady = false;
  }

  return {
    status: 'operational',
    provider: 'polar',
    environment: env,
    productsConfigured: hasProducts,
    licenseKeysConfigured: hasLicenseConfig,
    subscriptionsScopeReady,
    webhookConfigured: hasWebhook,
  };
}

async function checkAiStage() {
  if (!isServerAiEnabled()) {
    return { status: 'disabled', note: 'Detailed AI Review unavailable' };
  }
  const res = await fetch(`https://api.openai.com/v1/models/${encodeURIComponent(DEFAULT_OPENAI_MODEL)}`, {
    headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY.trim()}` },
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) {
    throw new Error(`AI provider health probe failed (HTTP ${res.status})`);
  }
  return {
    status: 'operational',
  };
}

async function checkGitHub() {
  const headers = { 'User-Agent': 'ShipSweep-Health/0.1', Accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await fetch('https://api.github.com/rate_limit', {
    headers,
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) throw new Error(`GitHub API HTTP ${res.status}`);
  const data = await res.json();
  const core = data?.resources?.core || {};
  return {
    status: core.remaining === 0 ? 'rate_limited' : 'operational',
    remaining: core.remaining ?? null,
    limit: core.limit ?? null,
    authenticated: Boolean(process.env.GITHUB_TOKEN),
  };
}

export async function runDeepHealthCheck({ force = false } = {}) {
  const now = Date.now();
  if (!force && cachedResult && now - cachedAt < CACHE_TTL_MS) {
    return { ...cachedResult, cached: true };
  }

  const [engine, polar, ai, github] = await Promise.all([
    timedCheck(checkEngine),
    timedCheck(checkPolar),
    timedCheck(checkAiStage),
    timedCheck(checkGitHub),
  ]);

  const store = getStoreStats();
  const storage = {
    ok: store.diskWritable,
    status: store.diskWritable ? 'operational' : 'memory_only',
    ...store,
  };

  const mem = process.memoryUsage();
  const system = {
    uptimeSeconds: Math.round(process.uptime()),
    rssMb: Math.round(mem.rss / 1024 / 1024),
    heapUsedMb: Math.round(mem.heapUsed / 1024 / 1024),
    nodeVersion: process.version,
  };

  // Critical components determine overall HTTP 200 vs 503
  const criticalOk =
    engine.ok &&
    (!isBillingEnabled() || polar.ok) &&
    (!isServerAiEnabled() || ai.ok);

  const auth = {
    ok: true,
    status: isClerkEnabled() ? 'operational' : 'optional',
    enabled: isClerkEnabled(),
  };

  const payload = {
    ok: criticalOk,
    status: criticalOk ? 'operational' : 'degraded',
    service: 'ShipSweep',
    version: '0.1.0',
    checkedAt: new Date().toISOString(),
    cached: false,
    components: { engine, storage, auth, polar, ai, github },
    system,
  };

  cachedResult = payload;
  cachedAt = now;
  return payload;
}
