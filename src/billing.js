import crypto from 'node:crypto';

/**
 * Multi-provider Merchant of Record subscription, customer state & license key module
 * (zero external SDK dependencies).
 * Primary provider: Polar (polar.sh), auto-activated when POLAR_ACCESS_TOKEN is set.
 * Runs automatically in Free Demo Mode when no provider credentials are configured.
 */

export const TIERS = {
  starter: {
    id: 'starter',
    name: 'Starter Triage',
    maxLoc: Infinity,
    monthlyPriceCents: 0,
    annualPriceCents: 0,
    monthlyLabel: '$0',
    annualLabel: '$0',
    annualMonthlyLabel: '$0',
    annualSavingsPct: 0,
    monthlyAiQuota: 0,
    label: '$0',
  },
  pro: {
    id: 'pro',
    name: 'Pro',
    maxLoc: 10_000,
    monthlyPriceCents: 1500, // $15/mo
    annualPriceCents: 13900, // $139/yr ($11.58/mo, 22% off)
    monthlyLabel: '$15',
    annualLabel: '$139',
    annualMonthlyLabel: '$11.58',
    annualSavingsPct: 22,
    monthlyAiQuota: 25,
    label: '$11.58/mo',
  },
  studio: {
    id: 'studio',
    name: 'Studio',
    maxLoc: 75_000,
    monthlyPriceCents: 3500, // $35/mo
    annualPriceCents: 32900, // $329/yr ($27.42/mo, 22% off)
    monthlyLabel: '$35',
    annualLabel: '$329',
    annualMonthlyLabel: '$27.42',
    annualSavingsPct: 22,
    monthlyAiQuota: 150,
    label: '$27.42/mo',
  },
  scale: {
    id: 'scale',
    name: 'Scale',
    maxLoc: 250_000,
    monthlyPriceCents: 9900, // $99/mo
    annualPriceCents: 92900, // $929/yr ($77.42/mo, 22% off)
    monthlyLabel: '$99',
    annualLabel: '$929',
    annualMonthlyLabel: '$77.42',
    annualSavingsPct: 22,
    monthlyAiQuota: 500,
    label: '$77.42/mo',
  },
};

export function planRank(planId) {
  const p = normalizePlanId(planId);
  if (p === 'scale') return 3;
  if (p === 'studio') return 2;
  return 1;
}

export function sanitizeRefCode(raw) {
  const clean = String(raw || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 40);
  return clean || '';
}

export function normalizePlanId(plan) {
  const p = String(plan || '').toLowerCase().trim();
  if (p === 'scale' || p === 'enterprise') return 'scale';
  if (p === 'studio' || p === 'agency') return 'studio';
  return 'pro';
}

export function normalizeInterval(interval) {
  const i = String(interval || '').toLowerCase().trim();
  return i === 'monthly' || i === 'month' ? 'monthly' : 'annual';
}

export function getBillingProvider() {
  if (process.env.POLAR_ACCESS_TOKEN) return 'polar';
  if (process.env.DODO_API_KEY) return 'dodo';
  if (process.env.STRIPE_SECRET_KEY) return 'stripe';
  return 'none';
}

export function isBillingEnabled() {
  return getBillingProvider() !== 'none';
}

export function getPolarPortalUrl() {
  return process.env.POLAR_PORTAL_URL || 'https://polar.sh/reveo-labs/portal';
}

export function determineTier(totalLoc) {
  if (totalLoc <= TIERS.pro.maxLoc) return TIERS.pro;
  if (totalLoc <= TIERS.studio.maxLoc) return TIERS.studio;
  return TIERS.scale;
}

export function tierCoversLoc(planId, totalLoc) {
  const normalized = normalizePlanId(planId);
  if (normalized === 'scale') return totalLoc <= TIERS.scale.maxLoc;
  if (normalized === 'studio') return totalLoc <= TIERS.studio.maxLoc;
  return totalLoc <= TIERS.pro.maxLoc;
}

export function getPolarBaseUrl() {
  if (process.env.POLAR_API_BASE_URL) {
    return process.env.POLAR_API_BASE_URL.replace(/\/$/, '');
  }
  const env = process.env.POLAR_ENVIRONMENT || process.env.POLAR_SERVER || 'production';
  return env === 'sandbox'
    ? 'https://sandbox-api.polar.sh/v1'
    : 'https://api.polar.sh/v1';
}

function getDodoBaseUrl() {
  return process.env.DODO_MODE === 'test'
    ? 'https://test.dodopayments.com'
    : 'https://live.dodopayments.com';
}

export function resolvePolarProductId(planId, interval = 'annual') {
  const plan = normalizePlanId(planId);
  const period = normalizeInterval(interval);
  if (plan === 'scale') {
    return period === 'monthly'
      ? process.env.POLAR_PRODUCT_ID_SCALE_MONTHLY
      : process.env.POLAR_PRODUCT_ID_SCALE_ANNUAL || process.env.POLAR_PRODUCT_ID_SCALE_MONTHLY;
  }
  if (plan === 'studio') {
    return period === 'monthly'
      ? process.env.POLAR_PRODUCT_ID_STUDIO_MONTHLY || process.env.POLAR_PRODUCT_ID_AGENCY
      : process.env.POLAR_PRODUCT_ID_STUDIO_ANNUAL || process.env.POLAR_PRODUCT_ID_STUDIO_MONTHLY || process.env.POLAR_PRODUCT_ID_AGENCY;
  }
  return period === 'monthly'
    ? process.env.POLAR_PRODUCT_ID_PRO_MONTHLY || process.env.POLAR_PRODUCT_ID_INDIE
    : process.env.POLAR_PRODUCT_ID_PRO_ANNUAL || process.env.POLAR_PRODUCT_ID_PRO_MONTHLY || process.env.POLAR_PRODUCT_ID_INDIE;
}

export function arePolarSubscriptionProductsConfigured() {
  return Boolean(
    process.env.POLAR_PRODUCT_ID_PRO_MONTHLY &&
      process.env.POLAR_PRODUCT_ID_PRO_ANNUAL &&
      process.env.POLAR_PRODUCT_ID_STUDIO_MONTHLY &&
      process.env.POLAR_PRODUCT_ID_STUDIO_ANNUAL &&
      process.env.POLAR_PRODUCT_ID_SCALE_MONTHLY &&
      process.env.POLAR_PRODUCT_ID_SCALE_ANNUAL
  );
}

function mapPolarProductToPlan(productId, recurringInterval = '', amount = 0) {
  if (
    productId &&
    (productId === process.env.POLAR_PRODUCT_ID_SCALE_ANNUAL ||
      productId === process.env.POLAR_PRODUCT_ID_SCALE_MONTHLY)
  ) {
    return {
      planId: 'scale',
      interval: productId === process.env.POLAR_PRODUCT_ID_SCALE_MONTHLY ? 'monthly' : 'annual',
    };
  }
  if (
    productId &&
    (productId === process.env.POLAR_PRODUCT_ID_STUDIO_ANNUAL ||
      productId === process.env.POLAR_PRODUCT_ID_STUDIO_MONTHLY)
  ) {
    return {
      planId: 'studio',
      interval: productId === process.env.POLAR_PRODUCT_ID_STUDIO_MONTHLY ? 'monthly' : 'annual',
    };
  }
  if (
    productId &&
    (productId === process.env.POLAR_PRODUCT_ID_PRO_ANNUAL ||
      productId === process.env.POLAR_PRODUCT_ID_PRO_MONTHLY)
  ) {
    return {
      planId: 'pro',
      interval: productId === process.env.POLAR_PRODUCT_ID_PRO_MONTHLY ? 'monthly' : 'annual',
    };
  }
  // Strict product-ID matching when ANY ShipSweep product ID env var is set
  const anyProductConfigured = Boolean(
    process.env.POLAR_PRODUCT_ID_PRO_MONTHLY ||
      process.env.POLAR_PRODUCT_ID_PRO_ANNUAL ||
      process.env.POLAR_PRODUCT_ID_STUDIO_MONTHLY ||
      process.env.POLAR_PRODUCT_ID_STUDIO_ANNUAL ||
      process.env.POLAR_PRODUCT_ID_SCALE_MONTHLY ||
      process.env.POLAR_PRODUCT_ID_SCALE_ANNUAL
  );
  if (anyProductConfigured) return null;

  const interval = recurringInterval === 'month' ? 'monthly' : 'annual';
  const planId = amount >= 8000 ? 'scale' : amount >= 3000 ? 'studio' : 'pro';
  return { planId, interval };
}

export async function createCheckoutSession({
  scanId = '',
  projectName = '',
  totalLoc = 0,
  plan = '',
  interval = 'annual',
  customerId = '',
  customerEmail = '',
  ref = '',
  origin = '',
}) {
  const provider = getBillingProvider();
  if (provider === 'none') {
    throw new Error('Billing is not configured on this server (running in Free Demo Mode).');
  }

  const tier = plan ? TIERS[normalizePlanId(plan)] : determineTier(totalLoc);
  const billingInterval = normalizeInterval(interval);
  const baseUrl = (process.env.PUBLIC_URL || origin || 'https://shipsweep.reveolabs.com').replace(/\/$/, '');

  const successUrl = scanId
    ? `${baseUrl}/?unlocked=${encodeURIComponent(scanId)}&plan=${encodeURIComponent(tier.id)}&interval=${encodeURIComponent(billingInterval)}&session_id={CHECKOUT_ID}#studio`
    : `${baseUrl}/?subscribed=1&plan=${encodeURIComponent(tier.id)}&interval=${encodeURIComponent(billingInterval)}&session_id={CHECKOUT_ID}#studio`;

  const returnUrl = scanId
    ? `${baseUrl}/?checkout=cancelled&scan=${encodeURIComponent(scanId)}#studio`
    : `${baseUrl}/?checkout=cancelled#pricing`;

  if (provider === 'polar') {
    const productId = resolvePolarProductId(tier.id, billingInterval);
    if (!productId) {
      throw new Error(`Missing Polar product ID for ${tier.id} (${billingInterval}).`);
    }

    const cleanRef = sanitizeRefCode(ref);
    const metadata = {
      tier: tier.id,
      interval: billingInterval,
      ...(scanId ? { scanId } : {}),
      ...(customerId ? { userId: customerId } : {}),
      ...(cleanRef ? { ref: cleanRef } : {}),
      ...(projectName ? { projectName: String(projectName).slice(0, 100) } : {}),
    };

    const payload = {
      products: [productId],
      success_url: successUrl,
      return_url: returnUrl,
      metadata,
      ...(customerId ? { external_customer_id: customerId } : {}),
      ...(customerEmail ? { customer_email: customerEmail } : {}),
    };

    const res = await fetch(`${getPolarBaseUrl()}/checkouts/`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.detail || data?.error || 'Unable to create Polar checkout session.');
    }
    return { url: data.url, sessionId: data.id, provider: 'polar', tier, interval: billingInterval };
  }

  if (provider === 'dodo') {
    const productId =
      tier.id === 'studio' ? process.env.DODO_PRODUCT_ID_AGENCY : process.env.DODO_PRODUCT_ID_INDIE;
    if (!productId) {
      throw new Error(`Missing Dodo product ID for ${tier.id} tier.`);
    }

    const res = await fetch(`${getDodoBaseUrl()}/checkouts`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.DODO_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        product_cart: [{ product_id: productId, quantity: 1 }],
        return_url: scanId ? `${baseUrl}/?unlocked=${encodeURIComponent(scanId)}#studio` : `${baseUrl}/?subscribed=1#studio`,
        metadata: { ...(scanId ? { scanId } : {}), tier: tier.id, interval: billingInterval },
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.message || data?.error || 'Unable to create Dodo Payments checkout.');
    }
    return { url: data.checkout_url || data.url, sessionId: data.session_id || data.id, provider: 'dodo', tier, interval: billingInterval };
  }

  // Fallback: Stripe Checkout (subscription mode)
  const unitAmount = billingInterval === 'monthly' ? tier.monthlyPriceCents : tier.annualPriceCents;
  const params = new URLSearchParams({
    mode: 'subscription',
    'line_items[0][price_data][currency]': 'usd',
    'line_items[0][price_data][unit_amount]': String(unitAmount),
    'line_items[0][price_data][recurring][interval]': billingInterval === 'monthly' ? 'month' : 'year',
    'line_items[0][price_data][product_data][name]': `ShipSweep ${tier.name} (${billingInterval})`,
    'line_items[0][quantity]': '1',
    'metadata[tier]': tier.id,
    'metadata[interval]': billingInterval,
    ...(scanId ? { 'metadata[scanId]': scanId } : {}),
    ...(customerEmail ? { customer_email: customerEmail } : {}),
    success_url: scanId
      ? `${baseUrl}/?unlocked=${encodeURIComponent(scanId)}&session_id={CHECKOUT_SESSION_ID}#studio`
      : `${baseUrl}/?subscribed=1&session_id={CHECKOUT_SESSION_ID}#studio`,
    cancel_url: returnUrl,
  });

  const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.STRIPE_SECRET_KEY}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error?.message || 'Unable to create Stripe checkout session.');
  }
  return { url: data.url, sessionId: data.id, provider: 'stripe', tier, interval: billingInterval };
}

export async function verifyCheckoutSession(sessionId, expectedScanId) {
  const provider = getBillingProvider();
  if (provider === 'none') {
    return { paid: true, status: 'demo', scanId: expectedScanId, tierId: 'pro', checkoutId: sessionId || 'demo' };
  }
  if (!sessionId || typeof sessionId !== 'string') {
    return { paid: false, status: 'missing_session' };
  }

  if (provider === 'polar') {
    const res = await fetch(`${getPolarBaseUrl()}/checkouts/${encodeURIComponent(sessionId)}`, {
      headers: { Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}` },
    });
    if (!res.ok) return { paid: false, status: `http_${res.status}` };
    const checkout = await res.json();
    const okStatus = checkout.status === 'succeeded' || checkout.status === 'confirmed';
    const metaScanId = checkout.metadata?.scanId || null;
    const scanMatches = !expectedScanId || metaScanId === expectedScanId;
    return {
      paid: Boolean(okStatus && scanMatches),
      status: checkout.status || 'unknown',
      scanId: metaScanId,
      userId: checkout.external_customer_id || checkout.metadata?.userId || null,
      tierId: normalizePlanId(checkout.metadata?.tier || 'pro'),
      interval: normalizeInterval(checkout.metadata?.interval || 'annual'),
      checkoutId: checkout.id || sessionId,
    };
  }

  if (provider === 'stripe') {
    if (!/^cs_[a-zA-Z0-9_]+$/.test(sessionId)) return { paid: false, status: 'invalid_id' };
    const res = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`, {
      headers: { Authorization: `Bearer ${process.env.STRIPE_SECRET_KEY}` },
    });
    if (!res.ok) return { paid: false, status: `http_${res.status}` };
    const session = await res.json();
    const metaScanId = session.metadata?.scanId || null;
    const scanMatches = !expectedScanId || metaScanId === expectedScanId;
    return {
      paid: Boolean(session.payment_status === 'paid' && scanMatches),
      status: session.payment_status || 'unknown',
      scanId: metaScanId,
      tierId: normalizePlanId(session.metadata?.tier || 'pro'),
      checkoutId: session.id || sessionId,
    };
  }

  return { paid: false, status: 'unsupported_provider' };
}

// ── Polar Customer State, In-App Cancel/Resume & Portal Sessions ─────────────
const SUB_CACHE_TTL_MS = 30_000;
const subStateCache = new Map();

export function clearUserSubscriptionCache(userId) {
  if (userId) subStateCache.delete(String(userId));
  else subStateCache.clear();
}

export async function getUserSubscriptionState({ userId, email = '', skipCache = false } = {}) {
  const portalUrl = getPolarPortalUrl();
  if (!userId) return { active: false, planId: null, tier: TIERS.starter, subscription: null, portalUrl };
  if (getBillingProvider() !== 'polar') {
    return { active: false, planId: null, tier: TIERS.starter, subscription: null, portalUrl };
  }

  if (!skipCache) {
    const cached = subStateCache.get(userId);
    if (cached && Date.now() < cached.expiresAt) {
      return cached.state;
    }
  }

  const headers = { Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}` };
  const base = getPolarBaseUrl();

  try {
    let customerState = null;

    // 1. Primary lookup by Clerk userId (external_customer_id)
    const stateRes = await fetch(`${base}/customers/external/${encodeURIComponent(userId)}/state`, {
      headers,
      signal: AbortSignal.timeout(7000),
    });

    if (stateRes.ok) {
      customerState = await stateRes.json();
    } else if (stateRes.status === 401 || stateRes.status === 403) {
      return {
        active: false,
        scopeMissing: true,
        planId: null,
        tier: TIERS.starter,
        subscription: null,
        portalUrl,
      };
    } else if (stateRes.status === 404 && email) {
      // 2. Email fallback: picks up subscriptions purchased before creating a ShipSweep account
      const listRes = await fetch(`${base}/customers/?email=${encodeURIComponent(email)}&limit=1`, {
        headers,
        signal: AbortSignal.timeout(7000),
      });
      if (listRes.ok) {
        const listData = await listRes.json();
        const found = listData?.items?.[0];
        if (found?.id) {
          const byIdRes = await fetch(`${base}/customers/${encodeURIComponent(found.id)}/state`, {
            headers,
            signal: AbortSignal.timeout(7000),
          });
          if (byIdRes.ok) customerState = await byIdRes.json();
        }
      }
    }

    const activeSubs = Array.isArray(customerState?.active_subscriptions)
      ? customerState.active_subscriptions
      : [];

    // Match only ShipSweep subscription products (prefer Studio over Pro if both exist)
    const matched = [];
    for (const sub of activeSubs) {
      const mapping = mapPolarProductToPlan(sub.product_id, sub.recurring_interval, sub.amount);
      if (mapping) matched.push({ sub, ...mapping });
    }
    matched.sort((a, b) => planRank(b.planId) - planRank(a.planId));
    const best = matched[0] || null;

    const result = best
      ? {
          active: true,
          customerId: customerState?.id || null,
          planId: best.planId,
          interval: best.interval,
          tier: TIERS[best.planId],
          subscription: {
            id: best.sub.id,
            status: best.sub.status || 'active',
            currentPeriodEnd: best.sub.current_period_end || null,
            cancelAtPeriodEnd: Boolean(best.sub.cancel_at_period_end),
            amountCents: best.sub.amount ?? (best.interval === 'annual' ? TIERS[best.planId].annualPriceCents : TIERS[best.planId].monthlyPriceCents),
            currency: best.sub.currency || 'usd',
            recurringInterval: best.sub.recurring_interval || (best.interval === 'annual' ? 'year' : 'month'),
          },
          portalUrl,
        }
      : {
          active: false,
          customerId: customerState?.id || null,
          planId: null,
          interval: null,
          tier: TIERS.starter,
          subscription: null,
          portalUrl,
        };

    subStateCache.set(userId, { state: result, expiresAt: Date.now() + SUB_CACHE_TTL_MS });
    return result;
  } catch (err) {
    console.error('[ShipSweep Billing] Failed to fetch Polar customer state:', err.message);
    // Serve stale cached active state during transient Polar outages instead of falsely downgrading paying users
    const stale = subStateCache.get(userId);
    if (stale?.state?.active) {
      return { ...stale.state, billingUnavailable: true, staleCache: true };
    }
    return {
      active: false,
      billingUnavailable: true,
      error: 'Unable to reach billing provider right now.',
      planId: null,
      tier: TIERS.starter,
      subscription: null,
      portalUrl,
    };
  }
}

export async function updateUserSubscriptionCancellation({ userId, email = '', cancelAtPeriodEnd = true }) {
  const current = await getUserSubscriptionState({ userId, email, skipCache: true });
  if (current.scopeMissing) {
    throw new Error('In-app cancellation needs subscriptions:write scope on Polar token. Use Manage Billing portal for now.');
  }
  if (!current.active || !current.subscription?.id) {
    throw new Error('No active ShipSweep subscription found on this account.');
  }

  const res = await fetch(`${getPolarBaseUrl()}/subscriptions/${encodeURIComponent(current.subscription.id)}`, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ cancel_at_period_end: Boolean(cancelAtPeriodEnd) }),
    signal: AbortSignal.timeout(7000),
  });

  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      throw new Error('In-app cancellation requires subscriptions:write permission on the Polar API token. Use Manage Billing portal to cancel.');
    }
    throw new Error(errData?.detail || errData?.error || `Unable to update subscription (HTTP ${res.status}).`);
  }

  clearUserSubscriptionCache(userId);
  return getUserSubscriptionState({ userId, email, skipCache: true });
}

export async function upgradeUserSubscription({ userId, email = '', targetPlan = 'studio', interval = 'annual' }) {
  const current = await getUserSubscriptionState({ userId, email, skipCache: true });
  if (!current.active || !current.subscription?.id) {
    return null;
  }
  const productId = resolvePolarProductId(targetPlan, interval);
  if (!productId) {
    throw new Error(`Missing Polar product ID for ${targetPlan} (${interval}).`);
  }

  const res = await fetch(`${getPolarBaseUrl()}/subscriptions/${encodeURIComponent(current.subscription.id)}`, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ product_id: productId }),
    signal: AbortSignal.timeout(8000),
  });

  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData?.detail || errData?.error || `Unable to upgrade subscription in place (HTTP ${res.status}).`);
  }

  clearUserSubscriptionCache(userId);
  return getUserSubscriptionState({ userId, email, skipCache: true });
}

export async function createCustomerPortalSession({ userId, email = '' }) {
  const fallbackUrl = getPolarPortalUrl();
  if (getBillingProvider() !== 'polar' || !userId) {
    return { url: fallbackUrl, fallback: true };
  }

  const state = await getUserSubscriptionState({ userId, email });
  const body = state.customerId
    ? { customer_id: state.customerId }
    : { external_customer_id: userId };

  try {
    const res = await fetch(`${getPolarBaseUrl()}/customer-sessions/`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(7000),
    });
    if (!res.ok) return { url: fallbackUrl, fallback: true };
    const data = await res.json();
    return { url: data.customer_portal_url || fallbackUrl, fallback: !data.customer_portal_url };
  } catch {
    return { url: fallbackUrl, fallback: true };
  }
}

// ── Polar License Key Validation (CLI / optional fallback, 60s cache) ────────
const LICENSE_CACHE_TTL_MS = 60_000;
const licenseCache = new Map();

function hashLicenseKey(rawKey) {
  return crypto.createHash('sha256').update(String(rawKey)).digest('hex').slice(0, 24);
}

export function clearLicenseValidationCache() {
  licenseCache.clear();
}

export async function validateLicenseKey(rawKey, { skipCache = false } = {}) {
  const key = String(rawKey || '').trim();
  if (!key || key.length < 8 || key.length > 200) {
    return { valid: false, reason: 'invalid_format', error: 'Enter a valid ShipSweep license key.' };
  }

  const keyHash = hashLicenseKey(key);
  if (!skipCache) {
    const cached = licenseCache.get(keyHash);
    if (cached && Date.now() < cached.cachedUntil) {
      return cached.result;
    }
  }

  // Test hook for local/automated E2E verification (only active when explicitly set in test env)
  if (process.env.TEST_LICENSE_PRO && key === process.env.TEST_LICENSE_PRO) {
    return {
      valid: true,
      keyId: `test_pro_${keyHash}`,
      displayKey: `${key.slice(0, 10)}••••`,
      status: 'granted',
      tier: TIERS.pro,
      expiresAt: null,
    };
  }
  if (process.env.TEST_LICENSE_STUDIO && key === process.env.TEST_LICENSE_STUDIO) {
    return {
      valid: true,
      keyId: `test_studio_${keyHash}`,
      displayKey: `${key.slice(0, 10)}••••`,
      status: 'granted',
      tier: TIERS.studio,
      expiresAt: null,
    };
  }

  if (process.env.TEST_LICENSE_SCALE && key === process.env.TEST_LICENSE_SCALE) {
    return {
      valid: true,
      keyId: `test_scale_${keyHash}`,
      displayKey: `${key.slice(0, 10)}••••`,
      status: 'granted',
      tier: TIERS.scale,
      expiresAt: null,
    };
  }
  const orgId = process.env.POLAR_ORGANIZATION_ID;
  if (!orgId) {
    return { valid: false, reason: 'unconfigured', error: 'License validation is not configured on this server.' };
  }

  try {
    const res = await fetch(`${getPolarBaseUrl()}/customer-portal/license-keys/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        key,
        organization_id: orgId,
      }),
      signal: AbortSignal.timeout(7000),
    });

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      const detail = typeof errData?.detail === 'string' ? errData.detail : 'License key is invalid, canceled, or expired.';
      const result = { valid: false, reason: `http_${res.status}`, error: detail };
      licenseCache.set(keyHash, { result, cachedUntil: Date.now() + 10_000 });
      return result;
    }

    const data = await res.json();
    const isGranted = data.status === 'granted';
    const isExpired = Boolean(data.expires_at && new Date(data.expires_at).getTime() < Date.now());
    if (!isGranted || isExpired) {
      const result = {
        valid: false,
        reason: isExpired ? 'expired' : data.status || 'revoked',
        error: isExpired ? 'This license key has expired.' : 'This subscription license key is inactive or canceled.',
      };
      licenseCache.set(keyHash, { result, cachedUntil: Date.now() + 15_000 });
      return result;
    }

    const proBenefitId = process.env.POLAR_BENEFIT_ID_PRO || '';
    const studioBenefitId = process.env.POLAR_BENEFIT_ID_STUDIO || '';
    const scaleBenefitId = process.env.POLAR_BENEFIT_ID_SCALE || '';
    let tier = null;

    if (scaleBenefitId && data.benefit_id === scaleBenefitId) {
      tier = TIERS.scale;
    } else if (studioBenefitId && data.benefit_id === studioBenefitId) {
      tier = TIERS.studio;
    } else if (proBenefitId && data.benefit_id === proBenefitId) {
      tier = TIERS.pro;
    } else if (!proBenefitId && !studioBenefitId && !scaleBenefitId) {
      const upper = key.toUpperCase();
      tier = upper.startsWith('SWEEPSCALE') ? TIERS.scale : upper.startsWith('SWEEPSTD') ? TIERS.studio : TIERS.pro;
    }

    if (!tier) {
      return {
        valid: false,
        reason: 'wrong_product',
        error: 'This license key belongs to a different product.',
      };
    }

    const result = {
      valid: true,
      keyId: data.id || keyHash,
      displayKey: data.display_key || `${key.slice(0, 12)}••••`,
      status: data.status,
      tier,
      expiresAt: data.expires_at || null,
    };
    licenseCache.set(keyHash, { result, cachedUntil: Date.now() + LICENSE_CACHE_TTL_MS });
    return result;
  } catch {
    return {
      valid: false,
      reason: 'network_error',
      error: 'Could not reach license server right now. Please try again in a moment.',
    };
  }
}

/**
 * Standard Webhooks (used by Polar and Dodo Payments) HMAC-SHA256 verification.
 * Headers: webhook-id, webhook-timestamp, webhook-signature ("v1,<base64>")
 */
export function verifyStandardWebhookSignature(rawBody, headers, secret) {
  if (!secret || !headers) return false;
  const msgId = headers['webhook-id'];
  const msgTs = headers['webhook-timestamp'];
  const msgSig = headers['webhook-signature'];
  if (!msgId || !msgTs || !msgSig) return false;

  const tsNum = Number(msgTs);
  if (!Number.isFinite(tsNum) || Math.abs(Date.now() / 1000 - tsNum) > 300) return false;

  // Standard Webhooks whsec_ secrets are base64; polar_whs_ secrets use raw UTF-8 bytes
  let keyBytes;
  if (secret.startsWith('whsec_')) {
    keyBytes = Buffer.from(secret.slice(6), 'base64');
  } else {
    keyBytes = Buffer.from(secret, 'utf8');
  }

  const signedContent = `${msgId}.${msgTs}.${rawBody}`;
  const expectedB64 = crypto.createHmac('sha256', keyBytes).update(signedContent, 'utf8').digest('base64');
  const expectedBuf = Buffer.from(expectedB64, 'utf8');

  for (const part of String(msgSig).split(' ')) {
    const [ver, sig] = part.split(',');
    if (ver !== 'v1' || !sig) continue;
    const sigBuf = Buffer.from(sig, 'utf8');
    if (sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(expectedBuf, sigBuf)) {
      return true;
    }
  }
  return false;
}

export const AFFILIATE_COMMISSION_RATE = 0.2;
export const AFFILIATE_PAYOUT_THRESHOLD_USD = 250;

const refStatsCache = new Map();
const REF_STATS_TTL_MS = 20_000;

function estimatePlanCents(planId, interval) {
  const tier = TIERS[normalizePlanId(planId)];
  return normalizeInterval(interval) === 'monthly' ? tier.monthlyPriceCents : tier.annualPriceCents;
}

export async function getReferralStats(rawRefCode, { skipCache = false } = {}) {
  const refCode = sanitizeRefCode(rawRefCode);
  const empty = {
    refCode,
    commissionRate: AFFILIATE_COMMISSION_RATE,
    payoutThresholdUsd: AFFILIATE_PAYOUT_THRESHOLD_USD,
    totalCheckouts: 0,
    openCount: 0,
    paidCount: 0,
    earnedUsd: 0,
    pendingPotentialUsd: 0,
    remainingToThresholdUsd: AFFILIATE_PAYOUT_THRESHOLD_USD,
    progressPct: 0,
    thresholdMet: false,
    recent: [],
  };
  if (!refCode || getBillingProvider() !== 'polar') return empty;

  if (!skipCache) {
    const cached = refStatsCache.get(refCode);
    if (cached && Date.now() < cached.expiresAt) return cached.stats;
  }

  try {
    // Paginate up to 10 pages (1,000 checkouts) so affiliate referrals never vanish after 100 global checkouts
    const allItems = [];
    for (let page = 1; page <= 10; page++) {
      const res = await fetch(`${getPolarBaseUrl()}/checkouts/?limit=100&page=${page}`, {
        headers: { Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}` },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) break;
      const data = await res.json();
      const batch = Array.isArray(data?.items) ? data.items : [];
      allItems.push(...batch);
      const maxPage = data?.pagination?.max_page || 1;
      if (page >= maxPage || batch.length < 100) break;
    }

    const items = allItems.filter(
      (item) => sanitizeRefCode(item?.metadata?.ref) === refCode
    );

    let openCount = 0;
    let paidCount = 0;
    let earnedCents = 0;
    let pendingPotentialCents = 0;

    const recent = items.slice(0, 8).map((item) => {
      const planId = normalizePlanId(item?.metadata?.tier || 'pro');
      const interval = normalizeInterval(item?.metadata?.interval || 'annual');
      const isPaid = item.status === 'succeeded' || item.status === 'confirmed';
      const isOpen = item.status === 'open';
      const amountCents =
        typeof item.net_amount === 'number' && item.net_amount > 0
          ? item.net_amount
          : typeof item.amount === 'number' && item.amount > 0
            ? item.amount
            : estimatePlanCents(planId, interval);
      const commCents = Math.round(amountCents * AFFILIATE_COMMISSION_RATE);

      return {
        id: String(item.id || '').slice(0, 8),
        status: isPaid ? 'paid' : isOpen ? 'pending' : 'expired',
        plan: TIERS[planId].name,
        interval,
        commissionUsd: Number((commCents / 100).toFixed(2)),
        createdAt: item.created_at || null,
      };
    });

    for (const item of items) {
      const planId = normalizePlanId(item?.metadata?.tier || 'pro');
      const interval = normalizeInterval(item?.metadata?.interval || 'annual');
      const amountCents =
        typeof item.net_amount === 'number' && item.net_amount > 0
          ? item.net_amount
          : typeof item.amount === 'number' && item.amount > 0
            ? item.amount
            : estimatePlanCents(planId, interval);
      const commCents = Math.round(amountCents * AFFILIATE_COMMISSION_RATE);

      if (item.status === 'succeeded' || item.status === 'confirmed') {
        paidCount++;
        earnedCents += commCents;
      } else if (item.status === 'open') {
        openCount++;
        pendingPotentialCents += commCents;
      }
    }

    const earnedUsd = Number((earnedCents / 100).toFixed(2));
    const pendingPotentialUsd = Number((pendingPotentialCents / 100).toFixed(2));
    const remainingToThresholdUsd = Number(Math.max(0, AFFILIATE_PAYOUT_THRESHOLD_USD - earnedUsd).toFixed(2));
    const progressPct = Math.min(100, Math.round((earnedUsd / AFFILIATE_PAYOUT_THRESHOLD_USD) * 100));

    const stats = {
      refCode,
      commissionRate: AFFILIATE_COMMISSION_RATE,
      payoutThresholdUsd: AFFILIATE_PAYOUT_THRESHOLD_USD,
      totalCheckouts: items.length,
      openCount,
      paidCount,
      earnedUsd,
      pendingPotentialUsd,
      remainingToThresholdUsd,
      progressPct,
      thresholdMet: earnedUsd >= AFFILIATE_PAYOUT_THRESHOLD_USD,
      recent,
    };
    refStatsCache.set(refCode, { stats, expiresAt: Date.now() + REF_STATS_TTL_MS });
    return stats;
  } catch {
    return empty;
  }
}

export function verifyStripeWebhookSignature(rawBody, sigHeader) {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!secret || !sigHeader) return false;

  const parts = Object.fromEntries(
    sigHeader.split(',').map((kv) => {
      const idx = kv.indexOf('=');
      return [kv.slice(0, idx), kv.slice(idx + 1)];
    })
  );
  const tsNum = Number(parts.t);
  if (!parts.t || !parts.v1 || !Number.isFinite(tsNum)) return false;
  if (Math.abs(Date.now() / 1000 - tsNum) > 300) return false;

  const payload = `${parts.t}.${rawBody}`;
  const expected = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(parts.v1, 'hex'));
  } catch {
    return false;
  }
}
