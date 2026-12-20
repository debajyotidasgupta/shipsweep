import crypto from 'node:crypto';

/**
 * Multi-provider Merchant of Record subscription & license key module (zero external SDK dependencies).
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
    maxLoc: 35_000,
    monthlyPriceCents: 1500, // $15/mo
    annualPriceCents: 13900, // $139/yr ($11.58/mo, 22% off)
    monthlyLabel: '$15',
    annualLabel: '$139',
    annualMonthlyLabel: '$11.58',
    annualSavingsPct: 22,
    monthlyAiQuota: 60,
    label: '$11.58/mo',
  },
  studio: {
    id: 'studio',
    name: 'Studio / Agency',
    maxLoc: 250_000,
    monthlyPriceCents: 3500, // $35/mo
    annualPriceCents: 32900, // $329/yr ($27.42/mo, 22% off)
    monthlyLabel: '$35',
    annualLabel: '$329',
    annualMonthlyLabel: '$27.42',
    annualSavingsPct: 22,
    monthlyAiQuota: 250,
    label: '$27.42/mo',
  },
};

export function normalizePlanId(plan) {
  const p = String(plan || '').toLowerCase().trim();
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
  return TIERS.studio;
}

export function tierCoversLoc(planId, totalLoc) {
  const normalized = normalizePlanId(planId);
  if (normalized === 'studio') return totalLoc <= TIERS.studio.maxLoc;
  return totalLoc <= TIERS.pro.maxLoc;
}

function getPolarBaseUrl() {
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
      process.env.POLAR_PRODUCT_ID_STUDIO_ANNUAL
  );
}

export async function createCheckoutSession({
  scanId = '',
  projectName = '',
  totalLoc = 0,
  plan = '',
  interval = 'annual',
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

    const metadata = {
      tier: tier.id,
      interval: billingInterval,
      ...(scanId ? { scanId } : {}),
      ...(projectName ? { projectName: String(projectName).slice(0, 100) } : {}),
    };

    const res = await fetch(`${getPolarBaseUrl()}/checkouts/`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.POLAR_ACCESS_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        products: [productId],
        success_url: successUrl,
        return_url: returnUrl,
        metadata,
      }),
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

// ── Polar License Key Validation (60s memory cache, zero extra token scope!) ──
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
    let tier = null;

    if (studioBenefitId && data.benefit_id === studioBenefitId) {
      tier = TIERS.studio;
    } else if (proBenefitId && data.benefit_id === proBenefitId) {
      tier = TIERS.pro;
    } else if (!proBenefitId && !studioBenefitId) {
      // Fallback only if benefit IDs are not configured
      tier = key.toUpperCase().startsWith('SWEEPSTD') ? TIERS.studio : TIERS.pro;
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
  } catch (err) {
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

  if (Math.abs(Date.now() / 1000 - Number(msgTs)) > 300) return false;

  const cleanSecret = secret.startsWith('whsec_') ? secret.slice(6) : secret;
  let keyBytes;
  try {
    keyBytes = Buffer.from(cleanSecret, 'base64');
  } catch {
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

export function verifyStripeWebhookSignature(rawBody, sigHeader) {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!secret || !sigHeader) return false;

  const parts = Object.fromEntries(
    sigHeader.split(',').map((kv) => {
      const idx = kv.indexOf('=');
      return [kv.slice(0, idx), kv.slice(idx + 1)];
    })
  );
  if (!parts.t || !parts.v1) return false;
  if (Math.abs(Date.now() / 1000 - Number(parts.t)) > 300) return false;

  const payload = `${parts.t}.${rawBody}`;
  const expected = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(parts.v1, 'hex'));
  } catch {
    return false;
  }
}
