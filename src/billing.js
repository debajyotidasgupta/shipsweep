import crypto from 'node:crypto';

/**
 * Multi-provider Merchant of Record billing module (zero external SDK dependencies).
 * Primary provider: Polar (polar.sh) — auto-activated when POLAR_ACCESS_TOKEN is set.
 * Runs automatically in Free Demo Mode when no provider credentials are configured.
 */

export const TIERS = {
  starter: { id: 'starter', name: 'Starter Triage', maxLoc: Infinity, priceCents: 0, label: '$0' },
  indie: { id: 'indie', name: 'Indie Sweep', maxLoc: 25_000, priceCents: 1500, label: '$15' },
  agency: { id: 'agency', name: 'Pro / Agency Sweep', maxLoc: 150_000, priceCents: 3900, label: '$39' },
};

export function getBillingProvider() {
  if (process.env.POLAR_ACCESS_TOKEN) return 'polar';
  if (process.env.DODO_API_KEY) return 'dodo';
  if (process.env.STRIPE_SECRET_KEY) return 'stripe';
  return 'none';
}

export function isBillingEnabled() {
  return getBillingProvider() !== 'none';
}

export function determineTier(totalLoc) {
  if (totalLoc <= TIERS.indie.maxLoc) return TIERS.indie;
  return TIERS.agency;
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

export async function createCheckoutSession({ scanId, projectName, totalLoc, origin }) {
  const provider = getBillingProvider();
  if (provider === 'none') {
    throw new Error('Billing is not configured on this server (running in Free Demo Mode).');
  }

  const tier = determineTier(totalLoc);
  const baseUrl = (process.env.PUBLIC_URL || origin || 'https://shipsweep.reveolabs.com').replace(/\/$/, '');
  const successUrl = `${baseUrl}/?unlocked=${encodeURIComponent(scanId)}&session_id={CHECKOUT_ID}#studio`;
  const returnUrl = `${baseUrl}/?checkout=cancelled&scan=${encodeURIComponent(scanId)}#studio`;

  if (provider === 'polar') {
    const productId =
      tier.id === 'agency' ? process.env.POLAR_PRODUCT_ID_AGENCY : process.env.POLAR_PRODUCT_ID_INDIE;
    if (!productId) {
      throw new Error(`Missing Polar product ID for ${tier.id} tier (POLAR_PRODUCT_ID_${tier.id.toUpperCase()}).`);
    }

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
        metadata: { scanId, tier: tier.id, projectName: String(projectName || '').slice(0, 100) },
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.detail || data?.error || 'Unable to create Polar checkout session.');
    }
    return { url: data.url, sessionId: data.id, provider: 'polar', tier };
  }

  if (provider === 'dodo') {
    const productId =
      tier.id === 'agency' ? process.env.DODO_PRODUCT_ID_AGENCY : process.env.DODO_PRODUCT_ID_INDIE;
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
        return_url: `${baseUrl}/?unlocked=${encodeURIComponent(scanId)}#studio`,
        metadata: { scanId, tier: tier.id },
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.message || data?.error || 'Unable to create Dodo Payments checkout.');
    }
    return { url: data.checkout_url || data.url, sessionId: data.session_id || data.id, provider: 'dodo', tier };
  }

  // Fallback: Stripe Checkout
  const params = new URLSearchParams({
    mode: 'payment',
    'line_items[0][price_data][currency]': 'usd',
    'line_items[0][price_data][unit_amount]': String(tier.priceCents),
    'line_items[0][price_data][product_data][name]': `ShipSweep: ${tier.name}`,
    'line_items[0][price_data][product_data][description]': `Sanitized ZIP, minified bundle & patch for ${projectName} (${totalLoc.toLocaleString()} LOC)`,
    'line_items[0][quantity]': '1',
    'metadata[scanId]': scanId,
    'metadata[tier]': tier.id,
    success_url: `${baseUrl}/?unlocked=${encodeURIComponent(scanId)}&session_id={CHECKOUT_SESSION_ID}#studio`,
    cancel_url: `${baseUrl}/?checkout=cancelled#studio`,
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
  return { url: data.url, sessionId: data.id, provider: 'stripe', tier };
}

export async function verifyCheckoutSession(sessionId, expectedScanId) {
  const provider = getBillingProvider();
  if (provider === 'none') {
    return { paid: true, status: 'demo', scanId: expectedScanId, tierId: 'indie', checkoutId: sessionId || 'demo' };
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
      tierId: checkout.metadata?.tier || 'indie',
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
      tierId: session.metadata?.tier || 'indie',
      checkoutId: session.id || sessionId,
    };
  }

  return { paid: false, status: 'unsupported_provider' };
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
