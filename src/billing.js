import crypto from 'node:crypto';

/**
 * Stripe Checkout & Webhook verification (zero external SDK dependencies).
 * Runs automatically in Free Demo Mode when STRIPE_SECRET_KEY is not set.
 */

export const TIERS = {
  starter: { id: 'starter', name: 'Starter Triage', maxLoc: Infinity, priceCents: 0, label: '$0' },
  indie: { id: 'indie', name: 'Indie Sweep', maxLoc: 25_000, priceCents: 1500, label: '$15' },
  agency: { id: 'agency', name: 'Pro / Agency Sweep', maxLoc: 150_000, priceCents: 3900, label: '$39' },
};

export function isBillingEnabled() {
  return Boolean(process.env.STRIPE_SECRET_KEY);
}

export function determineTier(totalLoc) {
  if (totalLoc <= TIERS.indie.maxLoc) return TIERS.indie;
  return TIERS.agency;
}

export async function createCheckoutSession({ scanId, projectName, totalLoc, origin }) {
  const secretKey = process.env.STRIPE_SECRET_KEY;
  if (!secretKey) {
    throw new Error('Stripe is not configured on this server (running in free demo mode).');
  }
  const tier = determineTier(totalLoc);
  const baseUrl = (process.env.PUBLIC_URL || origin || 'http://localhost:4177').replace(/\/$/, '');

  const params = new URLSearchParams({
    mode: 'payment',
    'line_items[0][price_data][currency]': 'usd',
    'line_items[0][price_data][unit_amount]': String(tier.priceCents),
    'line_items[0][price_data][product_data][name]': `ShipSweep — ${tier.name}`,
    'line_items[0][price_data][product_data][description]': `Full sanitized ZIP, esbuild minified bundle & unified patch for ${projectName} (${totalLoc.toLocaleString()} LOC)`,
    'line_items[0][quantity]': '1',
    'metadata[scanId]': scanId,
    'metadata[tier]': tier.id,
    success_url: `${baseUrl}/?unlocked=${encodeURIComponent(scanId)}&session_id={CHECKOUT_SESSION_ID}#studio`,
    cancel_url: `${baseUrl}/?checkout=cancelled#studio`,
  });

  const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${secretKey}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error?.message || 'Unable to create Stripe checkout session.');
  }
  return { url: data.url, sessionId: data.id, tier };
}

export async function verifyCheckoutSession(sessionId, expectedScanId) {
  const secretKey = process.env.STRIPE_SECRET_KEY;
  if (!secretKey) return true;
  if (!sessionId || !/^cs_[a-zA-Z0-9_]+$/.test(sessionId)) return false;

  const res = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`, {
    headers: { Authorization: `Bearer ${secretKey}` },
  });
  if (!res.ok) return false;
  const session = await res.json();
  return session.payment_status === 'paid' && session.metadata?.scanId === expectedScanId;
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

  // Reject stale timestamps (>5m)
  if (Math.abs(Date.now() / 1000 - Number(parts.t)) > 300) return false;

  const payload = `${parts.t}.${rawBody}`;
  const expected = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(parts.v1, 'hex'));
  } catch {
    return false;
  }
}
