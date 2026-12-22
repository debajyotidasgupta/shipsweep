import { clerkClient, clerkMiddleware, getAuth } from '@clerk/express';

/**
 * Clerk authentication helper for Express (optional-auth architecture:
 * free triage stays zero-login; subscriptions, exports, and in-app billing link to Clerk userId).
 */

const USER_CACHE_TTL_MS = 5 * 60 * 1000;
const userCache = new Map();

export function getClerkPublishableKey() {
  return (process.env.CLERK_PUBLISHABLE_KEY || process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY || '').trim();
}

export function getClerkSecretKey() {
  return (process.env.CLERK_SECRET_KEY || '').trim();
}

export function isClerkEnabled() {
  return Boolean(getClerkPublishableKey() && getClerkSecretKey());
}

/**
 * Decode Clerk publishable key (pk_live_<b64> or pk_test_<b64>) into the Clerk Frontend API host.
 * Example: pk_live_Y2xlcmsucmFkYXIucmV2ZW9sYWJzLmNvbSQ -> clerk.radar.reveolabs.com
 */
export function getClerkFrontendApi(publishableKey = getClerkPublishableKey()) {
  if (!publishableKey) return '';
  const match = publishableKey.match(/^pk_(?:live|test)_(.+)$/);
  if (!match) return '';
  try {
    const decoded = Buffer.from(match[1], 'base64').toString('utf8').replace(/\$$/, '').trim();
    return decoded.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  } catch {
    return '';
  }
}

export function attachClerkMiddleware(app) {
  if (!isClerkEnabled()) return;
  app.use(
    clerkMiddleware({
      publishableKey: getClerkPublishableKey(),
      secretKey: getClerkSecretKey(),
    })
  );
}

export async function resolveRequestUser(req) {
  // Controlled test hook for automated E2E tests (only active when TEST_AUTH_TOKEN env is set)
  if (process.env.TEST_AUTH_TOKEN) {
    const authHeader = String(req.headers.authorization || '');
    if (authHeader === `Bearer ${process.env.TEST_AUTH_TOKEN}`) {
      return {
        userId: process.env.TEST_AUTH_USER_ID || 'user_test_e2e_001',
        email: process.env.TEST_AUTH_USER_EMAIL || 'e2e@reveolabs.com',
        name: 'Test Builder',
      };
    }
  }

  if (!isClerkEnabled()) return null;

  let auth;
  try {
    auth = getAuth(req);
  } catch {
    return null;
  }

  const userId = auth?.userId;
  if (!userId) return null;

  const cached = userCache.get(userId);
  if (cached && Date.now() < cached.expiresAt) {
    return cached.user;
  }

  try {
    const u = await clerkClient.users.getUser(userId);
    const verifiedEmails = (u.emailAddresses || []).filter((e) => e.verification?.status === 'verified');
    const primaryEmail =
      verifiedEmails.find((e) => e.id === u.primaryEmailAddressId)?.emailAddress ||
      verifiedEmails[0]?.emailAddress ||
      '';
    const displayEmail =
      u.emailAddresses?.find((e) => e.id === u.primaryEmailAddressId)?.emailAddress ||
      u.emailAddresses?.[0]?.emailAddress ||
      '';
    const name = [u.firstName, u.lastName].filter(Boolean).join(' ') || displayEmail.split('@')[0] || 'Account';
    const refCode = typeof u.publicMetadata?.refCode === 'string' ? u.publicMetadata.refCode.toLowerCase() : '';
    const user = { userId, email: primaryEmail, displayEmail, name, refCode };
    userCache.set(userId, { user, expiresAt: Date.now() + USER_CACHE_TTL_MS });
    return user;
  } catch {
    // Still honor verified JWT userId even if profile fetch hiccups
    return { userId, email: '', displayEmail: '', name: 'Account', refCode: '' };
  }
}

export async function saveUserReferralCode(userId, rawRefCode) {
  if (!userId) throw new Error('Sign in required.');
  const refCode = String(rawRefCode || '').toLowerCase().trim();
  // Controlled test hook for automated E2E tests
  if (process.env.TEST_AUTH_TOKEN && userId === (process.env.TEST_AUTH_USER_ID || 'user_test_e2e_001')) {
    return refCode;
  }
  if (!isClerkEnabled()) throw new Error('Authentication is not configured.');

  // Enforce case-insensitive handle uniqueness across Clerk accounts to prevent handle hijacking
  try {
    let offset = 0;
    const limit = 100;
    for (let page = 0; page < 10; page++) {
      const list = await clerkClient.users.getUserList({ limit, offset });
      const users = Array.isArray(list) ? list : list?.data || [];
      for (const other of users) {
        if (other.id === userId) continue;
        const otherCode = String(other.publicMetadata?.refCode || '').toLowerCase().trim();
        if (otherCode && otherCode === refCode) {
          const err = new Error(`Referral code "${refCode}" is already claimed by another partner. Choose a different handle.`);
          err.statusCode = 409;
          throw err;
        }
      }
      if (users.length < limit) break;
      offset += limit;
    }
  } catch (err) {
    if (err?.statusCode === 409) throw err;
    // Non-fatal if list query transiently fails; proceed safely
  }

  await clerkClient.users.updateUserMetadata(userId, {
    publicMetadata: { refCode },
  });
  userCache.delete(userId);
  return refCode;
}
