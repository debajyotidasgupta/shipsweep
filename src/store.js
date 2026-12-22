import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * Ephemeral Scan & Payment Receipt Store
 * - Keeps fast RAM cache AND persists metadata/artifacts to /tmp/shipsweep-store
 *   so short server restarts or reloads never wipe an active checkout.
 * - Unpaid scans auto-expire in 60 minutes; paid/unlocked scans persist for 24 hours.
 * - Issues HMAC-signed paid credit receipts so even if a scan expires mid-checkout,
 *   a paying customer can re-upload and unlock immediately without paying twice.
 */

const STORE_DIR = path.join(os.tmpdir(), 'shipsweep-store');
const AI_USAGE_FILE = path.join(STORE_DIR, 'ai-usage.json');
const REDEEMED_FILE = path.join(STORE_DIR, 'redeemed-checkouts.json');
const UNPAID_TTL_MS = 60 * 60 * 1000; // 60 min
const PAID_TTL_MS = 24 * 60 * 60 * 1000; // 24 hrs
const MAX_RAM_SCANS = 50;
const EPHEMERAL_FALLBACK_SECRET = crypto.randomBytes(32).toString('hex');

const ramScans = new Map();
const checkoutIndex = new Map(); // checkoutId -> scanId
let redeemedCheckouts = null;
let aiUsageState = null;

function loadRedeemedCheckouts() {
  if (redeemedCheckouts) return redeemedCheckouts;
  redeemedCheckouts = new Set();
  try {
    if (fs.existsSync(REDEEMED_FILE)) {
      const list = JSON.parse(fs.readFileSync(REDEEMED_FILE, 'utf8'));
      if (Array.isArray(list)) list.forEach((x) => redeemedCheckouts.add(String(x)));
    }
  } catch { /* ignore */ }
  return redeemedCheckouts;
}

function saveRedeemedCheckouts() {
  try {
    ensureDir();
    const list = [...loadRedeemedCheckouts()].slice(-2000);
    fs.writeFileSync(REDEEMED_FILE, JSON.stringify(list));
  } catch { /* non-fatal */ }
}

function currentYearMonth() {
  const d = new Date();
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

function loadAiUsage() {
  if (aiUsageState) return aiUsageState;
  try {
    if (fs.existsSync(AI_USAGE_FILE)) {
      aiUsageState = JSON.parse(fs.readFileSync(AI_USAGE_FILE, 'utf8')) || {};
      return aiUsageState;
    }
  } catch {
    // ignore corrupt/unreadable tmp
  }
  aiUsageState = {};
  return aiUsageState;
}

function saveAiUsage(state) {
  try {
    ensureDir();
    fs.writeFileSync(AI_USAGE_FILE, JSON.stringify(state));
  } catch {
    // non-fatal
  }
}

export function getLicenseAiUsage(keyId, monthlyLimit = 60) {
  const ym = currentYearMonth();
  const state = loadAiUsage();
  const bucketKey = `${ym}:${keyId}`;
  const used = Number(state[bucketKey] || 0);
  return {
    period: ym,
    used,
    limit: monthlyLimit,
    remaining: Math.max(0, monthlyLimit - used),
  };
}

export function consumeLicenseAiUsage(keyId, monthlyLimit = 60) {
  const ym = currentYearMonth();
  const state = loadAiUsage();
  const bucketKey = `${ym}:${keyId}`;
  const used = Number(state[bucketKey] || 0);
  if (used >= monthlyLimit) {
    return {
      allowed: false,
      period: ym,
      used,
      limit: monthlyLimit,
      remaining: 0,
    };
  }
  state[bucketKey] = used + 1;
  // Prune keys from previous months so the file stays tiny
  for (const k of Object.keys(state)) {
    if (!k.startsWith(`${ym}:`)) delete state[k];
  }
  saveAiUsage(state);
  return {
    allowed: true,
    period: ym,
    used: used + 1,
    limit: monthlyLimit,
    remaining: Math.max(0, monthlyLimit - (used + 1)),
  };
}

export function refundLicenseAiUsage(keyId, monthlyLimit = 60) {
  const ym = currentYearMonth();
  const state = loadAiUsage();
  const bucketKey = `${ym}:${keyId}`;
  const used = Number(state[bucketKey] || 0);
  if (used > 0) {
    state[bucketKey] = used - 1;
    saveAiUsage(state);
  }
  const nextUsed = Number(state[bucketKey] || 0);
  return {
    period: ym,
    used: nextUsed,
    limit: monthlyLimit,
    remaining: Math.max(0, monthlyLimit - nextUsed),
  };
}

function ensureDir() {
  fs.mkdirSync(STORE_DIR, { recursive: true });
}

function getSigningSecret() {
  return (
    process.env.RECEIPT_SIGNING_SECRET ||
    process.env.POLAR_WEBHOOK_SECRET ||
    process.env.POLAR_ACCESS_TOKEN ||
    EPHEMERAL_FALLBACK_SECRET
  );
}

function scanMetaPath(id) {
  return path.join(STORE_DIR, `${id}.meta.json`);
}

function scanArtifactPath(id, name) {
  return path.join(STORE_DIR, `${id}.${name}`);
}

function safeId(id) {
  return typeof id === 'string' && /^[a-f0-9]{16,32}$/.test(id);
}

function persistScanToDisk(id, entry) {
  try {
    ensureDir();
    const meta = {
      id,
      createdAt: entry.createdAt,
      expiresAt: entry.expiresAt,
      isSample: entry.isSample,
      tier: entry.tier,
      unlocked: entry.unlocked,
      checkoutId: entry.checkoutId || null,
      ownerUserId: entry.ownerUserId || null,
      ownerSessionId: entry.ownerSessionId || null,
      licenseKeyId: entry.licenseKeyId || null,
      licenseTierId: entry.licenseTierId || null,
      report: entry.report,
      aiReview: entry.aiReview || null,
    };
    fs.writeFileSync(scanMetaPath(id), JSON.stringify(meta));
    if (entry.artifacts) {
      fs.writeFileSync(scanArtifactPath(id, 'clean.zip'), entry.artifacts.cleanZipBuffer);
      fs.writeFileSync(scanArtifactPath(id, 'min.zip'), entry.artifacts.minifiedZipBuffer);
      fs.writeFileSync(scanArtifactPath(id, 'patch.diff'), entry.artifacts.patchText || '', 'utf8');
    }
  } catch {
    // Non-fatal if container has read-only tmp; RAM cache still works
  }
}

function loadScanFromDisk(id) {
  if (!safeId(id)) return null;
  try {
    const mp = scanMetaPath(id);
    if (!fs.existsSync(mp)) return null;
    const meta = JSON.parse(fs.readFileSync(mp, 'utf8'));
    if (Date.now() > meta.expiresAt) {
      deleteScanFromDisk(id);
      return null;
    }
    const cleanZipBuffer = fs.readFileSync(scanArtifactPath(id, 'clean.zip'));
    const minifiedZipBuffer = fs.readFileSync(scanArtifactPath(id, 'min.zip'));
    const patchText = fs.readFileSync(scanArtifactPath(id, 'patch.diff'), 'utf8');
    const entry = {
      ...meta,
      artifacts: { cleanZipBuffer, minifiedZipBuffer, patchText },
    };
    ramScans.set(id, entry);
    if (entry.checkoutId) checkoutIndex.set(entry.checkoutId, id);
    return entry;
  } catch {
    return null;
  }
}

function deleteScanFromDisk(id) {
  for (const p of [
    scanMetaPath(id),
    scanArtifactPath(id, 'clean.zip'),
    scanArtifactPath(id, 'min.zip'),
    scanArtifactPath(id, 'patch.diff'),
  ]) {
    try {
      if (fs.existsSync(p)) fs.unlinkSync(p);
    } catch {
      // ignore
    }
  }
}

export function pruneExpiredScans() {
  const now = Date.now();
  for (const [id, entry] of ramScans.entries()) {
    if (now > entry.expiresAt) {
      ramScans.delete(id);
      deleteScanFromDisk(id);
    }
  }
  while (ramScans.size > MAX_RAM_SCANS) {
    // Evict oldest unpaid scan from RAM first (still on disk if not expired)
    let evicted = false;
    for (const [id, entry] of ramScans.entries()) {
      if (!entry.unlocked) {
        ramScans.delete(id);
        evicted = true;
        break;
      }
    }
    if (!evicted) {
      const oldest = ramScans.keys().next().value;
      ramScans.delete(oldest);
    }
  }
}

export function pruneDiskExpiredScans() {
  try {
    if (!fs.existsSync(STORE_DIR)) return;
    const now = Date.now();
    for (const file of fs.readdirSync(STORE_DIR)) {
      if (!file.endsWith('.meta.json')) continue;
      const id = file.slice(0, -'.meta.json'.length);
      if (!safeId(id)) continue;
      try {
        const meta = JSON.parse(fs.readFileSync(path.join(STORE_DIR, file), 'utf8'));
        if (!meta?.expiresAt || now > meta.expiresAt) {
          ramScans.delete(id);
          deleteScanFromDisk(id);
        }
      } catch {
        deleteScanFromDisk(id);
      }
    }
  } catch { /* ignore */ }
}

// Automatically purge expired ephemeral disk files every 10 minutes (never holds event loop open)
pruneDiskExpiredScans();
setInterval(pruneDiskExpiredScans, 10 * 60 * 1000).unref();

export function createScanEntry(result, { isSample = false, tier, unlocked = false, ownerUserId = null, ownerSessionId = null }) {
  pruneExpiredScans();
  const id = crypto.randomBytes(16).toString('hex');
  const now = Date.now();
  const entry = {
    id,
    ...result,
    createdAt: now,
    expiresAt: now + (unlocked && !isSample ? PAID_TTL_MS : UNPAID_TTL_MS),
    isSample,
    tier,
    unlocked,
    checkoutId: null,
    ownerUserId,
    ownerSessionId,
    licenseKeyId: null,
    licenseTierId: null,
    aiReview: null,
  };
  ramScans.set(id, entry);
  if (!isSample) persistScanToDisk(id, entry);
  return entry;
}

export function updateScanMeta(entry) {
  if (entry && !entry.isSample) persistScanToDisk(entry.id, entry);
}

export function getScanEntry(id) {
  if (!safeId(id)) return null;
  const cached = ramScans.get(id);
  if (cached) {
    if (Date.now() > cached.expiresAt) {
      ramScans.delete(id);
      deleteScanFromDisk(id);
      return null;
    }
    return cached;
  }
  return loadScanFromDisk(id);
}

export function attachCheckoutId(scanId, checkoutId) {
  if (!checkoutId) return;
  checkoutIndex.set(checkoutId, scanId);
  const entry = getScanEntry(scanId);
  if (entry) {
    entry.checkoutId = checkoutId;
    if (!entry.isSample) persistScanToDisk(scanId, entry);
  }
}

export function resolveScanIdByCheckout(checkoutId) {
  if (!checkoutId) return null;
  return checkoutIndex.get(checkoutId) || null;
}

export function unlockScanEntry(scanId, checkoutId = null) {
  const entry = getScanEntry(scanId);
  if (!entry) return null;
  entry.unlocked = true;
  if (checkoutId) {
    entry.checkoutId = checkoutId;
    checkoutIndex.set(checkoutId, scanId);
    markCheckoutRedeemed(checkoutId);
  }
  entry.expiresAt = Date.now() + PAID_TTL_MS;
  if (!entry.isSample) persistScanToDisk(scanId, entry);
  return entry;
}

export function saveAiReviewOnScan(scanId, aiReview) {
  const entry = getScanEntry(scanId);
  if (!entry) return;
  entry.aiReview = aiReview;
  if (!entry.isSample) persistScanToDisk(scanId, entry);
}

/**
 * Signed receipt token (lets a paid user restore access or redeem a credit if scan expired).
 */
export function signReceiptToken({ scanId, checkoutId, tierId }) {
  const payload = Buffer.from(
    JSON.stringify({ scanId, checkoutId, tierId, iat: Math.floor(Date.now() / 1000) }),
    'utf8'
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', getSigningSecret()).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifyReceiptToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', getSigningSecret()).update(payload).digest('base64url');
  try {
    if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
      return null;
    }
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    // Valid for 24 hours
    if (Date.now() / 1000 - data.iat > 24 * 60 * 60) return null;
    return data;
  } catch {
    return null;
  }
}

export function isCheckoutAlreadyRedeemed(checkoutId) {
  return Boolean(checkoutId && loadRedeemedCheckouts().has(String(checkoutId)));
}

export function markCheckoutRedeemed(checkoutId) {
  if (!checkoutId) return;
  loadRedeemedCheckouts().add(String(checkoutId));
  saveRedeemedCheckouts();
}

export function signSessionCookie(sid) {
  const sig = crypto.createHmac('sha256', getSigningSecret()).update(`sid:${sid}`).digest('base64url');
  return `${sid}.${sig}`;
}

export function verifySessionCookie(raw) {
  if (!raw || typeof raw !== 'string' || !raw.includes('.')) return null;
  const [sid, sig] = raw.split('.');
  if (!/^[a-f0-9]{16,32}$/.test(sid)) return null;
  const expected = crypto.createHmac('sha256', getSigningSecret()).update(`sid:${sid}`).digest('base64url');
  try {
    if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
      return null;
    }
    return sid;
  } catch {
    return null;
  }
}

export function getStoreStats() {
  pruneExpiredScans();
  let paidCount = 0;
  for (const e of ramScans.values()) {
    if (e.unlocked && !e.isSample) paidCount++;
  }
  let diskWritable = false;
  try {
    ensureDir();
    const probe = path.join(STORE_DIR, '.probe');
    fs.writeFileSync(probe, String(Date.now()));
    fs.unlinkSync(probe);
    diskWritable = true;
  } catch {
    diskWritable = false;
  }
  return {
    ramScans: ramScans.size,
    paidScans: paidCount,
    diskWritable,
    storeDir: STORE_DIR,
  };
}
