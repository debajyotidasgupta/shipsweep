import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * Zero-dependency persistent first-party daily pageview & DAU tracker.
 * - Prefers METRICS_DATA_DIR or /data (Railway persistent Volume).
 * - Falls back to os.tmpdir()/shipsweep-store when no persistent volume is writable.
 * - Stores privacy-safe salted SHA-256 visitor hashes (no raw IPs stored).
 * - Filters bots, crawlers, monitors, healthchecks, and prefetches separately.
 */

const MAX_DAYS = 365;
const MAX_VISITORS_PER_DAY = 50_000;
const MAX_KEYS_PER_MAP = 120;
const FLUSH_DEBOUNCE_MS = 1500;

const BOT_UA_RE = /(?:bot|crawl|spider|slurp|bingpreview|facebookexternalhit|twitterbot|linkedinbot|whatsapp|slackbot|discordbot|telegrambot|applebot|gptbot|claudebot|anthropic-ai|perplexitybot|bytespider|semrush|ahrefs|mj12bot|dotbot|yandex|baidu|duckduckbot|googleother|lighthouse|pagespeed|headlesschrome|playwright|puppeteer|curl\/|wget\/|python-requests|go-http-client|axios\/|node-fetch|undici|uptimerobot|pingdom|statuscake|datadog|healthcheck|railway)/i;

const SAME_HOST_RE = /(?:^|\.)shipsweep\.reveolabs\.com$|^localhost$|^127\.0\.0\.1$|^\[?::1\]?$/i;

let storagePath = '';
let storagePersistent = false;
let state = null;
let flushTimer = null;
let dirty = false;

function currentUtcDate(dateObj = new Date()) {
  return dateObj.toISOString().slice(0, 10);
}

function emptyEvents() {
  return {
    scansTotal: 0,
    scansSample: 0,
    scansZip: 0,
    scansGithub: 0,
    scansUrl: 0,
    checkoutsStarted: 0,
    paidConversions: 0,
    aiReviews: 0,
    shortLinkClicks: 0,
  };
}

function emptyDay() {
  return {
    pageviews: 0,
    visitorHashes: [],
    botHits: 0,
    pages: {},
    sources: {},
    scansBySource: {},
    realScansBySource: {},
    checkoutsBySource: {},
    events: emptyEvents(),
  };
}

function resolveWritableDir() {
  const preferred = String(process.env.METRICS_DATA_DIR || '/data').trim() || '/data';
  try {
    fs.mkdirSync(preferred, { recursive: true });
    const probe = path.join(preferred, `.write-probe-${process.pid}-${Date.now()}`);
    fs.writeFileSync(probe, 'ok');
    fs.unlinkSync(probe);
    return { dir: preferred, persistent: true };
  } catch {
    const fallback = path.join(os.tmpdir(), 'shipsweep-store');
    try {
      fs.mkdirSync(fallback, { recursive: true });
    } catch { /* ignore */ }
    return { dir: fallback, persistent: false };
  }
}

export function initMetricsStore() {
  if (flushTimer) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  const { dir, persistent } = resolveWritableDir();
  storagePath = path.join(dir, 'daily-metrics.json');
  storagePersistent = persistent;
  dirty = false;

  try {
    if (fs.existsSync(storagePath)) {
      const parsed = JSON.parse(fs.readFileSync(storagePath, 'utf8'));
      if (parsed && typeof parsed === 'object' && typeof parsed.days === 'object' && parsed.days) {
        state = {
          salt: typeof parsed.salt === 'string' && parsed.salt.length >= 16
            ? parsed.salt
            : crypto.randomBytes(16).toString('hex'),
          days: parsed.days,
        };
        return getStorageInfo();
      }
    }
  } catch {
    // Recover gracefully with fresh state if file is unreadable/corrupted
  }

  state = {
    salt: crypto.randomBytes(16).toString('hex'),
    days: {},
  };
  return getStorageInfo();
}

function ensureState() {
  if (!state) initMetricsStore();
  return state;
}

export function getStorageInfo() {
  ensureState();
  return { path: storagePath, persistent: storagePersistent };
}

function pruneOldDays(s) {
  const keys = Object.keys(s.days).sort();
  if (keys.length <= MAX_DAYS) return;
  const toDelete = keys.length - MAX_DAYS;
  for (let i = 0; i < toDelete; i++) {
    delete s.days[keys[i]];
  }
}

function ensureDay(dateStr) {
  const s = ensureState();
  let day = s.days[dateStr];
  if (!day || typeof day !== 'object') {
    day = emptyDay();
    s.days[dateStr] = day;
    pruneOldDays(s);
  }
  if (!Array.isArray(day.visitorHashes)) day.visitorHashes = [];
  if (!day.pages || typeof day.pages !== 'object') day.pages = {};
  if (!day.sources || typeof day.sources !== 'object') day.sources = {};
  if (!day.scansBySource || typeof day.scansBySource !== 'object') day.scansBySource = {};
  if (!day.realScansBySource || typeof day.realScansBySource !== 'object') day.realScansBySource = {};
  if (!day.checkoutsBySource || typeof day.checkoutsBySource !== 'object') day.checkoutsBySource = {};
  if (!day.events || typeof day.events !== 'object') day.events = emptyEvents();
  return day;
}

function incMap(mapObj, key) {
  const k = String(key || '').slice(0, 64);
  if (!k) return;
  if (Object.prototype.hasOwnProperty.call(mapObj, k)) {
    mapObj[k] = Number(mapObj[k] || 0) + 1;
    return;
  }
  if (Object.keys(mapObj).length < MAX_KEYS_PER_MAP) {
    mapObj[k] = 1;
  } else {
    mapObj.other = Number(mapObj.other || 0) + 1;
  }
}

function scheduleFlush() {
  dirty = true;
  if (flushTimer) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    flushMetricsSync();
  }, FLUSH_DEBOUNCE_MS);
  if (typeof flushTimer.unref === 'function') flushTimer.unref();
}

export function flushMetricsSync() {
  if (!state || !storagePath || !dirty) return;
  try {
    const tmpPath = `${storagePath}.tmp`;
    fs.mkdirSync(path.dirname(storagePath), { recursive: true });
    fs.writeFileSync(tmpPath, JSON.stringify(state), 'utf8');
    fs.renameSync(tmpPath, storagePath);
    dirty = false;
  } catch {
    // Non-fatal: never crash request handling on disk errors
  }
}

export function isBotRequest(req) {
  if (!req) return true;
  if (String(req.method || 'GET').toUpperCase() === 'HEAD') return true;
  const headers = req.headers || {};
  const purpose = `${headers['sec-purpose'] || ''} ${headers.purpose || ''} ${headers['x-purpose'] || ''}`.toLowerCase();
  if (purpose.includes('prefetch') || purpose.includes('preview')) return true;
  const ua = String(headers['user-agent'] || '').trim();
  if (ua.length < 8) return true;
  return BOT_UA_RE.test(ua);
}

function extractClientIp(req) {
  const xff = String(req?.headers?.['x-forwarded-for'] || '');
  if (xff) return xff.split(',')[0].trim();
  return String(req?.ip || req?.socket?.remoteAddress || 'unknown');
}

function visitorHash(dateStr, req) {
  const s = ensureState();
  const ip = extractClientIp(req);
  const ua = String(req?.headers?.['user-agent'] || '');
  return crypto
    .createHash('sha256')
    .update(`${dateStr}|${s.salt}|${ip}|${ua}`)
    .digest('hex')
    .slice(0, 16);
}

function getSourceCookie(req) {
  const raw = String(req?.headers?.cookie || '');
  const m = raw.match(/(?:^|;\s*)ss_src=([^;]+)/);
  if (!m) return '';
  try {
    return decodeURIComponent(m[1]).trim().toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 48);
  } catch {
    return '';
  }
}

function resolveEventSource(req) {
  const fromCookie = getSourceCookie(req);
  if (fromCookie) return fromCookie;
  return extractTrafficSource(req);
}

export function extractTrafficSource(req) {
  const utm = String(req?.query?.utm_source || '').trim().toLowerCase();
  if (utm) {
    const cleaned = utm.replace(/[^a-z0-9_-]/g, '').slice(0, 32);
    if (cleaned) return normalizeSourceName(cleaned);
  }
  const ref = String(req?.headers?.referer || req?.headers?.referrer || '').trim();
  if (ref) {
    try {
      const host = new URL(ref).hostname.toLowerCase().replace(/^www\./, '');
      if (host && !SAME_HOST_RE.test(host)) {
        return normalizeSourceHost(host);
      }
    } catch { /* ignore malformed referer */ }
  }
  return 'direct';
}

function normalizeSourceName(val) {
  if (val === 'twitter' || val === 'tco') return 'x';
  if (val === 'ph' || val === 'product_hunt') return 'producthunt';
  if (val === 'hn') return 'hackernews';
  return val;
}

function normalizeSourceHost(host) {
  if (host === 't.co' || host === 'x.com' || host.endsWith('.x.com') || host === 'twitter.com' || host.endsWith('.twitter.com')) {
    return 'x';
  }
  if (host === 'redd.it' || host === 'reddit.com' || host.endsWith('.reddit.com')) return 'reddit';
  if (host === 'producthunt.com' || host.endsWith('.producthunt.com')) return 'producthunt';
  if (host === 'google.com' || /(?:^|\.)google\.[a-z.]{2,}$/.test(host)) return 'google';
  if (host === 'github.com' || host.endsWith('.github.com')) return 'github';
  if (host === 'lnkd.in' || host === 'linkedin.com' || host.endsWith('.linkedin.com')) return 'linkedin';
  if (host === 'instagram.com' || host.endsWith('.instagram.com')) return 'instagram';
  if (host === 'news.ycombinator.com' || host.endsWith('.ycombinator.com')) return 'hackernews';
  return host.slice(0, 48);
}

export function recordPageView(req, routePath = '/') {
  const dateStr = currentUtcDate();
  const day = ensureDay(dateStr);
  if (isBotRequest(req)) {
    day.botHits = Number(day.botHits || 0) + 1;
    scheduleFlush();
    return { counted: false, bot: true };
  }

  day.pageviews = Number(day.pageviews || 0) + 1;
  const hash = visitorHash(dateStr, req);
  if (day.visitorHashes.length < MAX_VISITORS_PER_DAY && !day.visitorHashes.includes(hash)) {
    day.visitorHashes.push(hash);
  }
  const cleanRoute = String(routePath || '/').split('?')[0].slice(0, 64) || '/';
  const source = extractTrafficSource(req);
  incMap(day.pages, cleanRoute);
  incMap(day.sources, source);
  scheduleFlush();
  return { counted: true, bot: false, source };
}

export function recordEvent(req, eventType, detail = '') {
  const dateStr = currentUtcDate();
  const day = ensureDay(dateStr);
  const ev = day.events;

  if (eventType === 'shortlink') {
    if (isBotRequest(req)) {
      day.botHits = Number(day.botHits || 0) + 1;
    } else {
      ev.shortLinkClicks = Number(ev.shortLinkClicks || 0) + 1;
      if (detail) incMap(day.sources, normalizeSourceName(String(detail).toLowerCase()));
    }
    scheduleFlush();
    return;
  }

  if (eventType === 'scan') {
    ev.scansTotal = Number(ev.scansTotal || 0) + 1;
    if (detail === 'sample') ev.scansSample = Number(ev.scansSample || 0) + 1;
    else if (detail === 'zip') ev.scansZip = Number(ev.scansZip || 0) + 1;
    else if (detail === 'github') ev.scansGithub = Number(ev.scansGithub || 0) + 1;
    else if (detail === 'url') ev.scansUrl = Number(ev.scansUrl || 0) + 1;
    const src = resolveEventSource(req);
    incMap(day.scansBySource, src);
    if (detail === 'zip' || detail === 'github' || detail === 'url') {
      incMap(day.realScansBySource, src);
    }
    scheduleFlush();
    return;
  }

  if (eventType === 'checkout') {
    ev.checkoutsStarted = Number(ev.checkoutsStarted || 0) + 1;
    const src = resolveEventSource(req);
    incMap(day.checkoutsBySource, src);
    scheduleFlush();
    return;
  }

  if (eventType === 'conversion') {
    ev.paidConversions = Number(ev.paidConversions || 0) + 1;
    scheduleFlush();
    return;
  }

  if (eventType === 'ai_review') {
    ev.aiReviews = Number(ev.aiReviews || 0) + 1;
    scheduleFlush();
  }
}

function topEntries(mapObj = {}, limit = 10) {
  return Object.entries(mapObj)
    .map(([name, count]) => ({ name, count: Number(count || 0) }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

function summarizeSingleDay(dateStr, raw) {
  const day = raw || emptyDay();
  const ev = day.events || emptyEvents();
  const dau = Array.isArray(day.visitorHashes) ? day.visitorHashes.length : 0;
  const pageviews = Number(day.pageviews || 0);
  const sources = topEntries(day.sources, 10);
  const pages = topEntries(day.pages, 10);
  return {
    date: dateStr,
    dau,
    pageviews,
    botHits: Number(day.botHits || 0),
    scansTotal: Number(ev.scansTotal || 0),
    scansSample: Number(ev.scansSample || 0),
    scansZip: Number(ev.scansZip || 0),
    scansGithub: Number(ev.scansGithub || 0),
    scansUrl: Number(ev.scansUrl || 0),
    checkoutsStarted: Number(ev.checkoutsStarted || 0),
    paidConversions: Number(ev.paidConversions || 0),
    aiReviews: Number(ev.aiReviews || 0),
    shortLinkClicks: Number(ev.shortLinkClicks || 0),
    topSource: sources.length ? sources[0].name : '-',
    sources,
    pages,
    scansBySource: topEntries(day.scansBySource, 10),
    realScansBySource: topEntries(day.realScansBySource, 10),
    checkoutsBySource: topEntries(day.checkoutsBySource, 10),
  };
}

function dateListEndingToday(numDays) {
  const out = [];
  const now = new Date();
  for (let i = numDays - 1; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i));
    out.push(currentUtcDate(d));
  }
  return out;
}

function aggregateWindow(daysList, rawDays) {
  let pageviews = 0;
  let dauSum = 0;
  let botHits = 0;
  let scansTotal = 0;
  let checkoutsStarted = 0;
  let paidConversions = 0;
  let aiReviews = 0;
  let shortLinkClicks = 0;
  const mergedSources = {};
  const mergedPages = {};
  const mergedScansBySource = {};
  const mergedRealScansBySource = {};
  const mergedCheckoutsBySource = {};

  for (const dateStr of daysList) {
    const raw = rawDays[dateStr];
    if (!raw) continue;
    pageviews += Number(raw.pageviews || 0);
    dauSum += Array.isArray(raw.visitorHashes) ? raw.visitorHashes.length : 0;
    botHits += Number(raw.botHits || 0);
    const ev = raw.events || {};
    scansTotal += Number(ev.scansTotal || 0);
    checkoutsStarted += Number(ev.checkoutsStarted || 0);
    paidConversions += Number(ev.paidConversions || 0);
    aiReviews += Number(ev.aiReviews || 0);
    shortLinkClicks += Number(ev.shortLinkClicks || 0);
    for (const [k, v] of Object.entries(raw.sources || {})) {
      mergedSources[k] = Number(mergedSources[k] || 0) + Number(v || 0);
    }
    for (const [k, v] of Object.entries(raw.pages || {})) {
      mergedPages[k] = Number(mergedPages[k] || 0) + Number(v || 0);
    }
    for (const [k, v] of Object.entries(raw.scansBySource || {})) {
      mergedScansBySource[k] = Number(mergedScansBySource[k] || 0) + Number(v || 0);
    }
    for (const [k, v] of Object.entries(raw.realScansBySource || {})) {
      mergedRealScansBySource[k] = Number(mergedRealScansBySource[k] || 0) + Number(v || 0);
    }
    for (const [k, v] of Object.entries(raw.checkoutsBySource || {})) {
      mergedCheckoutsBySource[k] = Number(mergedCheckoutsBySource[k] || 0) + Number(v || 0);
    }
  }

  return {
    days: daysList.length,
    pageviews,
    dauSum,
    avgDau: daysList.length ? Number((dauSum / daysList.length).toFixed(1)) : 0,
    botHits,
    scansTotal,
    checkoutsStarted,
    paidConversions,
    aiReviews,
    shortLinkClicks,
    topSources: topEntries(mergedSources, 12),
    topPages: topEntries(mergedPages, 12),
    scansBySource: topEntries(mergedScansBySource, 12),
    realScansBySource: topEntries(mergedRealScansBySource, 12),
    checkoutsBySource: topEntries(mergedCheckoutsBySource, 12),
  };
}

export function getMetricsSummary(days = 30) {
  const s = ensureState();
  const clamped = Math.max(1, Math.min(MAX_DAYS, Math.floor(Number(days) || 30)));
  const dailyDates = dateListEndingToday(clamped);
  const daily = dailyDates.map((d) => summarizeSingleDay(d, s.days[d]));
  const todayStr = currentUtcDate();
  const todaySummary = summarizeSingleDay(todayStr, s.days[todayStr]);
  const last7d = aggregateWindow(dateListEndingToday(7), s.days);
  const last30d = aggregateWindow(dateListEndingToday(30), s.days);
  const allDates = Object.keys(s.days).sort();
  const allTime = aggregateWindow(allDates, s.days);

  return {
    generatedAt: new Date().toISOString(),
    storage: getStorageInfo(),
    today: {
      ...todaySummary,
      topSources: todaySummary.sources,
      topPages: todaySummary.pages,
    },
    last7d,
    last30d,
    allTime,
    window: aggregateWindow(dailyDates, s.days),
    daily,
  };
}

function csvCell(val) {
  const str = String(val ?? '');
  if (/[",\n\r]/.test(str)) return `"${str.replace(/"/g, '""')}"`;
  return str;
}

export function formatMetricsCsv(days = 90) {
  const s = ensureState();
  const clamped = Math.max(1, Math.min(MAX_DAYS, Math.floor(Number(days) || 90)));
  const dates = dateListEndingToday(clamped);
  const lines = [
    'date,dau,pageviews,scans,checkouts_started,paid_conversions,ai_reviews,shortlink_clicks,bot_hits,top_source',
  ];
  for (const dateStr of dates) {
    const row = summarizeSingleDay(dateStr, s.days[dateStr]);
    lines.push([
      row.date,
      row.dau,
      row.pageviews,
      row.scansTotal,
      row.checkoutsStarted,
      row.paidConversions,
      row.aiReviews,
      row.shortLinkClicks,
      row.botHits,
      row.topSource,
    ].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}
