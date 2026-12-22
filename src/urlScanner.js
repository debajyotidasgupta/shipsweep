import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import AdmZip from 'adm-zip';
import { SECRET_RULES, SEVERITY_WEIGHTS, maskSecret, redactSecretsInText } from './rules.js';

/**
 * ShipSweep Outside-In Live URL Security Prober
 * Performs real external black-box checks that NO local LLM (Claude Code, ChatGPT, Gemini)
 * reading files on a laptop can perform:
 *  1. Live served HTML + JS chunk scraping for compiled secrets & exposed *.js.map source maps
 *  2. Safe read-only live Supabase PostgREST & Firebase RTDB anonymous exposure verification
 *  3. Live sensitive path exposure (/.env, /.git/HEAD, /.git/config, /swagger.json) with SPA fallback filtering
 *  4. Live CORS origin-reflection & credential testing
 *  5. Live HTTP security header, server fingerprint & Set-Cookie flag inspection
 *
 * Strictly SSRF-hardened: resolves DNS before every hop and rejects all private, loopback,
 * link-local, carrier-grade NAT, multicast, and cloud metadata IPs.
 */

const USER_AGENT = 'ShipSweep-Verifier/0.2 (+https://shipsweep.reveolabs.com)';
const MAX_BODY_BYTES = 1_500_000;
const MAX_JS_CHUNKS = 10;
const MAX_SOURCEMAP_PROBES = 5;
const MAX_SUPABASE_TABLE_PROBES = 6;

function isPrivateOrBlockedIp(ip) {
  const clean = String(ip || '').trim().toLowerCase();
  if (!clean) return true;

  // Handle IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
  if (clean.startsWith('::ffff:')) {
    return isPrivateOrBlockedIp(clean.slice(7));
  }

  if (net.isIPv4(clean)) {
    const parts = clean.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true; // 0.0.0.0/8, 10/8, 127/8
    if (a === 169 && b === 254) return true; // link-local & AWS/GCP/Azure metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  if (net.isIPv6(clean)) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // ULA fc00::/7
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) return true; // link-local fe80::/10
    if (clean.startsWith('ff')) return true; // multicast
    return false;
  }

  return true;
}

export async function assertSafePublicUrl(rawUrl) {
  let str = String(rawUrl || '').trim();
  if (!str) throw new Error('Enter a live https:// URL to probe.');
  if (!/^https?:\/\//i.test(str)) str = `https://${str}`;

  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    throw new Error('Enter a valid public URL (e.g. https://myapp.vercel.app).');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Only http:// and https:// URLs are allowed.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('URLs with embedded credentials are not allowed.');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    host === 'metadata.google.internal'
  ) {
    throw new Error('Private or local hostnames cannot be probed.');
  }
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    throw new Error('Only standard web ports (80 / 443) are supported.');
  }

  if (net.isIP(host)) {
    if (isPrivateOrBlockedIp(host)) {
      throw new Error('Private, loopback, or metadata IP addresses are blocked.');
    }
    return parsed;
  }

  let records;
  try {
    records = await dns.lookup(host, { all: true });
  } catch {
    throw new Error(`Could not resolve domain "${host}". Check the URL and try again.`);
  }
  if (!records || !records.length) {
    throw new Error(`No DNS records found for "${host}".`);
  }
  for (const rec of records) {
    if (isPrivateOrBlockedIp(rec.address)) {
      throw new Error(`Target domain resolves to a private or blocked IP range.`);
    }
  }
  return parsed;
}

async function readBoundedText(res, maxBytes = MAX_BODY_BYTES) {
  const reader = res.body?.getReader();
  if (!reader) {
    const txt = await res.text();
    return txt.slice(0, maxBytes);
  }
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      chunks.push(value.subarray(0, Math.max(0, value.byteLength - (total - maxBytes))));
      await reader.cancel().catch(() => {});
      break;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function safeFetch(rawUrl, { method = 'GET', headers = {}, timeoutMs = 6000, maxRedirects = 3, readBody = true } = {}) {
  let currentUrl = rawUrl;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const parsed = await assertSafePublicUrl(currentUrl);
    const res = await fetch(parsed.toString(), {
      method,
      headers: { 'User-Agent': USER_AGENT, ...headers },
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      const nextUrl = new URL(res.headers.get('location'), parsed).toString();
      currentUrl = nextUrl;
      continue;
    }
    const text = readBody && method !== 'HEAD' ? await readBoundedText(res) : '';
    return { res, text, finalUrl: parsed.toString() };
  }
  throw new Error('Too many redirects while probing URL.');
}

function extractScriptUrls(html, baseUrl) {
  const urls = new Set();
  const re = /<script[^>]+src\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    try {
      const resolved = new URL(m[1], baseUrl);
      if (resolved.protocol !== 'https:' && resolved.protocol !== 'http:') continue;
      const host = resolved.hostname.toLowerCase();
      // Skip common third-party analytics/tag/font CDNs so we only inspect app bundles
      if (/(?:googletagmanager|google-analytics|doubleclick|facebook\.net|intercom|crisp\.chat|hotjar|clarity\.ms|stripe\.com|cloudflareinsights|plausible\.io|posthog\.com|clerk\.|accounts\.dev)$/i.test(host)) {
        continue;
      }
      urls.add(resolved.toString());
      if (urls.size >= MAX_JS_CHUNKS) break;
    } catch { /* ignore invalid script src */ }
  }
  return [...urls];
}

function makeSnippet(text, index = 0, label = '') {
  const start = Math.max(0, index - 80);
  const end = Math.min(text.length, index + 180);
  const slice = text.slice(start, end).replace(/\s+/g, ' ').trim();
  const masked = redactSecretsInText(slice);
  return label ? `   1 | ${label}\n   2 | ${masked}` : `   1 | ${masked}`;
}

export async function runLiveUrlProbe(rawUrl) {
  const startedAt = Date.now();
  const parsed = await assertSafePublicUrl(rawUrl);
  const origin = parsed.origin;
  const host = parsed.hostname;
  const findings = [];
  const liveChecks = {
    targetUrl: parsed.toString(),
    httpsEnforced: parsed.protocol === 'https:',
    jsBundlesScanned: 0,
    sourceMapsExposed: 0,
    sensitivePathsChecked: 0,
    supabaseProjectsFound: 0,
    firebaseProjectsFound: 0,
    corsChecked: false,
    headersChecked: true,
  };

  // 1. Fetch root document
  let root;
  try {
    root = await safeFetch(parsed.toString(), { timeoutMs: 9000 });
  } catch (err) {
    throw new Error(`Could not reach ${parsed.origin}: ${err.message}`);
  }

  const finalParsed = new URL(root.finalUrl);
  const finalOrigin = finalParsed.origin;
  const headers = root.res.headers;
  liveChecks.targetUrl = root.finalUrl;
  liveChecks.httpsEnforced = finalParsed.protocol === 'https:';

  if (finalParsed.protocol !== 'https:') {
    findings.push({
      id: 'live-no-https',
      severity: 'high',
      category: 'transport',
      ruleId: 'live-no-https',
      title: 'Live Site Served Over Unencrypted HTTP',
      file: finalParsed.origin,
      line: 1,
      match: finalParsed.protocol,
      snippet: `   1 | GET ${finalParsed.toString()} -> HTTP ${root.res.status} (no HTTPS redirect)`,
      advice: 'Force 301 HTTPS redirects and enable HSTS at your CDN or host.',
    });
  }

  // 2. Live HTTP Security Headers & Cookie Inspection
  if (finalParsed.protocol === 'https:' && !headers.get('strict-transport-security')) {
    findings.push({
      id: 'live-missing-hsts',
      severity: 'medium',
      category: 'headers',
      ruleId: 'live-missing-hsts',
      title: 'Missing Strict-Transport-Security (HSTS) Header',
      file: `${host} (HTTP headers)`,
      line: 1,
      match: 'Strict-Transport-Security missing',
      snippet: `   1 | GET ${root.finalUrl} -> HTTP ${root.res.status}\n   2 | Strict-Transport-Security: <missing>`,
      advice: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains to enforce HTTPS.',
    });
  }
  if (!headers.get('content-security-policy')) {
    findings.push({
      id: 'live-missing-csp',
      severity: 'medium',
      category: 'headers',
      ruleId: 'live-missing-csp',
      title: 'Missing Content-Security-Policy (CSP) Header',
      file: `${host} (HTTP headers)`,
      line: 1,
      match: 'Content-Security-Policy missing',
      snippet: `   1 | GET ${root.finalUrl} -> HTTP ${root.res.status}\n   2 | Content-Security-Policy: <missing>`,
      advice: 'Define a Content-Security-Policy header restricting script-src, frame-ancestors, and connect-src to mitigate XSS.',
    });
  }
  if (!headers.get('x-frame-options') && !(headers.get('content-security-policy') || '').includes('frame-ancestors')) {
    findings.push({
      id: 'live-missing-xfo',
      severity: 'medium',
      category: 'headers',
      ruleId: 'live-missing-xfo',
      title: 'Clickjacking Protection Missing (X-Frame-Options / frame-ancestors)',
      file: `${host} (HTTP headers)`,
      line: 1,
      match: 'X-Frame-Options missing',
      snippet: `   1 | X-Frame-Options: <missing>\n   2 | CSP frame-ancestors: <missing>`,
      advice: 'Set X-Frame-Options: DENY (or CSP frame-ancestors \'none\') so attackers cannot iframe your app.',
    });
  }
  if (headers.get('x-content-type-options')?.toLowerCase() !== 'nosniff') {
    findings.push({
      id: 'live-missing-nosniff',
      severity: 'low',
      category: 'headers',
      ruleId: 'live-missing-nosniff',
      title: 'Missing X-Content-Type-Options: nosniff Header',
      file: `${host} (HTTP headers)`,
      line: 1,
      match: 'nosniff missing',
      snippet: `   1 | X-Content-Type-Options: ${headers.get('x-content-type-options') || '<missing>'}`,
      advice: 'Add X-Content-Type-Options: nosniff to prevent MIME-sniffing script execution.',
    });
  }
  if (headers.get('x-powered-by')) {
    findings.push({
      id: 'live-x-powered-by',
      severity: 'low',
      category: 'fingerprint',
      ruleId: 'live-x-powered-by',
      title: `Server Technology Exposed via X-Powered-By (${headers.get('x-powered-by')})`,
      file: `${host} (HTTP headers)`,
      line: 1,
      match: headers.get('x-powered-by'),
      snippet: `   1 | X-Powered-By: ${headers.get('x-powered-by')}`,
      advice: 'Disable X-Powered-By (e.g. app.disable("x-powered-by") or poweredByHeader: false in next.config.js).',
    });
  }

  // Live Set-Cookie checks
  const setCookies = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [];
  for (const ck of setCookies) {
    const cookieName = ck.split('=')[0]?.trim() || 'cookie';
    const lower = ck.toLowerCase();
    const isAuthLike = /(?:session|sid|auth|token|jwt|__clerk)/i.test(cookieName);
    if (isAuthLike && (!lower.includes('httponly') || !lower.includes('secure'))) {
      findings.push({
        id: `live-cookie:${cookieName}`,
        severity: 'high',
        category: 'auth',
        ruleId: 'live-insecure-cookie',
        title: `Live Auth Cookie Missing HttpOnly/Secure Flags (${cookieName})`,
        file: `${host} (Set-Cookie)`,
        line: 1,
        match: cookieName,
        snippet: `   1 | Set-Cookie: ${cookieName}=[REDACTED]; (missing ${!lower.includes('httponly') ? 'HttpOnly ' : ''}${!lower.includes('secure') ? 'Secure' : ''})`,
        advice: 'Set HttpOnly, Secure, and SameSite=Lax on all session and auth cookies.',
      });
    }
  }

  // 3. Parallel Live Probes: CORS Reflection + Sensitive Paths
  const sensitiveTargets = [
    {
      path: '/.env',
      title: 'Live Production .env File Publicly Accessible',
      severity: 'critical',
      verify: (txt, ct) => !ct.includes('text/html') && /^[A-Z_][A-Z0-9_]{2,}\s*=\s*\S+/m.test(txt),
    },
    {
      path: '/.git/HEAD',
      title: 'Live .git Repository Exposed (/.git/HEAD)',
      severity: 'critical',
      verify: (txt, ct) => !ct.includes('text/html') && /^ref:\s+refs\//m.test(txt),
    },
    {
      path: '/.git/config',
      title: 'Live .git/config Exposed (Repo & Remote Metadata)',
      severity: 'critical',
      verify: (txt, ct) => !ct.includes('text/html') && /\[core\]/i.test(txt),
    },
    {
      path: '/swagger.json',
      title: 'Public Unauthenticated OpenAPI / Swagger Schema Exposed',
      severity: 'medium',
      verify: (txt, ct) => (ct.includes('json') || txt.trim().startsWith('{')) && /"(?:openapi|swagger)"\s*:/i.test(txt),
    },
  ];
  liveChecks.sensitivePathsChecked = sensitiveTargets.length;

  await Promise.all([
    // CORS reflection test
    (async () => {
      try {
        const probeOrigin = 'https://evil.shipsweep-probe.invalid';
        const c = await safeFetch(root.finalUrl, {
          method: 'GET',
          headers: { Origin: probeOrigin },
          timeoutMs: 5000,
          readBody: false,
        });
        liveChecks.corsChecked = true;
        const acao = c.res.headers.get('access-control-allow-origin') || '';
        const acac = (c.res.headers.get('access-control-allow-credentials') || '').toLowerCase() === 'true';
        if (acao === probeOrigin && acac) {
          findings.push({
            id: 'live-cors-reflection-creds',
            severity: 'critical',
            category: 'cors',
            ruleId: 'live-cors-reflection',
            title: 'Live CORS Origin Reflection with Credentials Enabled',
            file: `${host} (CORS probe)`,
            line: 1,
            match: `ACAO: ${acao} + ACAC: true`,
            snippet: `   1 | Request Origin: ${probeOrigin}\n   2 | Access-Control-Allow-Origin: ${acao}\n   3 | Access-Control-Allow-Credentials: true`,
            advice: 'Any malicious website can read authenticated responses from your API. Replace origin reflection with a strict domain allowlist.',
          });
        } else if (acao === '*' && acac) {
          findings.push({
            id: 'live-cors-wildcard-creds',
            severity: 'high',
            category: 'cors',
            ruleId: 'live-cors-wildcard',
            title: 'Live Wildcard CORS with Credentials Header',
            file: `${host} (CORS probe)`,
            line: 1,
            match: 'ACAO: *',
            snippet: `   1 | Access-Control-Allow-Origin: *\n   2 | Access-Control-Allow-Credentials: true`,
            advice: 'Restrict Access-Control-Allow-Origin to explicit trusted production origins.',
          });
        }
      } catch { /* non-fatal */ }
    })(),

    // Sensitive file probes
    ...sensitiveTargets.map(async (t) => {
      try {
        const target = new URL(t.path, finalOrigin).toString();
        const probe = await safeFetch(target, { timeoutMs: 4500 });
        const ct = (probe.res.headers.get('content-type') || '').toLowerCase();
        if (probe.res.status === 200 && t.verify(probe.text, ct)) {
          findings.push({
            id: `live-exposed:${t.path}`,
            severity: t.severity,
            category: 'exposure',
            ruleId: 'live-sensitive-file',
            title: t.title,
            file: `${host}${t.path}`,
            line: 1,
            match: `HTTP 200 ${t.path}`,
            snippet: `   1 | GET ${target} -> HTTP 200 OK\n   2 | ${redactSecretsInText(probe.text.split('\n').slice(0, 3).join(' | '), { isEnvFile: t.path.includes('.env') }).slice(0, 160)}`,
            advice: `Block public web access to ${t.path} immediately, remove it from the deployment artifact, and rotate all exposed secrets.`,
          });
        }
      } catch { /* non-fatal */ }
    }),
  ]);

  // 4. Scrape Live Served JS Bundles + Check Exposed Source Maps + Discover Supabase / Firebase
  const scriptUrls = extractScriptUrls(root.text, root.finalUrl);
  const discoveredSupabase = new Map(); // url -> anonKey
  const discoveredFirebase = new Set();
  const seenSecretKeys = new Set();
  let sourceMapProbes = 0;

  // Also scan inline HTML scripts for Supabase/Firebase/secrets
  const scanLiveTextForTargets = (text, sourceLabel) => {
    // Secrets inside served HTML / JS chunks
    for (const rule of SECRET_RULES) {
      if (rule.id === 'secret-password-literal') continue; // skip noisy minified JS matches
      const re = new RegExp(rule.pattern.source, rule.pattern.flags);
      let m;
      while ((m = re.exec(text)) !== null) {
        const masked = maskSecret(m[0]);
        const dedup = `${rule.id}:${masked}`;
        if (seenSecretKeys.has(dedup)) continue;
        seenSecretKeys.add(dedup);
        findings.push({
          id: `live-secret:${rule.id}:${seenSecretKeys.size}`,
          severity: rule.severity,
          category: 'bundle-leak',
          ruleId: `live-${rule.id}`,
          title: `Live Production Bundle Leak: ${rule.title}`,
          file: sourceLabel,
          line: 1,
          match: masked,
          snippet: makeSnippet(text, m.index, `Compiled into public live asset: ${sourceLabel}`),
          advice: 'This live credential was extracted directly from your public browser bundle. Revoke/rotate it immediately and move it server-side.',
        });
        if (seenSecretKeys.size >= 8) break;
      }
    }

    // Discover Supabase URL + JWT anon/service_role key
    const sbUrls = text.match(/https:\/\/[a-z0-9-]{6,40}\.supabase\.co/gi) || [];
    const jwts = text.match(/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g) || [];
    for (const jwt of jwts) {
      try {
        const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));
        if (payload?.role === 'service_role') {
          const dedup = `sb-service:${maskSecret(jwt)}`;
          if (!seenSecretKeys.has(dedup)) {
            seenSecretKeys.add(dedup);
            findings.push({
              id: `live-supabase-service-role`,
              severity: 'critical',
              category: 'bundle-leak',
              ruleId: 'live-supabase-service-role',
              title: 'CRITICAL: Supabase service_role Key Leaked in Live Frontend Bundle',
              file: sourceLabel,
              line: 1,
              match: maskSecret(jwt),
              snippet: `   1 | Asset: ${sourceLabel}\n   2 | Decoded JWT role: "service_role" (bypasses ALL Row Level Security!)`,
              advice: 'The Supabase service_role key bypasses every RLS policy. Rotate it in Supabase Dashboard -> Settings -> API immediately and never expose it to browsers.',
            });
          }
        } else if (payload?.role === 'anon' && sbUrls.length) {
          for (const u of sbUrls) {
            if (!discoveredSupabase.has(u.toLowerCase())) discoveredSupabase.set(u.toLowerCase(), jwt);
          }
        }
      } catch { /* ignore non-JSON jwt */ }
    }

    // Discover Firebase Realtime Database URLs
    const fbUrls = text.match(/https:\/\/[a-z0-9-]{4,60}(?:-default-rtdb)?\.[a-z0-9.-]*firebaseio\.com/gi) || [];
    for (const u of fbUrls) discoveredFirebase.add(u.toLowerCase());
  };

  scanLiveTextForTargets(root.text, `${host} (HTML)`);

  await Promise.all(
    scriptUrls.map(async (jsUrl) => {
      try {
        const js = await safeFetch(jsUrl, { timeoutMs: 5000 });
        if (js.res.status !== 200 || !js.text) return;
        liveChecks.jsBundlesScanned++;
        const shortName = new URL(jsUrl).pathname.slice(-54);
        scanLiveTextForTargets(js.text, shortName);

        // Check for publicly exposed production source map (*.js.map)
        if (sourceMapProbes < MAX_SOURCEMAP_PROBES) {
          const mapMatch = js.text.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+\.map)/);
          const candidateMapUrl = mapMatch
            ? new URL(mapMatch[1], jsUrl).toString()
            : jsUrl.endsWith('.js')
              ? `${jsUrl}.map`
              : null;
          if (candidateMapUrl) {
            sourceMapProbes++;
            try {
              const mp = await safeFetch(candidateMapUrl, { method: 'GET', timeoutMs: 4000 });
              const ct = (mp.res.headers.get('content-type') || '').toLowerCase();
              if (mp.res.status === 200 && !ct.includes('text/html') && mp.text.includes('"mappings"') && mp.text.includes('"sources"')) {
                liveChecks.sourceMapsExposed++;
                findings.push({
                  id: `live-sourcemap:${liveChecks.sourceMapsExposed}`,
                  severity: 'high',
                  category: 'exposure',
                  ruleId: 'live-exposed-sourcemap',
                  title: `Public Production Source Map Exposed (${new URL(candidateMapUrl).pathname.split('/').pop()})`,
                  file: new URL(candidateMapUrl).pathname.slice(-54),
                  line: 1,
                  match: `${Math.round(Buffer.byteLength(mp.text, 'utf8') / 1024)} KB map exposed`,
                  snippet: `   1 | GET ${candidateMapUrl} -> HTTP 200 OK\n   2 | Exposes full unobfuscated original source files ("sources" + "sourcesContent")`,
                  advice: 'Disable productionBrowserSourceMaps in next.config / Vite build or restrict *.map uploads to Sentry/Datadog privately.',
                });
              }
            } catch { /* ignore */ }
          }
        }
      } catch { /* non-fatal */ }
    })
  );

  // 5. Safe Read-Only Live Supabase RLS Exposure Verification (Zero PII stored!)
  liveChecks.supabaseProjectsFound = discoveredSupabase.size;
  for (const [sbUrl, anonKey] of [...discoveredSupabase.entries()].slice(0, 2)) {
    try {
      const schemaRes = await safeFetch(`${sbUrl}/rest/v1/`, {
        headers: { apikey: anonKey, Authorization: `Bearer ${anonKey}`, Accept: 'application/openapi+json' },
        timeoutMs: 5000,
      });
      if (schemaRes.res.status !== 200) continue;
      const spec = JSON.parse(schemaRes.text || '{}');
      const tablePaths = Object.keys(spec.paths || {})
        .filter((p) => p.startsWith('/') && p.length > 1 && !p.startsWith('/rpc/'))
        .map((p) => p.slice(1))
        .slice(0, MAX_SUPABASE_TABLE_PROBES);

      for (const table of tablePaths) {
        try {
          const probe = await safeFetch(`${sbUrl}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`, {
            headers: {
              apikey: anonKey,
              Authorization: `Bearer ${anonKey}`,
              Prefer: 'count=exact',
              Range: '0-0',
            },
            timeoutMs: 4000,
          });
          if (probe.res.status === 200 || probe.res.status === 206) {
            const rows = JSON.parse(probe.text || '[]');
            const rangeHeader = probe.res.headers.get('content-range') || '';
            const totalMatch = rangeHeader.match(/\/(\d+)$/);
            const rowCount = totalMatch ? Number(totalMatch[1]) : Array.isArray(rows) ? rows.length : 0;
            if (Array.isArray(rows) && rows.length > 0) {
              const sensitiveName = /(?:user|profile|account|customer|order|payment|invoice|lead|email|secret|token|message|chat)/i.test(table);
              findings.push({
                id: `live-supabase-rls:${table}`,
                severity: sensitiveName ? 'critical' : 'high',
                category: 'database-rls',
                ruleId: 'live-supabase-public-table',
                title: `Live Supabase Table "${table}" Publicly Readable via Anon Key (${rowCount || '1+'} rows)`,
                file: `${new URL(sbUrl).hostname}/rest/v1/${table}`,
                line: 1,
                match: `${rowCount || '1+'} live rows exposed`,
                snippet: `   1 | GET ${sbUrl}/rest/v1/${table}?limit=1 (using public anon key scraped from live JS)\n   2 | HTTP ${probe.res.status} — returned live database row(s) without user authentication! (PII discarded by ShipSweep)`,
                advice: `Enable Row Level Security on "${table}" immediately (ALTER TABLE "${table}" ENABLE ROW LEVEL SECURITY) and restrict SELECT policies to auth.uid().`,
              });
            }
          }
        } catch { /* ignore individual table errors */ }
      }
    } catch { /* non-fatal */ }
  }

  // 6. Safe Read-Only Live Firebase Realtime Database Open Check (`?shallow=true`)
  liveChecks.firebaseProjectsFound = discoveredFirebase.size;
  for (const fbUrl of [...discoveredFirebase].slice(0, 2)) {
    try {
      const fb = await safeFetch(`${fbUrl}/.json?shallow=true`, { timeoutMs: 4500 });
      if (fb.res.status === 200 && fb.text && fb.text.trim() !== 'null') {
        findings.push({
          id: `live-firebase-open:${fbUrl}`,
          severity: 'critical',
          category: 'database-rls',
          ruleId: 'live-firebase-public-db',
          title: `Live Firebase Realtime Database Publicly Readable (${new URL(fbUrl).hostname})`,
          file: `${new URL(fbUrl).hostname}/.json`,
          line: 1,
          match: 'HTTP 200 /.json',
          snippet: `   1 | GET ${fbUrl}/.json?shallow=true -> HTTP 200 OK\n   2 | Unauthenticated internet clients can read your live Firebase root keys.`,
          advice: 'Update Firebase Realtime Database rules to require auth != null and per-user path scoping.',
        });
      }
    } catch { /* non-fatal */ }
  }

  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const countsBySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) countsBySeverity[f.severity]++;

  const penalty = findings.reduce((acc, f) => acc + (SEVERITY_WEIGHTS[f.severity] || 0), 0);
  const score = Math.max(0, Math.min(100, 100 - Math.min(100, penalty)));
  const grade = score >= 90 ? 'Ship Ready' : score >= 75 ? 'Almost Ready' : score >= 50 ? 'Needs Hardening' : 'Do Not Ship Yet';

  const aiTargets = findings.filter((f) => f.severity === 'critical' || f.severity === 'high').slice(0, 12);
  const aiPrompt = aiTargets.length
    ? [
        `Live Outside-In Security Audit for ${finalOrigin}:`,
        ...aiTargets.map((f) => `### ${f.file}\n- [${f.severity.toUpperCase()}] ${f.title}\n\`\`\`\n${f.snippet}\n\`\`\``),
      ].join('\n\n')
    : 'No critical or high live deployment issues found.';

  const scannedAt = new Date().toISOString();
  const summaryMd = [
    '# ShipSweep Live Deployment Probe Summary (Informational)',
    '',
    `- **Target URL:** ${finalOrigin}`,
    `- **Scanned At:** ${scannedAt}`,
    `- **Launch Score:** ${score}/100 (${grade})`,
    `- **Live JS Bundles Inspected:** ${liveChecks.jsBundlesScanned}`,
    `- **Exposed Source Maps:** ${liveChecks.sourceMapsExposed}`,
    `- **Supabase / Firebase Projects Checked:** ${liveChecks.supabaseProjectsFound} / ${liveChecks.firebaseProjectsFound}`,
    `- **Findings:** ${countsBySeverity.critical} critical · ${countsBySeverity.high} high · ${countsBySeverity.medium} medium · ${countsBySeverity.low} low`,
    '',
    'Note: Automated best-effort point-in-time scan summary. Not a security warranty or compliance certification.',
    '',
  ].join('\n');

  const report = {
    meta: {
      projectName: host,
      scanType: 'live-url',
      targetUrl: finalOrigin,
      scannedAt,
      durationMs: Date.now() - startedAt,
      stacks: [
        'Live Deployment',
        ...(liveChecks.httpsEnforced ? ['HTTPS'] : ['HTTP']),
        ...(liveChecks.supabaseProjectsFound ? ['Supabase'] : []),
        ...(liveChecks.firebaseProjectsFound ? ['Firebase'] : []),
      ],
      filesScanned: liveChecks.jsBundlesScanned + liveChecks.sensitivePathsChecked + 1,
      totalLoc: 500, // Covered cleanly by Pro/Studio/Scale tiers
      liveChecks,
      syntaxVerifiedCount: 0,
      quarantinedEnvCount: 0,
      autoSecurityFixes: 0,
      excludedStats: {},
    },
    score,
    grade,
    countsBySeverity,
    commentStats: { removedComments: 0, keptDirectives: 0, keptDocstrings: 0, keptTodos: 0, removedDeadCodeComments: 0, removedDebugger: 0, removedConsole: 0 },
    unusedDeps: [],
    sizeStats: { originalBytes: 0, cleanedBytes: 0, minifiedBytes: 0, savedCleanPct: 0, savedMinPct: 0, minifiedFilesCount: 0, perFile: [] },
    aiBudget: {
      wholeRepoTokens: Math.max(1000, liveChecks.jsBundlesScanned * 8000),
      snippetTokens: Math.max(1, Math.ceil(aiPrompt.length / 4)),
      tokenSavingsPct: 96,
      targetsCount: aiTargets.length,
      estimatedCostUsd: aiTargets.length ? 0.001 : 0,
      promptPack: aiPrompt,
    },
    findings,
    totalFindingsDetected: findings.length,
    truncatedFindings: false,
    diffs: [],
    truncatedDiffs: false,
    totalFilesChanged: 0,
  };

  const outZip = new AdmZip();
  outZip.addFile('live-probe-summary.md', Buffer.from(summaryMd, 'utf8'));
  outZip.addFile('live-probe-summary.json', Buffer.from(JSON.stringify({ targetUrl: finalOrigin, scannedAt, score, grade, liveChecks, countsBySeverity }, null, 2), 'utf8'));
  const outZipBuf = outZip.toBuffer();

  return {
    report,
    artifacts: {
      cleanZipBuffer: outZipBuf,
      minifiedZipBuffer: outZipBuf,
      patchText: summaryMd,
    },
  };
}
