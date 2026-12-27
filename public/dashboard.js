const state = {
  file: null,
  scanId: null,
  report: null,
  unlocked: true,
  isSample: false,
  tier: null,
  billingInterval: 'annual',
  clerkReady: false,
  clerkEnabled: false,
  clerkUser: null,
  accountBilling: null,
  accountAiUsage: null,
  sevFilter: 'all',
  activeFindingIdx: 0,
  activeDiffIdx: 0,
};

const $ = (id) => document.getElementById(id);

const LS_REF = 'shipsweep_ref_v1';
function getPlanRank(planId) {
  const p = String(planId || '').toLowerCase();
  if (p === 'scale' || p === 'enterprise') return 3;
  if (p === 'studio' || p === 'agency') return 2;
  if (p === 'pro' || p === 'indie') return 1;
  return 0;
}
function getRequiredPlanId(tier) {
  const id = String(tier?.id || '').toLowerCase();
  if (id === 'scale') return 'scale';
  if (id === 'studio' || id === 'agency') return 'studio';
  return 'pro';
}
function captureRefFromUrl() {
  try {
    const r = new URLSearchParams(window.location.search).get('ref');
    if (r) {
      const clean = r.trim().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40);
      if (clean) localStorage.setItem(LS_REF, clean);
    }
  } catch { /* ignore */ }
}
function getSavedRef() {
  try { return localStorage.getItem(LS_REF) || ''; } catch { return ''; }
}
captureRefFromUrl();

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtBytes(bytes) {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtDateShort(iso) {
  if (!iso) return '';
  try {
    return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  } catch {
    return '';
  }
}

function getOptions() {
  return {
    stripComments: $('optStripComments').checked,
    keepDocstrings: $('optKeepDocstrings').checked,
    keepTodos: $('optKeepTodos').checked,
    stripConsole: $('optStripConsole').checked,
    stripDebugger: $('optFixGitignore').checked,
    fixGitignore: $('optFixGitignore').checked,
    minify: $('optMinify').checked,
  };
}

function setStatus(text, isError = false) {
  const el = $('statusMsg');
  if (!text) {
    el.hidden = true;
    return;
  }
  el.hidden = false;
  el.textContent = text;
  el.className = isError ? 'status-msg error' : 'status-msg';
}

function setProgress(stepIndex) {
  const rail = $('pipelineProgress');
  rail.hidden = false;
  rail.querySelectorAll('.pr-step').forEach((el, idx) => {
    el.classList.remove('active', 'done');
    if (idx < stepIndex) el.classList.add('done');
    else if (idx === stepIndex) el.classList.add('active');
  });
}

async function runWithProgress(requestFn) {
  setProgress(0);
  const t1 = setTimeout(() => setProgress(1), 150);
  const t2 = setTimeout(() => setProgress(2), 320);
  try {
    const data = await requestFn();
    clearTimeout(t1);
    clearTimeout(t2);
    setProgress(4);
    return data;
  } catch (err) {
    clearTimeout(t1);
    clearTimeout(t2);
    $('pipelineProgress').hidden = true;
    throw err;
  }
}

function highlightCode(raw) {
  const tokenRe =
    /(\/\/[^\n]*|#[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b(?:const|let|var|function|async|await|return|export|import|from|if|else|for|while|try|catch|new|class|def|True|False|None|debugger)\b|\b(?:eval|SELECT|INSERT|UPDATE|DELETE|subprocess|shell|dangerouslySetInnerHTML|readFileSync|pickle|loads|decode|createHash|rejectUnauthorized|httpOnly|secure)\b|\b\d+(?:\.\d+)?\b|\b[A-Za-z_$][\w$]*(?=\s*\())/g;

  let out = '';
  let last = 0;
  let m;
  while ((m = tokenRe.exec(raw)) !== null) {
    if (m.index > last) out += escapeHtml(raw.slice(last, m.index));
    const tok = m[0];
    const esc = escapeHtml(tok);
    if (tok.startsWith('//') || tok.startsWith('#') || tok.startsWith('/*')) {
      out += `<span class="sy-cm">${esc}</span>`;
    } else if (tok.startsWith('"') || tok.startsWith("'") || tok.startsWith('`')) {
      out += `<span class="sy-str">${esc}</span>`;
    } else if (/^(eval|SELECT|INSERT|UPDATE|DELETE|subprocess|shell|dangerouslySetInnerHTML|readFileSync|pickle|loads|decode|createHash|rejectUnauthorized|httpOnly|secure)$/.test(tok)) {
      out += `<span class="sy-hot">${esc}</span>`;
    } else if (/^(const|let|var|function|async|await|return|export|import|from|if|else|for|while|try|catch|new|class|def|True|False|None|debugger)$/.test(tok)) {
      out += `<span class="sy-kw">${esc}</span>`;
    } else if (/^\d/.test(tok)) {
      out += `<span class="sy-num">${esc}</span>`;
    } else {
      out += `<span class="sy-fn">${esc}</span>`;
    }
    last = tokenRe.lastIndex;
  }
  if (last < raw.length) out += escapeHtml(raw.slice(last));
  return out;
}

// ── Clerk Auth Headers & Account State ───────────────────────────────────────
async function getAuthHeaders(extra = {}) {
  const headers = { ...extra };
  try {
    if (window.Clerk?.session) {
      const token = await window.Clerk.session.getToken();
      if (token) headers.Authorization = `Bearer ${token}`;
    }
  } catch { /* ignore */ }
  try {
    const savedLic = (localStorage.getItem('shipsweep_license_key_v1') || '').trim();
    if (savedLic) headers['x-shipsweep-license'] = savedLic;
  } catch { /* ignore */ }
  return headers;
}

function recentStorageKey() {
  const uid = state.clerkUser?.id || 'anon';
  return `shipsweep_recent_${uid}_v1`;
}

function loadRecentSweeps() {
  try {
    const raw = localStorage.getItem(recentStorageKey());
    if (!raw) return [];
    const list = JSON.parse(raw);
    const cutoff = Date.now() - 24 * 60 * 60 * 1000;
    return Array.isArray(list) ? list.filter((x) => x.ts > cutoff).slice(0, 8) : [];
  } catch {
    return [];
  }
}

function saveRecentSweep(scanId, report, unlocked) {
  if (!scanId || !report) return;
  try {
    const existing = loadRecentSweeps().filter((x) => x.scanId !== scanId);
    existing.unshift({
      scanId,
      name: report.meta.projectName,
      score: report.score,
      files: report.meta.filesScanned,
      loc: report.meta.totalLoc,
      unlocked: Boolean(unlocked),
      ts: Date.now(),
    });
    localStorage.setItem(recentStorageKey(), JSON.stringify(existing.slice(0, 8)));
    renderRecentSweeps();
  } catch { /* ignore */ }
}

function renderRecentSweeps() {
  const list = loadRecentSweeps();
  const sec = $('dbRecentSection');
  const grid = $('dbRecentGrid');
  if (!list.length) {
    sec.hidden = true;
    return;
  }
  sec.hidden = false;
  grid.innerHTML = list
    .map(
      (item) => `
      <button type="button" class="db-rec-card" data-scan-id="${escapeHtml(item.scanId)}">
        <div class="db-rec-top">
          <span class="db-rec-name">${escapeHtml(item.name)}</span>
          <span class="db-rec-score">${item.score}/100</span>
        </div>
        <span class="db-rec-meta">${item.files} files · ${(item.loc || 0).toLocaleString()} LOC · ${item.unlocked ? 'Unlocked' : 'Preview'}</span>
      </button>`
    )
    .join('');

  grid.querySelectorAll('.db-rec-card').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.scanId;
      setStatus('Loading saved sweep...');
      try {
        const res = await fetch(`/api/scan/${encodeURIComponent(id)}`);
        if (!res.ok) {
          const pruned = loadRecentSweeps().filter((x) => x.scanId !== id);
          try { localStorage.setItem(recentStorageKey(), JSON.stringify(pruned)); } catch { /* ignore */ }
          renderRecentSweeps();
          throw new Error('That sweep expired. Upload your archive again to run a fresh scan.');
        }
        const data = await res.json();
        setStatus(`Loaded ${data.report.meta.projectName}.`);
        renderResults(data.scanId, data.report, { scroll: true, unlocked: data.unlocked, tier: data.tier, isSample: data.isSample });
        if (data.aiReview) renderAiResult(data.aiReview);
      } catch (err) {
        setStatus(err.message, true);
      }
    });
  });
}

$('dbClearRecentBtn')?.addEventListener('click', () => {
  try { localStorage.removeItem(recentStorageKey()); } catch { /* ignore */ }
  renderRecentSweeps();
});

function renderAccountUI() {
  const user = state.clerkUser;
  const billing = state.accountBilling;
  const usage = state.accountAiUsage;

  const authGate = $('dbAuthGate');
  const workspace = $('dbWorkspace');
  const navSignIn = $('dbNavSignInBtn');
  const navBilling = $('dbNavBillingBtn');
  const navSignOut = $('dbNavSignOutBtn');

  if (!user) {
    if (state.clerkEnabled && state.clerkReady) {
      authGate.hidden = false;
      workspace.hidden = true;
    } else {
      authGate.hidden = true;
      workspace.hidden = false;
    }
    navSignIn.hidden = !state.clerkReady;
    navBilling.hidden = true;
    navSignOut.hidden = true;
    return;
  }

  authGate.hidden = true;
  workspace.hidden = false;
  navSignIn.hidden = true;
  navBilling.hidden = false;
  navSignOut.hidden = false;

  const email = user.primaryEmailAddress?.emailAddress || user.firstName || 'Account';
  const greetingName = user.firstName || email.split('@')[0];
  $('dbGreeting').textContent = `Welcome back, ${greetingName}.`;
  $('dbNavUserEmail').textContent = email;

  const badge = $('dbNavPlanBadge');
  if (billing?.active) {
    badge.textContent = billing.planId.toUpperCase();
    badge.className = `acct-tier tier-${billing.planId}`;
    const tierName = billing.tier?.name || billing.planId.toUpperCase();
    const isAnnual = billing.interval === 'annual';
    $('dbKpiPlan').textContent = `${tierName} (${isAnnual ? 'Annual' : 'Monthly'})`;
    $('dbKpiPlanAction').textContent = 'Manage Plan →';
    $('dbKpiLoc').textContent = `${(billing.tier?.maxLoc || 10000).toLocaleString()} LOC`;
    $('dbKpiQuota').textContent = usage ? `${usage.remaining} / ${usage.limit} left` : `${billing.tier?.monthlyAiQuota || 25} / mo`;
    $('dbKpiQuotaSub').textContent = usage ? `${usage.used} used this month` : 'Resets monthly';
    $('dbKpiStatus').textContent = billing.subscription?.cancelAtPeriodEnd
      ? `Cancels ${fmtDateShort(billing.subscription.currentPeriodEnd)}`
      : billing.subscription?.currentPeriodEnd
        ? `Renews ${fmtDateShort(billing.subscription.currentPeriodEnd)}`
        : 'Active';
  } else {
    badge.textContent = 'FREE';
    badge.className = 'acct-tier';
    $('dbKpiPlan').textContent = 'Starter (Free)';
    $('dbKpiPlanAction').textContent = 'Upgrade Plan →';
    $('dbKpiLoc').textContent = 'Preview only';
    $('dbKpiQuota').textContent = '0 / 0 left';
    $('dbKpiQuotaSub').textContent = 'Included on paid plans';
    $('dbKpiStatus').textContent = 'No active plan';
  }

  if (!$('billingModal').hidden) renderBillingModalContent();
}

function setBillingModalNotice(msg, isError = false) {
  const el = $('bmNotice');
  if (!msg) { el.hidden = true; return; }
  el.hidden = false;
  el.textContent = msg;
  el.className = isError ? 'bm-notice error' : 'bm-notice';
}

function renderBillingModalContent() {
  const user = state.clerkUser;
  const billing = state.accountBilling;
  const usage = state.accountAiUsage;

  $('bmUserEmail').textContent = user?.primaryEmailAddress?.emailAddress || 'Signed in';
  const planName = $('bmPlanName');
  const statusPill = $('bmStatusPill');
  const planMeta = $('bmPlanMeta');
  const quotaWrap = $('bmQuotaWrap');
  const activeActions = $('bmActiveActions');
  const cancelBtn = $('bmCancelInitBtn');
  const resumeBtn = $('bmResumeBtn');
  const confirmBox = $('bmCancelConfirm');
  const upgradeGrid = $('bmUpgradeGrid');
  if (billing?.portalUrl) $('portalManageLink').href = billing.portalUrl;

  if (billing?.active && billing.subscription) {
    const sub = billing.subscription;
    const tierName = billing.tier?.name || 'Pro';
    const isAnnual = billing.interval === 'annual';
    const priceLabel = isAnnual ? `${billing.tier?.annualLabel}/year` : `${billing.tier?.monthlyLabel}/month`;
    planName.textContent = `${tierName} (${isAnnual ? 'Annual' : 'Monthly'})`;

    if (sub.cancelAtPeriodEnd) {
      statusPill.textContent = 'CANCELING';
      statusPill.className = 'bm-status-pill st-canceling';
      planMeta.textContent = `Auto-renewal is off. Full ${tierName} access remains active until ${fmtDateShort(sub.currentPeriodEnd) || 'the end of this billing period'}.`;
      cancelBtn.hidden = true;
      resumeBtn.hidden = false;
    } else {
      statusPill.textContent = 'ACTIVE';
      statusPill.className = 'bm-status-pill st-active';
      planMeta.textContent = `${priceLabel} · Up to ${(billing.tier?.maxLoc || 10000).toLocaleString()} source LOC per sweep.${sub.currentPeriodEnd ? ` Renews ${fmtDateShort(sub.currentPeriodEnd)}.` : ''}`;
      cancelBtn.hidden = false;
      resumeBtn.hidden = true;
    }
    confirmBox.hidden = true;
    activeActions.hidden = false;
    const curRank = getPlanRank(billing.planId);
    let hasHigherTier = false;
    upgradeGrid.querySelectorAll('.bm-sub-btn').forEach((btn) => {
      const higher = getPlanRank(btn.dataset.plan) > curRank;
      btn.hidden = !higher;
      if (higher) hasHigherTier = true;
    });
    upgradeGrid.hidden = !hasHigherTier;

    if (usage && usage.limit > 0) {
      quotaWrap.hidden = false;
      $('bmQuotaNums').textContent = `${usage.used} / ${usage.limit} used (${usage.remaining} left)`;
      $('bmQuotaFill').style.width = `${Math.min(100, Math.round((usage.used / usage.limit) * 100))}%`;
    } else {
      quotaWrap.hidden = true;
    }
  } else {
    planName.textContent = 'Starter (Free)';
    statusPill.textContent = 'FREE';
    statusPill.className = 'bm-status-pill';
    planMeta.textContent = 'Upgrade to unlock unlimited clean & minified ZIP exports and monthly Detailed AI Reviews.';
    activeActions.hidden = true;
    quotaWrap.hidden = true;
    confirmBox.hidden = true;
    upgradeGrid.querySelectorAll('.bm-sub-btn').forEach((btn) => { btn.hidden = false; });
    upgradeGrid.hidden = false;
  }
}

async function refreshAccountBilling({ fresh = false } = {}) {
  if (!state.clerkUser) return null;
  try {
    const res = await fetch(`/api/billing/me${fresh ? '?fresh=1' : ''}`, { headers: await getAuthHeaders() });
    if (!res.ok) return null;
    const data = await res.json();
    state.accountBilling = data.billing || null;
    state.accountAiUsage = data.aiUsage || null;
    renderAccountUI();
    return data;
  } catch {
    return null;
  }
}

function openBillingModal() {
  setBillingModalNotice('');
  $('billingModal').hidden = false;
  renderBillingModalContent();
  refreshAccountBilling({ fresh: true });
}

function closeBillingModal() {
  $('billingModal').hidden = true;
  $('bmCancelConfirm').hidden = true;
}

function openClerkSignIn() {
  if (!window.Clerk || !state.clerkReady) return;
  window.Clerk.openSignIn({
    appearance: {
      variables: { colorPrimary: '#0b0d21', colorDanger: '#e63e26', borderRadius: '0px' },
    },
  });
}

function hcTrack(eventName, props = {}) {
  try {
    window.__heycatch?.trackEvent?.(eventName, props);
  } catch { /* ignore */ }
}

async function startCheckout(plan, buttonEl = null) {
  if (state.clerkReady && !state.clerkUser) {
    openClerkSignIn();
    return;
  }
  const orig = buttonEl ? buttonEl.textContent : '';
  if (buttonEl) { buttonEl.disabled = true; buttonEl.textContent = 'Opening Checkout...'; }
  try {
    const coInterval = state.billingInterval;
    const coVal = typeof X_PLAN_PRICES !== 'undefined' ? X_PLAN_PRICES?.[plan]?.[coInterval] : undefined;
    hcTrack('checkout_started', { plan, interval: coInterval });
    if (typeof window.gtag === 'function') {
      const bc = {
        currency: 'USD',
        items: [{ item_id: `${plan}_${coInterval}`, item_name: `ShipSweep ${plan}`, item_category: 'Subscription', quantity: 1 }],
      };
      if (typeof coVal === 'number') bc.value = coVal;
      window.gtag('event', 'begin_checkout', bc);
    }
    const attachScanId = state.scanId && !state.isSample && !state.unlocked ? state.scanId : '';
    const endpoint = attachScanId ? `/api/scan/${encodeURIComponent(attachScanId)}/checkout` : '/api/checkout';
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ plan, interval: state.billingInterval, scanId: attachScanId, ref: getSavedRef() }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Checkout error');
const X_CONV_SENT_KEY = 'ss_x_conv_sent_ids';
const X_PLAN_PRICES = {
  pro: { name: 'Pro', monthly: 15.0, annual: 139.0 },
  studio: { name: 'Studio', monthly: 35.0, annual: 329.0 },
  scale: { name: 'Scale', monthly: 99.0, annual: 929.0 },
};

function trackXPurchaseConversion({ plan, interval, conversionId, email } = {}) {
  const convId = String(conversionId || '').trim();
  if (!convId || /^\{/.test(convId)) return false;

  try {
    const raw = localStorage.getItem(X_CONV_SENT_KEY);
    const sent = raw ? JSON.parse(raw) : [];
    if (Array.isArray(sent) && sent.includes(convId)) return false;
  } catch { /* ignore */ }

  const rawPlan = String(plan || '').trim().toLowerCase();
  const planId = Object.prototype.hasOwnProperty.call(X_PLAN_PRICES, rawPlan) ? rawPlan : 'pro';
  const billingInterval = String(interval || '').trim().toLowerCase() === 'monthly' ? 'monthly' : 'annual';
  const meta = X_PLAN_PRICES[planId];
  const priceUsd = meta[billingInterval];

  hcTrack('purchase_completed', {
    plan: planId,
    interval: billingInterval,
    value: priceUsd,
    currency: 'USD',
  });

  if (typeof window.gtag === 'function') {
    const emailAddr =
      String(email || '').trim() ||
      state.clerkUser?.primaryEmailAddress?.emailAddress ||
      state.clerkUser?.emailAddresses?.[0]?.emailAddress ||
      '';
    const gtagPayload = {
      transaction_id: convId,
      value: priceUsd,
      currency: 'USD',
      items: [
        {
          item_id: `${planId}_${billingInterval}`,
          item_name: `ShipSweep ${meta.name} (${billingInterval === 'monthly' ? 'Monthly' : 'Annual'})`,
          item_category: 'Subscription',
          price: priceUsd,
          quantity: 1,
        },
      ],
    };
    if (emailAddr) gtagPayload.user_data = { email_address: emailAddr };
    window.gtag('event', 'purchase', gtagPayload);
  }

  if (typeof window.twq !== 'function') return false;
  const emailAddress =
    String(email || '').trim() ||
    state.clerkUser?.primaryEmailAddress?.emailAddress ||
    state.clerkUser?.emailAddresses?.[0]?.emailAddress ||
    '';

  const payload = {
    value: priceUsd,
    currency: 'USD',
    contents: [
      {
        content_type: 'subscription',
        content_id: `${planId}_${billingInterval}`,
        content_name: `ShipSweep ${meta.name} (${billingInterval === 'monthly' ? 'Monthly' : 'Annual'})`,
        content_price: priceUsd,
        num_items: 1,
        content_group_id: planId,
      },
    ],
    conversion_id: convId,
  };
  if (emailAddress) payload.email_address = emailAddress;

  window.twq('event', 'tw-rocza-roe78', payload);

  try {
    const raw = localStorage.getItem(X_CONV_SENT_KEY);
    const prev = raw ? JSON.parse(raw) : [];
    const next = Array.isArray(prev) ? [...prev.filter((x) => x !== convId), convId].slice(-50) : [convId];
    localStorage.setItem(X_CONV_SENT_KEY, JSON.stringify(next));
  } catch { /* ignore */ }

  return true;
}

    if (data.alreadyUnlocked) {
      if (buttonEl) { buttonEl.disabled = false; buttonEl.textContent = orig; }
      closeBillingModal();
      await refreshAccountBilling({ fresh: true });
      if (data.upgraded) {
        const upgPlan = data.tier?.id || plan;
        const upgInterval = state.billingInterval;
        trackXPurchaseConversion({
          plan: upgPlan,
          interval: upgInterval,
          conversionId: `upgrade_${upgPlan}_${upgInterval}_${new Date().toISOString().slice(0, 10)}`,
        });
      }
      setStatus(
        data.upgraded
          ? `Plan upgraded cleanly to ${data.tier?.name || 'your new plan'} (prorated in-place, no duplicate billing).`
          : `Your ${data.tier?.name || ''} subscription already covers this plan.`.trim()
      );
      return;
    }
    window.location.href = data.url;
  } catch (err) {
    setStatus(err.message, true);
    if (buttonEl) { buttonEl.disabled = false; buttonEl.textContent = orig; }
  }
}

// ── Wire Billing & Auth Buttons ──────────────────────────────────────────────
$('dbNavSignInBtn')?.addEventListener('click', openClerkSignIn);
$('dbGateSignInBtn')?.addEventListener('click', openClerkSignIn);
$('dbNavBillingBtn')?.addEventListener('click', openBillingModal);
$('dbOpenBillingBtn')?.addEventListener('click', openBillingModal);
$('dbKpiPlanAction')?.addEventListener('click', openBillingModal);
$('bmCloseBtn')?.addEventListener('click', closeBillingModal);
$('billingModal')?.addEventListener('click', (e) => { if (e.target === $('billingModal')) closeBillingModal(); });

const doSignOut = async () => {
  try { if (window.Clerk) await window.Clerk.signOut(); } catch { /* ignore */ }
  window.__heycatch?.resetIdentity();
  window.location.href = '/';
};
$('dbNavSignOutBtn')?.addEventListener('click', doSignOut);
$('bmSignOutBtn')?.addEventListener('click', doSignOut);

$('bmRefreshBtn')?.addEventListener('click', async () => {
  setBillingModalNotice('Refreshing subscription status...');
  await refreshAccountBilling({ fresh: true });
  setBillingModalNotice('Subscription status updated.');
});

$('bmPortalBtn')?.addEventListener('click', async () => {
  const btn = $('bmPortalBtn');
  btn.disabled = true;
  try {
    const res = await fetch('/api/billing/portal', { method: 'POST', headers: await getAuthHeaders({ 'Content-Type': 'application/json' }) });
    const data = await res.json();
    if (data.url) window.open(data.url, '_blank', 'noopener');
  } finally {
    btn.disabled = false;
  }
});

$('bmCancelInitBtn')?.addEventListener('click', () => {
  const endDate = fmtDateShort(state.accountBilling?.subscription?.currentPeriodEnd);
  $('bmCancelConfirmText').textContent = endDate
    ? `Cancel automatic renewal? You will keep full access until ${endDate}.`
    : 'Cancel automatic renewal? You will keep full access until the end of your current billing cycle.';
  $('bmCancelConfirm').hidden = false;
});
$('bmCancelAbortBtn')?.addEventListener('click', () => { $('bmCancelConfirm').hidden = true; });
$('bmCancelConfirmBtn')?.addEventListener('click', async () => {
  const btn = $('bmCancelConfirmBtn');
  btn.disabled = true;
  try {
    const res = await fetch('/api/billing/cancel', { method: 'POST', headers: await getAuthHeaders({ 'Content-Type': 'application/json' }) });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Unable to cancel subscription.');
    state.accountBilling = data.billing;
    state.accountAiUsage = data.aiUsage;
    $('bmCancelConfirm').hidden = true;
    renderAccountUI();
    setBillingModalNotice('Subscription canceled. You keep access through the end of your paid period.');
  } catch (err) {
    setBillingModalNotice(err.message, true);
  } finally {
    btn.disabled = false;
  }
});

$('bmResumeBtn')?.addEventListener('click', async () => {
  const btn = $('bmResumeBtn');
  btn.disabled = true;
  try {
    const res = await fetch('/api/billing/resume', { method: 'POST', headers: await getAuthHeaders({ 'Content-Type': 'application/json' }) });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Unable to resume subscription.');
    state.accountBilling = data.billing;
    state.accountAiUsage = data.aiUsage;
    renderAccountUI();
    setBillingModalNotice('Subscription resumed! Automatic renewal is back on.');
  } catch (err) {
    setBillingModalNotice(err.message, true);
  } finally {
    btn.disabled = false;
  }
});

function setBillingInterval(interval) {
  const isAnnual = interval !== 'monthly';
  state.billingInterval = isAnnual ? 'annual' : 'monthly';

  const bmSw = $('bmBillingSwitch');
  const bmM = $('bmBtMonthly');
  const bmA = $('bmBtAnnual');
  if (bmSw) {
    bmSw.classList.toggle('annual', isAnnual);
    bmSw.setAttribute('aria-checked', String(isAnnual));
  }
  if (bmM) bmM.classList.toggle('active', !isAnnual);
  if (bmA) bmA.classList.toggle('active', isAnnual);

  if ($('bmUpgradeProBtn')) {
    $('bmUpgradeProBtn').textContent = isAnnual
      ? 'Upgrade to Pro ($11.58/mo · Billed $139/yr · 22% off)'
      : 'Upgrade to Pro ($15/mo · Cancel anytime)';
  }
  if ($('bmUpgradeStudioBtn')) {
    $('bmUpgradeStudioBtn').textContent = isAnnual
      ? 'Upgrade to Studio ($27.42/mo · Billed $329/yr · 22% off)'
      : 'Upgrade to Studio ($35/mo · Cancel anytime)';
  }
  if ($('bmUpgradeScaleBtn')) {
    $('bmUpgradeScaleBtn').textContent = isAnnual
      ? 'Upgrade to Scale ($77.42/mo · Billed $929/yr · 22% off)'
      : 'Upgrade to Scale ($99/mo · Cancel anytime)';
  }

  const unlockBtn = $('unlockBtn');
  if (unlockBtn && !state.unlocked) {
    if (state.report?.requiresEnterprise) {
      unlockBtn.textContent = 'Contact Sales (250k+ LOC) →';
    } else {
      const tid = getRequiredPlanId(state.tier);
      unlockBtn.textContent = tid === 'scale'
        ? (isAnnual ? 'Subscribe Scale ($77.42/mo · 22% off)' : 'Subscribe Scale ($99/mo)')
        : tid === 'studio'
          ? (isAnnual ? 'Subscribe Studio ($27.42/mo · 22% off)' : 'Subscribe Studio ($35/mo)')
          : (isAnnual ? 'Subscribe Pro ($11.58/mo · 22% off)' : 'Subscribe Pro ($15/mo)');
    }
  }
}

$('bmBillingSwitch')?.addEventListener('click', () => {
  setBillingInterval(state.billingInterval === 'annual' ? 'monthly' : 'annual');
});
$('bmBtMonthly')?.addEventListener('click', () => setBillingInterval('monthly'));
$('bmBtAnnual')?.addEventListener('click', () => setBillingInterval('annual'));

document.querySelectorAll('.bm-sub-btn').forEach((btn) => {
  btn.addEventListener('click', () => startCheckout(btn.dataset.plan || 'pro', btn));
});

// ── Drag & Drop Upload & GitHub Sweep ────────────────────────────────────────
const dropzone = $('dropzone');
const zipInput = $('zipInput');

function selectFile(file) {
  if (!file || !file.name.toLowerCase().endsWith('.zip')) {
    setStatus('Please choose a .zip archive of your repository.', true);
    return;
  }
  state.file = file;
  $('dzTitle').innerHTML = `Ready to sweep: <strong>${escapeHtml(file.name)}</strong> (${fmtBytes(file.size)})`;
  dropzone.classList.add('ready');
  $('scanZipBtn').disabled = false;
  setStatus('');
}

zipInput.addEventListener('change', (e) => selectFile(e.target.files[0]));
dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('dragover'); });
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
dropzone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropzone.classList.remove('dragover');
  selectFile(e.dataTransfer.files[0]);
});

$('scanZipBtn').addEventListener('click', async (e) => {
  e.preventDefault();
  e.stopPropagation();
  if (!state.file) return;
  setStatus(`Sweeping ${state.file.name}...`);
  try {
    const data = await runWithProgress(async () => {
      const fd = new FormData();
      fd.append('repo', state.file);
      Object.entries(getOptions()).forEach(([k, v]) => fd.append(k, String(v)));
      const res = await fetch('/api/scan/zip', {
        method: 'POST',
        headers: await getAuthHeaders(),
        body: fd,
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Scan failed');
      return json;
    });
    setStatus(
      data.unlockedByAccount
        ? `Swept & unlocked ${data.report.meta.projectName} automatically in ${data.report.meta.durationMs} ms.`
        : `Swept ${data.report.meta.projectName} in ${data.report.meta.durationMs} ms. Preview ready below.`
    );
    saveRecentSweep(data.scanId, data.report, data.unlocked);
    renderResults(data.scanId, data.report, { scroll: true, unlocked: data.unlocked !== false, tier: data.tier, isSample: false });
  } catch (err) {
    setStatus(err.message, true);
  }
});

async function triggerGithubScan() {
  const repoUrl = $('ghUrlInput').value.trim();
  if (!repoUrl) {
    setStatus('Paste a public GitHub repo URL or owner/repo first.', true);
    return;
  }
  setStatus(`Fetching & sweeping ${repoUrl}...`);
  try {
    const data = await runWithProgress(async () => {
      const res = await fetch('/api/scan/github', {
        method: 'POST',
        headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ ...getOptions(), repoUrl }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'GitHub sweep failed');
      return json;
    });
    setStatus(
      data.unlockedByAccount
        ? `Swept & unlocked ${data.report.meta.projectName} automatically in ${data.report.meta.durationMs} ms.`
        : `Swept ${data.report.meta.projectName} in ${data.report.meta.durationMs} ms. Preview ready below.`
    );
    saveRecentSweep(data.scanId, data.report, data.unlocked);
    renderResults(data.scanId, data.report, { scroll: true, unlocked: data.unlocked !== false, tier: data.tier, isSample: false });
  } catch (err) {
    setStatus(err.message, true);
  }
}

$('scanGhBtn')?.addEventListener('click', triggerGithubScan);
$('ghUrlInput')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') triggerGithubScan(); });

async function triggerLiveUrlProbe() {
  const url = $('liveUrlInput')?.value.trim();
  if (!url) {
    setStatus('Enter a live staging or production URL (e.g. https://myapp.vercel.app).', true);
    return;
  }
  setStatus(`Running outside-in live probe on ${url}...`);
  try {
    const data = await runWithProgress(async () => {
      const res = await fetch('/api/scan/url', {
        method: 'POST',
        headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ url }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Live URL probe failed');
      return json;
    });
    const lc = data.report?.meta?.liveChecks || {};
    setStatus(
      data.unlockedByAccount
        ? `Live probe unlocked automatically (${lc.jsBundlesScanned || 0} JS bundles, ${lc.sourceMapsExposed || 0} source maps, ${data.report.meta.durationMs} ms).`
        : `Live probe complete (${lc.jsBundlesScanned || 0} JS bundles, ${lc.sourceMapsExposed || 0} source maps, ${data.report.meta.durationMs} ms). Preview ready below.`
    );
    saveRecentSweep(data.scanId, data.report, data.unlocked);
    renderResults(data.scanId, data.report, { scroll: true, unlocked: data.unlocked !== false, tier: data.tier, isSample: false });
  } catch (err) {
    setStatus(err.message, true);
  }
}

$('scanUrlBtn')?.addEventListener('click', triggerLiveUrlProbe);
$('liveUrlInput')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') triggerLiveUrlProbe(); });

$('dbSampleBtn')?.addEventListener('click', async () => {
  setStatus('Running sample repository sweep...');
  try {
    const data = await runWithProgress(async () => {
      const res = await fetch('/api/scan/sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(getOptions()),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Sample scan failed');
      return json;
    });
    setStatus(`Sample sweep complete in ${data.report.meta.durationMs} ms.`);
    renderResults(data.scanId, data.report, { scroll: true, unlocked: true, tier: data.tier, isSample: true });
  } catch (err) {
    setStatus(err.message, true);
  }
});

$('unlockBtn')?.addEventListener('click', () => {
  if (state.report?.requiresEnterprise) {
    window.location.href = 'mailto:support@reveolabs.com?subject=ShipSweep%20Enterprise%20Quota';
    return;
  }
  const planId = getRequiredPlanId(state.tier);
  startCheckout(planId, $('unlockBtn'));
});

// ── Tabs & Findings / Diff / Sizes / AI Viewers ──────────────────────────────
document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    $(`panel-${btn.dataset.tab}`).classList.add('active');
  });
});

document.querySelectorAll('.chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    document.querySelectorAll('.chip').forEach((c) => c.classList.remove('active'));
    chip.classList.add('active');
    state.sevFilter = chip.dataset.sev;
    state.activeFindingIdx = 0;
    renderFindingsViewer();
  });
});

function getFilteredFindings() {
  if (!state.report) return [];
  return state.report.findings.filter((f) => state.sevFilter === 'all' || f.severity === state.sevFilter);
}

function buildCodeLinesHtml(finding) {
  if (!finding.snippet) {
    const fallback = finding.match
      ? `// Flagged token in ${finding.file}\n${finding.match}`
      : `// Reported at ${finding.file}:${finding.line}`;
    return `<div class="sv-code-line sv-line-hot"><span class="sv-ln">${finding.line}</span><span class="sv-lc">${highlightCode(fallback)}</span></div>`;
  }
  const rawLines = finding.snippet.split('\n');
  const parsed = rawLines.map((l) => {
    const m = l.match(/^\s*(\d+)\s*\|\s?(.*)$/);
    return m ? { num: Number(m[1]), text: m[2] } : { num: null, text: l };
  });
  const targetPos = parsed.findIndex((p) => p.num === finding.line);
  const slice =
    targetPos !== -1
      ? parsed.slice(Math.max(0, targetPos - 4), Math.min(parsed.length, targetPos + 6))
      : parsed.slice(0, 10);

  return slice
    .map((p) => {
      const isHot = p.num === finding.line;
      const display =
        finding.category === 'secrets' && isHot && finding.match
          ? p.text.replace(/(sk-(?:proj-|ant-)?|sk_live_|rk_live_|AKIA|ghp_|xox[baprs]-)[A-Za-z0-9_-]{8,}/g, '$1••••••••••••')
          : p.text;
      return `<div class="sv-code-line ${isHot ? 'sv-line-hot' : ''}"><span class="sv-ln">${p.num ?? ''}</span><span class="sv-lc">${highlightCode(display)}</span></div>`;
    })
    .join('');
}

function renderActiveFinding() {
  const list = getFilteredFindings();
  const stage = $('svInspector');
  if (!list.length) {
    stage.innerHTML = `<div class="finding-empty">No findings match this severity filter.</div>`;
    $('findingsVisibleCount').textContent = '0 / 0';
    return;
  }
  if (state.activeFindingIdx >= list.length) state.activeFindingIdx = 0;
  const f = list[state.activeFindingIdx];
  $('findingsVisibleCount').textContent = `${state.activeFindingIdx + 1} / ${list.length}`;
  $('svCrumb').textContent = `${f.file}:${f.line}`;

  if (f.redacted) {
    const planId = getRequiredPlanId(state.tier);
    const planLabel = state.report?.requiresEnterprise ? 'Enterprise' : planId === 'scale' ? 'Scale' : planId === 'studio' ? 'Studio' : 'Pro';
    stage.innerHTML = `
      <div class="sv-insp-head sv-animate">
        <div class="sv-insp-badges">
          <span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
          <span class="sv-cat">${escapeHtml(f.category || 'security')}</span>
        </div>
        <span class="sv-insp-loc">Locked on Free Tier</span>
      </div>
      <div class="sv-blur-wrap sv-animate">
        <div class="sv-blur-content">
          <h4 class="sv-insp-title">${escapeHtml(f.title)}</h4>
          <div class="sv-code-frame">
            <div class="sv-code-head"><span>${escapeHtml(f.file)}</span><span>LINE ••</span></div>
            <div class="sv-code-body">
              <div class="sv-code-line"><span class="sv-ln">1</span><span class="sv-lc">const handler = async (req, res) =&gt; {</span></div>
              <div class="sv-code-line sv-line-hot"><span class="sv-ln">2</span><span class="sv-lc">  // sensitive vulnerability details hidden</span></div>
              <div class="sv-code-line"><span class="sv-ln">3</span><span class="sv-lc">  return executeProtectedOperation(input);</span></div>
              <div class="sv-code-line"><span class="sv-ln">4</span><span class="sv-lc">};</span></div>
            </div>
          </div>
          <div class="sv-advice">
            <span class="sv-advice-tag">FIX</span>
            <p>Upgrade to reveal exact file paths, vulnerable lines, and drop-in fixes.</p>
          </div>
        </div>
        <div class="sv-blur-overlay">
          <strong>${escapeHtml(f.severity).toUpperCase()} vulnerability hidden on Free Tier</strong>
          <p>Subscribe to ${planLabel} to unblur Critical &amp; High issues, download clean ZIP exports, and run Detailed AI Review.</p>
          <button type="button" class="btn-vermilion btn-sm sv-unlock-inline">${state.report?.requiresEnterprise ? 'Contact Sales (250k+ LOC) →' : 'Unlock Critical &amp; High Findings →'}</button>
        </div>
      </div>`;
    stage.querySelector('.sv-unlock-inline')?.addEventListener('click', (e) => {
      if (state.report?.requiresEnterprise) {
        window.location.href = 'mailto:support@reveolabs.com?subject=ShipSweep%20Enterprise%20Quota';
        return;
      }
      startCheckout(planId, e.currentTarget);
    });
  } else {
    const codeRows = buildCodeLinesHtml(f);

    stage.innerHTML = `
      <div class="sv-insp-head sv-animate">
        <div class="sv-insp-badges">
          <span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
          <span class="sv-cat">${escapeHtml(f.category || 'check')}</span>
          ${f.isProofPreview ? '<span class="badge-proof">FREE PROOF PREVIEW</span>' : ''}
          ${f.autoFixable ? '<span class="badge-subtle">Auto-fixed in clean ZIP</span>' : ''}
        </div>
        <span class="sv-insp-loc">${escapeHtml(f.file)}:${f.line}</span>
      </div>
      <h4 class="sv-insp-title sv-animate">${escapeHtml(f.title.replace(/`/g, ''))}</h4>
      <div class="sv-code-frame sv-animate">
        <div class="sv-code-head"><span>${escapeHtml(f.file)}</span><span>LINE ${f.line}</span></div>
        <div class="sv-code-body">${codeRows}</div>
      </div>
      <div class="sv-advice sv-animate">
        <span class="sv-advice-tag">FIX</span>
        <p>${escapeHtml(f.advice || f.remediation || f.description || '')}</p>
      </div>`;
  }

  const railEl = $('findingsList');
  document.querySelectorAll('#findingsList .sv-row').forEach((row, idx) => {
    const isAct = idx === state.activeFindingIdx;
    row.classList.toggle('active', isAct);
    if (isAct && railEl) {
      const rTop = row.offsetTop;
      const rBot = rTop + row.offsetHeight;
      if (rTop < railEl.scrollTop) railEl.scrollTop = rTop - 8;
      else if (rBot > railEl.scrollTop + railEl.clientHeight) railEl.scrollTop = rBot - railEl.clientHeight + 8;
    }
  });
}

function renderFindingsViewer() {
  const list = getFilteredFindings();
  const rail = $('findingsList');
  if (!list.length) {
    rail.innerHTML = `<div class="finding-empty">Clean</div>`;
    rail.scrollTop = 0;
    renderActiveFinding();
    return;
  }
  rail.innerHTML = list
    .map(
      (f, idx) => `
      <button class="sv-row ${idx === state.activeFindingIdx ? 'active' : ''}" data-fidx="${idx}" type="button" role="option">
        <span class="sv-dot sv-dot-${escapeHtml(f.severity)}"></span>
        <span class="sv-row-main">
          <strong>${escapeHtml(f.title.replace(/`/g, ''))}</strong>
          <small>${escapeHtml(f.file)}:${f.line}</small>
        </span>
      </button>`
    )
    .join('');
  rail.querySelectorAll('.sv-row').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeFindingIdx = Number(btn.dataset.fidx);
      renderActiveFinding();
    });
  });
  rail.scrollTop = 0;
  renderActiveFinding();
}

$('svPrevBtn')?.addEventListener('click', () => {
  const list = getFilteredFindings();
  if (!list.length) return;
  state.activeFindingIdx = (state.activeFindingIdx - 1 + list.length) % list.length;
  renderActiveFinding();
});
$('svNextBtn')?.addEventListener('click', () => {
  const list = getFilteredFindings();
  if (!list.length) return;
  state.activeFindingIdx = (state.activeFindingIdx + 1) % list.length;
  renderActiveFinding();
});

function renderActiveDiff() {
  const container = $('diffsList');
  if (state.report?.diffsLocked) {
    $('diffCrumb').textContent = 'shipsweep.patch (Locked)';
    container.innerHTML = `
      <div class="sv-diff-locked">
        <strong>Unified Diff &amp; Clean Exports Locked</strong>
        <p>Subscribe to Pro, Studio, or Scale to view line-by-line diffs and download clean-source.zip, minified.zip, and shipsweep.patch.</p>
        <button type="button" class="btn-vermilion btn-sm sv-diff-unlock-btn">${state.report?.requiresEnterprise ? 'Contact Sales (250k+ LOC) →' : 'Unlock Clean Exports →'}</button>
      </div>`;
    container.querySelector('.sv-diff-unlock-btn')?.addEventListener('click', (e) => {
      if (state.report?.requiresEnterprise) {
        window.location.href = 'mailto:support@reveolabs.com?subject=ShipSweep%20Enterprise%20Quota';
        return;
      }
      startCheckout(getRequiredPlanId(state.tier), e.currentTarget);
    });
    return;
  }
  const diffs = state.report?.diffs || [];
  if (!diffs.length) {
    container.innerHTML = `<div class="finding-empty">No diff changes generated.</div>`;
    return;
  }
  const d = diffs[state.activeDiffIdx] || diffs[0];
  $('diffCrumb').textContent = d.file;
  const lines = String(d.patch || '')
    .split('\n')
    .map((line) => {
      if (line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++')) {
        return `<span class="diff-meta">${escapeHtml(line)}</span>`;
      }
      if (line.startsWith('+')) return `<span class="diff-add">+${highlightCode(line.slice(1))}</span>`;
      if (line.startsWith('-')) return `<span class="diff-del">-${highlightCode(line.slice(1))}</span>`;
      return `${highlightCode(line)}\n`;
    })
    .join('');
  container.innerHTML = `<div class="diff-body sv-diff-code">${lines}</div>`;
  document.querySelectorAll('#diffFileList .sv-row').forEach((r, idx) => r.classList.toggle('active', idx === state.activeDiffIdx));
}

function renderDiffsViewer() {
  const diffs = state.report?.diffs || [];
  const rail = $('diffFileList');
  $('diffsVisibleCount').textContent = `${diffs.length} modified file${diffs.length === 1 ? '' : 's'}`;
  state.activeDiffIdx = 0;
  rail.innerHTML = diffs
    .map(
      (d, idx) => `
      <button class="sv-row ${idx === 0 ? 'active' : ''}" data-didx="${idx}" type="button" role="option">
        <span class="sv-dot sv-dot-medium"></span>
        <span class="sv-row-main">
          <strong>${escapeHtml(d.file)}</strong>
          <small>${fmtBytes(d.beforeBytes)} → ${fmtBytes(d.afterBytes)}</small>
        </span>
      </button>`
    )
    .join('');
  rail.querySelectorAll('.sv-row').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeDiffIdx = Number(btn.dataset.didx);
      renderActiveDiff();
    });
  });
  renderActiveDiff();
}

function renderSizes() {
  const rows = state.report?.sizeStats?.perFile || [];
  $('sizesTable').innerHTML = rows.length
    ? rows
        .map((r) => {
          const pctRemaining = r.originalBytes > 0 ? Math.max(4, Math.round((r.minifiedBytes / r.originalBytes) * 100)) : 100;
          return `
            <div class="size-row">
              <span class="size-file" title="${escapeHtml(r.file)}">${escapeHtml(r.file)}</span>
              <div class="bar-track"><div class="bar-min" style="width:${pctRemaining}%"></div></div>
              <span class="size-nums">${fmtBytes(r.originalBytes)} → ${fmtBytes(r.minifiedBytes)} <strong>-${r.savedPct}%</strong></span>
            </div>`;
        })
        .join('')
    : '<div class="muted">No size changes recorded.</div>';
}

function renderAiResult(data) {
  const box = $('aiStructuredOutput');
  const rawOut = $('aiReviewOutput');
  if (!box) return;
  if (data.structured && Array.isArray(data.structured.findings)) {
    if (rawOut) rawOut.hidden = true;
    box.hidden = false;
    const { summary, findings } = data.structured;
    const usageText = data.usage ? `${data.usage.prompt_tokens || 0} in / ${data.usage.completion_tokens || 0} out tokens` : '';
    box.innerHTML = `
      <div class="ai-summary-banner">
        <div>
          <strong>Detailed AI Review</strong>
          <p>${escapeHtml(summary || '')}</p>
        </div>
        ${usageText ? `<span class="token-pill">${escapeHtml(usageText)}${data.cached ? ' · cached' : ''}</span>` : ''}
      </div>
      <div class="ai-cards-grid">
        ${findings
          .map(
            (item, idx) => `
          <div class="ai-card ai-v-${escapeHtml(item.verdict)}">
            <div class="ai-card-head">
              <div class="ai-card-badges">
                <span class="ai-verdict ai-verdict-${escapeHtml(item.verdict)}">${item.verdict === 'real_risk' ? 'REAL RISK' : item.verdict === 'false_positive' ? 'FALSE POSITIVE' : 'NEEDS REVIEW'}</span>
                <span class="sev sev-${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span>
              </div>
              <span class="finding-loc">${escapeHtml(item.file)}:${item.line}</span>
            </div>
            <p class="ai-impact">${escapeHtml(item.impact)}</p>
            ${
              item.fixCode
                ? `<div class="ai-fix-wrap">
                     <div class="ai-fix-bar"><span>SUGGESTED FIX</span><button class="ai-copy-fix" type="button" data-fix-target="db-fix-${idx}">Copy Fix</button></div>
                     <pre class="ai-fix-code" id="db-fix-${idx}">${highlightCode(item.fixCode)}</pre>
                   </div>`
                : ''
            }
            ${item.explanation ? `<p class="ai-note">${escapeHtml(item.explanation)}</p>` : ''}
          </div>`
          )
          .join('') || '<div class="finding-empty">No high-risk findings flagged.</div>'}
      </div>`;
    box.querySelectorAll('.ai-copy-fix').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const el = document.getElementById(btn.dataset.fixTarget);
        if (!el) return;
        try {
          await navigator.clipboard.writeText(el.textContent);
          btn.textContent = 'Copied';
          setTimeout(() => (btn.textContent = 'Copy Fix'), 1400);
        } catch { /* ignore */ }
      });
    });
    return;
  }
  if (rawOut) {
    box.hidden = true;
    rawOut.hidden = false;
    rawOut.textContent = data.raw || 'No output returned.';
  } else {
    box.hidden = false;
    box.innerHTML = `<pre class="ai-fix-code">${escapeHtml(data.raw || 'No output returned.')}</pre>`;
  }
}

async function runAiReview() {
  if (!state.scanId) return;
  const box = $('aiStructuredOutput');
  box.hidden = false;
  if ($('aiReviewOutput')) $('aiReviewOutput').hidden = true;
  box.innerHTML = '<div class="finding-empty">Running Detailed AI Review...</div>';
  try {
    const res = await fetch(`/api/scan/${state.scanId}/ai-review`, {
      method: 'POST',
      headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'AI review failed');
    if (data.aiUsage) {
      state.accountAiUsage = data.aiUsage;
      renderAccountUI();
    }
    renderAiResult(data);
  } catch (err) {
    box.innerHTML = `<div class="status-msg error">${escapeHtml(err.message)}</div>`;
  }
}

$('runIncludedAiBtn')?.addEventListener('click', () => runAiReview());
$('aiUpsellBtn')?.addEventListener('click', () => {
  if (state.report?.requiresEnterprise) {
    window.location.href = 'mailto:support@reveolabs.com?subject=ShipSweep%20Enterprise%20Quota';
    return;
  }
  startCheckout(getRequiredPlanId(state.tier), $('aiUpsellBtn'));
});

function renderResults(scanId, report, { scroll = false, unlocked = true, tier = null, isSample = false } = {}) {
  state.scanId = scanId;
  state.report = report;
  state.unlocked = unlocked;
  state.tier = tier;
  state.isSample = Boolean(isSample);
  state.activeFindingIdx = 0;
  $('results').hidden = false;

  const unlockBtn = $('unlockBtn');
  const gated = [$('dlClean'), $('dlMin'), $('dlPatch'), $('dlReport')];
  if (!unlocked) {
    const tid = getRequiredPlanId(tier);
    const isAnnual = state.billingInterval !== 'monthly';
    unlockBtn.hidden = false;
    unlockBtn.disabled = false;
    unlockBtn.textContent = report.requiresEnterprise
      ? 'Contact Sales (250k+ LOC) →'
      : tid === 'scale'
        ? (isAnnual ? 'Subscribe Scale ($77.42/mo · 22% off)' : 'Subscribe Scale ($99/mo)')
        : tid === 'studio'
          ? (isAnnual ? 'Subscribe Studio ($27.42/mo · 22% off)' : 'Subscribe Studio ($35/mo)')
          : (isAnnual ? 'Subscribe Pro ($11.58/mo · 22% off)' : 'Subscribe Pro ($15/mo)');
    gated.forEach((a) => a.classList.add('dl-locked'));
  } else {
    unlockBtn.hidden = true;
    gated.forEach((a) => a.classList.remove('dl-locked'));
  }

  const circ = 326.72;
  const ring = $('scoreRing');
  ring.style.strokeDashoffset = String(circ - (report.score / 100) * circ);
  ring.style.stroke = report.score >= 85 ? '#3730a3' : report.score >= 60 ? '#c96a0b' : '#e63e26';

  $('scoreValue').textContent = report.score;
  $('gradeLabel').textContent = report.grade;
  $('repoMeta').textContent = `${report.meta.filesScanned} files · ${report.meta.totalLoc.toLocaleString()} LOC · ${report.meta.durationMs} ms`;
  $('stackPills').innerHTML = report.meta.stacks.map((s) => `<span class="stack-pill">${escapeHtml(s)}</span>`).join('');

  $('kpiIssues').textContent = report.countsBySeverity.critical + report.countsBySeverity.high;
  $('kpiIssuesSub').textContent = `${report.countsBySeverity.critical} critical · ${report.countsBySeverity.high} high · ${report.countsBySeverity.medium} med`;

  const cs = report.commentStats;
  $('kpiComments').textContent = cs.removedComments + cs.removedDebugger + cs.removedConsole;
  $('kpiCommentsSub').textContent = `${cs.keptDirectives} directives & ${cs.keptDocstrings} docstrings kept`;

  const ss = report.sizeStats;
  $('kpiSize').textContent = `-${ss.savedMinPct}%`;
  $('kpiSizeSub').textContent = `${fmtBytes(ss.originalBytes)} → ${fmtBytes(ss.minifiedBytes)}`;

  $('dlClean').href = `/api/scan/${scanId}/download/clean-zip`;
  $('dlMin').href = `/api/scan/${scanId}/download/minified-zip`;
  $('dlPatch').href = `/api/scan/${scanId}/download/patch`;
  $('dlReport').href = `/api/scan/${scanId}/download/report`;

  const ab = report.aiBudget;
  $('tokenSavingsPill').textContent = `Detailed AI Review: ${ab.targetsCount} risk target${ab.targetsCount === 1 ? '' : 's'} ready`;

  // Surface multi-layer build & patch safety verification gate
  const vStrip = $('verifyStrip');
  const vBadges = $('verifyBadges');
  const vCmdWrap = $('verifyLocalCmdWrap');
  const vCmd = $('verifyLocalCmd');
  if (vStrip && vBadges && report.verification) {
    const v = report.verification;
    const items = [];
    if (v.syntaxChecked > 0) {
      items.push(`<span class="vs-badge-ok">✓ Syntax: ${v.syntaxPassed}/${v.syntaxChecked} files</span>`);
    }
    if (v.symbolsChecked > 0) {
      items.push(`<span class="vs-badge-ok">✓ Exports: ${v.symbolsPreserved}/${v.symbolsChecked} intact</span>`);
    }
    if (v.patchDryRunTotal > 0) {
      items.push(`<span class="vs-badge-ok">✓ Patch apply: ${v.patchDryRunPassed}/${v.patchDryRunTotal} verified</span>`);
    }
    items.push(
      v.rawSecretsLeaked === 0
        ? '<span class="vs-badge-ok">✓ 0 raw secrets in report</span>'
        : `<span class="vs-badge-warn">! ${v.rawSecretsLeaked} secret warning</span>`
    );
    if (v.revertedCount > 0) {
      items.push(`<span class="vs-badge-warn">${v.revertedCount} auto-reverted for safety</span>`);
    }
    vBadges.innerHTML = items.join('');
    if (vCmdWrap && vCmd && v.localVerifyCommand) {
      vCmd.textContent = v.localVerifyCommand;
      vCmdWrap.hidden = false;
    } else if (vCmdWrap) {
      vCmdWrap.hidden = true;
    }
    vStrip.hidden = false;
  } else if (vStrip) {
    vStrip.hidden = true;
  }

  $('tabCountFindings').textContent = report.findings.length;
  $('tabCountDiffs').textContent = report.diffsLocked ? 'Locked' : report.diffs.length;
  const savingsClause = ab.tokenSavingsPct >= 15
    ? ` (${ab.tokenSavingsPct}% fewer tokens than full-repo scanning)`
    : '';
  $('aiBudgetSummary').textContent =
    `${ab.targetsCount} high-priority risk target${ab.targetsCount === 1 ? '' : 's'} queued for Detailed AI Review${savingsClause}.`;
  const upsellCard = $('aiUpsellCard');
  if (upsellCard) upsellCard.hidden = unlocked && !state.isSample;
  if ($('runIncludedAiBtn')) $('runIncludedAiBtn').hidden = !unlocked || state.isSample;
  $('aiStructuredOutput').hidden = true;
  if ($('aiReviewOutput')) $('aiReviewOutput').hidden = true;

  renderFindingsViewer();
  renderDiffsViewer();
  renderSizes();

  if (scroll) setTimeout(() => $('results').scrollIntoView({ behavior: 'smooth', block: 'start' }), 80);
}

// ── Affiliate & Referral Progress Widget ─────────────────────────────────────
function setRefNotice(msg, isError = false) {
  const el = $('dbRefNotice');
  if (!el) return;
  if (!msg) { el.hidden = true; return; }
  el.hidden = false;
  el.textContent = msg;
  el.className = isError ? 'db-ref-notice error' : 'db-ref-notice';
}

function fmtUsd(val) {
  return '$' + Number(val || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function renderReferralData(data) {
  if (!data) return;
  const code = data.refCode || '';
  const stats = data.stats || {};
  if ($('dbRefInput') && !$('dbRefInput').matches(':focus') && code) {
    $('dbRefInput').value = code;
  }
  const linkWrap = $('dbRefLinkWrap');
  if (code && data.referralUrl && linkWrap) {
    linkWrap.hidden = false;
    $('dbRefLinkText').textContent = data.referralUrl;
  } else if (linkWrap) {
    linkWrap.hidden = true;
  }

  $('dbRefTotal').textContent = String(stats.totalCheckouts || 0);
  $('dbRefPendingSub').textContent = `${stats.openCount || 0} pending`;
  $('dbRefPaid').textContent = String(stats.paidCount || 0);
  $('dbRefEarned').textContent = fmtUsd(stats.earnedUsd);
  $('dbRefPotentialSub').textContent = `${fmtUsd(stats.pendingPotentialUsd)} in open checkouts`;
  $('dbRefThreshold').textContent = fmtUsd(stats.payoutThresholdUsd || 250);
  $('dbRefRemaining').textContent = stats.thresholdMet
    ? 'Ready for next Net-30 payout'
    : `${fmtUsd(stats.remainingToThresholdUsd ?? 250)} to unlock payout`;
  const pct = Math.max(0, Math.min(100, Number(stats.progressPct || 0)));
  $('dbRefProgressPct').textContent = `${pct}%`;
  $('dbRefProgressFill').style.width = `${pct}%`;

  const list = Array.isArray(stats.recent) ? stats.recent : [];
  const wrap = $('dbRefActivityWrap');
  const box = $('dbRefList');
  if (list.length && wrap && box) {
    wrap.hidden = false;
    box.innerHTML = list
      .map(
        (r) => `
        <div class="db-ref-row">
          <span class="db-ref-pill st-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span>
          <span>${escapeHtml(r.plan)} (${escapeHtml(r.interval)})</span>
          <span class="db-ref-amt">${fmtUsd(r.commissionUsd)}</span>
          <span class="db-ref-date">${escapeHtml(fmtDateShort(r.createdAt))}</span>
        </div>`
      )
      .join('');
  } else if (wrap) {
    wrap.hidden = true;
  }
}

async function refreshReferralStats({ fresh = false } = {}) {
  if (!state.clerkUser) return;
  try {
    const url = `/api/affiliates/me${fresh ? '?fresh=1' : ''}`;
    const res = await fetch(url, { headers: await getAuthHeaders() });
    if (!res.ok) return;
    const data = await res.json();
    renderReferralData(data);
  } catch { /* ignore */ }
}

$('dbRefSaveBtn')?.addEventListener('click', async () => {
  const raw = ($('dbRefInput')?.value || '').trim();
  const btn = $('dbRefSaveBtn');
  if (!raw) {
    setRefNotice('Enter a referral handle first (e.g. little_panda).', true);
    return;
  }
  if (!state.clerkUser) {
    openClerkSignIn();
    return;
  }
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Saving...';
  setRefNotice('');
  try {
    const res = await fetch('/api/affiliates/me', {
      method: 'POST',
      headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ refCode: raw }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Could not save referral code.');
    $('dbRefInput').value = data.refCode;
    renderReferralData(data);
    setRefNotice(`Saved "${data.refCode}" to your account. Referral stats synced.`);
  } catch (err) {
    setRefNotice(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$('dbRefRefreshBtn')?.addEventListener('click', async () => {
  setRefNotice('Refreshing referral stats...');
  await refreshReferralStats({ fresh: true });
  setRefNotice('Referral stats refreshed.');
});

$('dbRefCopyBtn')?.addEventListener('click', async () => {
  const link = $('dbRefLinkText')?.textContent || '';
  if (!link) return;
  try {
    await navigator.clipboard.writeText(link);
    $('dbRefCopyBtn').textContent = 'Copied';
    setTimeout(() => { $('dbRefCopyBtn').textContent = 'Copy Link'; }, 1400);
  } catch { /* ignore */ }
});

// ── Boot Clerk Core 3 (@clerk/clerk-js@6 + @clerk/ui@1) ──────────────────────
async function initClerk() {
  try {
    const res = await fetch('/api/config');
    if (!res.ok) return;
    const cfg = await res.json();
    if (cfg.portalUrl && $('portalManageLink')) $('portalManageLink').href = cfg.portalUrl;
    state.clerkEnabled = Boolean(cfg.clerkEnabled && cfg.clerkPublishableKey && cfg.clerkFrontendApi);
    if (!state.clerkEnabled) {
      renderAccountUI();
      renderRecentSweeps();
      return;
    }

    const loadScript = (src) =>
      new Promise((resolve) => {
        const s = document.createElement('script');
        s.async = true;
        s.crossOrigin = 'anonymous';
        s.dataset.clerkPublishableKey = cfg.clerkPublishableKey;
        s.src = src;
        s.onload = resolve;
        s.onerror = resolve;
        document.head.appendChild(s);
      });

    await Promise.all([
      loadScript(`https://${cfg.clerkFrontendApi}/npm/@clerk/ui@1/dist/ui.browser.js`),
      loadScript(`https://${cfg.clerkFrontendApi}/npm/@clerk/clerk-js@6/dist/clerk.browser.js`),
    ]);
    if (!window.Clerk) return;

    await window.Clerk.load(window.__internal_ClerkUICtor ? { ui: { ClerkUI: window.__internal_ClerkUICtor } } : {});
const X_SIGNUP_SENT_KEY = 'ss_x_signup_sent_ids';
const X_SIGNUP_MAX_AGE_MS = 15 * 60 * 1000; // only treat accounts created within last 15 min as new sign-ups

function trackXSignUpConversion(user) {
  const uid = String(user?.id || '').trim();
  if (!uid || typeof window.twq !== 'function') return false;

  const createdMs = user?.createdAt ? new Date(user.createdAt).getTime() : NaN;
  if (!Number.isFinite(createdMs) || Date.now() - createdMs > X_SIGNUP_MAX_AGE_MS) {
    return false;
  }

  const convId = `signup_${uid}`;
  try {
    const raw = localStorage.getItem(X_SIGNUP_SENT_KEY);
    const sent = raw ? JSON.parse(raw) : [];
    if (Array.isArray(sent) && sent.includes(convId)) return false;
  } catch { /* ignore */ }

  const emailAddress =
    user?.primaryEmailAddress?.emailAddress ||
    user?.emailAddresses?.[0]?.emailAddress ||
    '';

  const payload = {
    contents: [
      {
        content_type: 'account',
        content_id: 'shipsweep_account',
        content_name: 'ShipSweep Account',
        content_price: 0,
        num_items: 1,
        content_group_id: 'signup',
      },
    ],
    status: 'completed',
    conversion_id: convId,
  };
  if (emailAddress) payload.email_address = emailAddress;

  window.twq('event', 'tw-rocza-roe7x', payload);
  if (typeof window.gtag === 'function') {
    const sg = { method: 'clerk' };
    if (emailAddress) sg.user_data = { email_address: emailAddress };
    window.gtag('event', 'sign_up', sg);
  }

  try {
    const raw = localStorage.getItem(X_SIGNUP_SENT_KEY);
    const prev = raw ? JSON.parse(raw) : [];
    const next = Array.isArray(prev) ? [...prev.filter((x) => x !== convId), convId].slice(-50) : [convId];
    localStorage.setItem(X_SIGNUP_SENT_KEY, JSON.stringify(next));
  } catch { /* ignore */ }

  return true;
}

    state.clerkReady = true;

    let lastUid = null;
    const onAuthChange = async () => {
      state.clerkUser = window.Clerk.user || null;
      const uid = state.clerkUser?.id || null;
      renderAccountUI();
      renderRecentSweeps();
      if (uid && uid !== lastUid) {
        lastUid = uid;
        await Promise.all([
          refreshAccountBilling({ fresh: true }),
          refreshReferralStats({ fresh: true }),
        ]);
        const hcUser = state.clerkUser;
        const hcEmail = hcUser?.primaryEmailAddress?.emailAddress || hcUser?.emailAddresses?.[0]?.emailAddress;
        const hcName = hcUser?.fullName || [hcUser?.firstName, hcUser?.lastName].filter(Boolean).join(' ') || undefined;
        const hcPlan = state.accountBilling?.active ? (state.accountBilling.planId || 'pro') : 'free';
        const hcProps = { plan: hcPlan };
        if (hcEmail) hcProps.email = hcEmail;
        if (hcName) hcProps.name = hcName;
        const hcOnce = hcUser?.createdAt ? { signup_date: new Date(hcUser.createdAt).toISOString() } : undefined;
        window.__heycatch?.setIdentity(uid, hcProps, hcOnce);
        trackXSignUpConversion(hcUser);
      } else if (!uid && lastUid) {
        lastUid = null;
        window.__heycatch?.resetIdentity();
        state.accountBilling = null;
        state.accountAiUsage = null;
        renderAccountUI();
      } else if (!uid) {
        state.accountBilling = null;
        state.accountAiUsage = null;
        renderAccountUI();
      }
    };

    window.Clerk.addListener(onAuthChange);
    await onAuthChange();
  } catch {
    renderAccountUI();
    renderRecentSweeps();
  }
}

window.addEventListener('DOMContentLoaded', () => {
  setBillingInterval('annual');
  initClerk();
});

$('verifyCopyBtn')?.addEventListener('click', async () => {
  const txt = $('verifyLocalCmd')?.textContent || '';
  if (!txt) return;
  try {
    await navigator.clipboard.writeText(txt);
    $('verifyCopyBtn').textContent = 'Copied';
    setTimeout(() => { if ($('verifyCopyBtn')) $('verifyCopyBtn').textContent = 'Copy'; }, 1400);
  } catch { /* ignore */ }
});
