const state = {
  file: null,
  scanId: null,
  report: null,
  unlocked: true,
  isSample: true,
  tier: null,
  billingInterval: 'annual',
  clerkReady: false,
  clerkEnabled: false,
  clerkUser: null,
  accountBilling: null,
  accountAiUsage: null,
  pendingCheckout: null,
  pendingSignIn: null,
  licenseKey: '',
  licenseInfo: null,
  sevFilter: 'all',
  activeFindingIdx: 0,
  activeDiffIdx: 0,
  tourPlaying: true,
  tourTimer: null,
};

const PLAN_PRICING = {
  pro: {
    name: 'Pro',
    monthly: '$15',
    annualPerMonth: '$11.58',
    annualTotal: '$139',
    savingsPct: '22% OFF',
  },
  studio: {
    name: 'Studio',
    monthly: '$35',
    annualPerMonth: '$27.42',
    annualTotal: '$329',
    savingsPct: '22% OFF',
  },
  scale: {
    name: 'Scale',
    monthly: '$99',
    annualPerMonth: '$77.42',
    annualTotal: '$929',
    savingsPct: '22% OFF',
  },
};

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

const $ = (id) => document.getElementById(id);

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

async function runWithProgress(requestFn, silent = false) {
  if (!silent) setProgress(0);
  const t1 = !silent ? setTimeout(() => setProgress(1), 140) : null;
  const t2 = !silent ? setTimeout(() => setProgress(2), 300) : null;
  try {
    const data = await requestFn();
    clearTimeout(t1);
    clearTimeout(t2);
    if (!silent) setProgress(4);
    return data;
  } catch (err) {
    clearTimeout(t1);
    clearTimeout(t2);
    $('pipelineProgress').hidden = true;
    throw err;
  }
}

// ── Syntax Highlighter (Monochrome Indigo + Vermilion) ───────────────────────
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

// ── Drag & Drop ──────────────────────────────────────────────────────────────
const dropzone = $('dropzone');
const zipInput = $('zipInput');

function selectFile(file) {
  if (!file || !file.name.toLowerCase().endsWith('.zip')) {
    setStatus('Please choose a .zip archive of your repo.', true);
    return;
  }
  state.file = file;
  $('dzTitle').innerHTML = `Ready: <strong>${escapeHtml(file.name)}</strong> (${fmtBytes(file.size)})`;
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

async function runSampleScan({ scrollToStudio = true, silent = false } = {}) {
  if (scrollToStudio) {
    const target = $('studio') || $('workspace');
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  if (!silent) setStatus('Running deterministic sweep on sample repo…');
  try {
    const data = await runWithProgress(async () => {
      const res = await fetch('/api/scan/sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...getOptions(), preload: Boolean(silent) }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Sample scan failed');
      return json;
    }, silent);
    if (!silent) {
      setStatus(`Sweep complete in ${data.report.meta.durationMs} ms · $0.00 AI tokens spent.`);
      hcTrack('scan_completed', {
        mode: 'sample',
        score: data.report?.score,
        findings: data.report?.summary?.totalFindings,
      });
    }
    renderResults(data.scanId, data.report, { scroll: scrollToStudio, unlocked: data.unlocked !== false, tier: data.tier, isSample: true });
  } catch (err) {
    setStatus(err.message, true);
  }
}

$('scanSampleBtn').addEventListener('click', () => {
  state.file = null;
  $('scanZipBtn').disabled = true;
  $('dzTitle').innerHTML = 'Drop a <strong>.zip</strong> archive here or click to browse';
  runSampleScan({ scrollToStudio: true });
});
$('heroDemoBtn').addEventListener('click', () => runSampleScan({ scrollToStudio: true }));
$('navDemoBtn').addEventListener('click', () => runSampleScan({ scrollToStudio: true }));

// Helpers for persistent anonymous session, paid-credit recovery & Polar license keys
const LS_LAST_SCAN = 'shipsweep_last_scan_v1';
const LS_CREDIT = 'shipsweep_paid_credit_v1';
const LS_LICENSE = 'shipsweep_license_key_v1';

function getSavedLicenseKey() {
  try { return (localStorage.getItem(LS_LICENSE) || '').trim(); } catch { return ''; }
}

function setSavedLicenseKey(key) {
  state.licenseKey = String(key || '').trim();
  try {
    if (state.licenseKey) localStorage.setItem(LS_LICENSE, state.licenseKey);
    else localStorage.removeItem(LS_LICENSE);
  } catch { /* ignore */ }
}

function renderLicenseBar() {
  const note = $('licUsageText');
  const clearBtn = $('clearLicBtn');
  if (state.licenseInfo && state.licenseInfo.valid) {
    if (note) {
      const u = state.licenseInfo.aiUsage;
      note.hidden = false;
      note.textContent = `${state.licenseInfo.tier?.name || 'Pro'} key active · ${u ? `${u.remaining}/${u.limit} AI audits left` : 'Active'}`;
    }
    if (clearBtn) clearBtn.hidden = false;
  } else {
    if (note) note.hidden = true;
    if (clearBtn) clearBtn.hidden = true;
  }
  renderAccountUI();
}

// ── Clerk Auth & In-App Account / Billing Modal ──────────────────────────────
async function getAuthHeaders(extra = {}) {
  const headers = { ...extra };
  try {
    if (window.Clerk?.session) {
      const token = await window.Clerk.session.getToken();
      if (token) headers.Authorization = `Bearer ${token}`;
    }
  } catch { /* ignore */ }
  const licenseKey = state.licenseKey || getSavedLicenseKey();
  if (licenseKey) headers['x-shipsweep-license'] = licenseKey;
  return headers;
}

function fmtDateShort(iso) {
  if (!iso) return '';
  try {
    return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  } catch {
    return '';
  }
}

function setBillingModalNotice(msg, isError = false) {
  const el = $('bmNotice');
  if (!el) return;
  if (!msg) {
    el.hidden = true;
    return;
  }
  el.hidden = false;
  el.textContent = msg;
  el.className = isError ? 'bm-notice error' : 'bm-notice';
}

function renderAccountUI() {
  const navSignIn = $('navSignInBtn');
  const navBilling = $('navBillingBtn');
  const outWrap = $('acctSignedOutWrap');
  const inWrap = $('acctSignedInWrap');
  const acctBar = $('studioAcctBar');

  const user = state.clerkUser;
  const billing = state.accountBilling;
  const usage = state.accountAiUsage;
  const hasLicense = Boolean(state.licenseInfo?.valid);

  // Header controls
  const navDash = $('navDashboardLink');
  const navDemo = $('navDemoBtn');
  if (user) {
    if (navSignIn) navSignIn.hidden = true;
    if (navBilling) navBilling.hidden = false;
    if (navDash) navDash.hidden = false;
    if (navDemo) navDemo.hidden = true;
    const badge = $('navPlanBadge');
    const emailEl = $('navUserEmail');
    const planLabel = billing?.active ? billing.planId.toUpperCase() : hasLicense ? state.licenseInfo.tier.id.toUpperCase() : 'FREE';
    if (badge) {
      badge.textContent = planLabel;
      badge.className = `acct-tier ${billing?.active ? `tier-${billing.planId}` : ''}`;
    }
    if (emailEl) {
      emailEl.textContent = user.primaryEmailAddress?.emailAddress || user.firstName || 'Account';
    }
  } else {
    if (navSignIn) navSignIn.hidden = !state.clerkReady;
    if (navBilling) navBilling.hidden = true;
    if (navDash) navDash.hidden = true;
    if (navDemo) navDemo.hidden = false;
  }

  // Studio Account Strip
  if (acctBar) {
    if (!state.clerkReady && !hasLicense) {
      if (outWrap) outWrap.hidden = false;
      if (inWrap) inWrap.hidden = true;
      if ($('studioSignInBtn')) $('studioSignInBtn').hidden = !state.clerkReady;
    } else if (user) {
      if (outWrap) outWrap.hidden = true;
      if (inWrap) inWrap.hidden = false;
      const dot = $('studioAcctDot');
      const statusEl = $('studioPlanStatus');
      const usageEl = $('studioUsageText');
      if (billing?.active) {
        const sub = billing.subscription;
        const planTitle = billing.tier?.name || billing.planId.toUpperCase();
        const periodTag = billing.interval === 'annual' ? 'Annual' : 'Monthly';
        if (statusEl) statusEl.textContent = `${planTitle.toUpperCase()} (${periodTag})`;
        if (dot) dot.className = sub?.cancelAtPeriodEnd ? 'slic-dot dot-warn' : 'slic-dot';
        const remText = usage ? `${usage.remaining}/${usage.limit} AI audits left` : 'Unlimited sweeps';
        const cancelText = sub?.cancelAtPeriodEnd && sub.currentPeriodEnd
          ? ` · Cancels ${fmtDateShort(sub.currentPeriodEnd)}`
          : '';
        if (usageEl) usageEl.textContent = `${remText}${cancelText}`;
      } else if (hasLicense) {
        if (statusEl) statusEl.textContent = `${(state.licenseInfo.tier?.name || 'PRO').toUpperCase()} KEY`;
        if (dot) dot.className = 'slic-dot';
        if (usageEl) usageEl.textContent = `${state.licenseInfo.aiUsage?.remaining ?? ''} AI audits left`;
      } else {
        if (statusEl) statusEl.textContent = 'FREE STARTER';
        if (dot) dot.className = 'slic-dot dot-free';
        if (usageEl) usageEl.textContent = `${user.primaryEmailAddress?.emailAddress || 'Signed in'} · Upgrade for unlimited exports`;
      }
    } else if (hasLicense) {
      if (outWrap) outWrap.hidden = true;
      if (inWrap) inWrap.hidden = false;
      if ($('studioPlanStatus')) $('studioPlanStatus').textContent = `${(state.licenseInfo.tier?.name || 'PRO').toUpperCase()} KEY`;
      if ($('studioUsageText')) $('studioUsageText').textContent = `${state.licenseInfo.aiUsage?.remaining ?? 0}/${state.licenseInfo.aiUsage?.limit ?? 60} AI audits left`;
    } else {
      if (outWrap) outWrap.hidden = false;
      if (inWrap) inWrap.hidden = true;
      if ($('studioSignInBtn')) $('studioSignInBtn').hidden = false;
    }
  }

  // Billing Modal body
  if ($('billingModal') && !$('billingModal').hidden) {
    renderBillingModalContent();
  }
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
  const portalLink = $('portalManageLink');
  if (billing?.portalUrl && portalLink) portalLink.href = billing.portalUrl;

  if (billing?.active && billing.subscription) {
    const sub = billing.subscription;
    const tierName = billing.tier?.name || 'Pro';
    const isAnnual = billing.interval === 'annual';
    const priceLabel = isAnnual ? `${billing.tier?.annualLabel}/year` : `${billing.tier?.monthlyLabel}/month`;
    planName.textContent = `${tierName} (${isAnnual ? 'Annual' : 'Monthly'})`;

    if (sub.cancelAtPeriodEnd) {
      statusPill.textContent = 'CANCELING';
      statusPill.className = 'bm-status-pill st-canceling';
      planMeta.textContent = `Auto-renewal is off. You keep full ${tierName} access (up to ${(billing.tier?.maxLoc || 10000).toLocaleString()} LOC) until ${fmtDateShort(sub.currentPeriodEnd) || 'the end of this billing period'}.`;
      if (cancelBtn) cancelBtn.hidden = true;
      if (resumeBtn) resumeBtn.hidden = false;
    } else {
      statusPill.textContent = 'ACTIVE';
      statusPill.className = 'bm-status-pill st-active';
      planMeta.textContent = `${priceLabel} · Up to ${(billing.tier?.maxLoc || 10000).toLocaleString()} source LOC per sweep.${sub.currentPeriodEnd ? ` Renews ${fmtDateShort(sub.currentPeriodEnd)}.` : ''}`;
      if (cancelBtn) cancelBtn.hidden = false;
      if (resumeBtn) resumeBtn.hidden = true;
    }

    if (confirmBox) confirmBox.hidden = true;
    if (activeActions) activeActions.hidden = false;
    if (upgradeGrid) {
      const curRank = getPlanRank(billing.planId);
      let hasHigherTier = false;
      upgradeGrid.querySelectorAll('.bm-sub-btn').forEach((btn) => {
        const higher = getPlanRank(btn.dataset.plan) > curRank;
        btn.hidden = !higher;
        if (higher) hasHigherTier = true;
      });
      upgradeGrid.hidden = !hasHigherTier;
    }

    if (quotaWrap && usage && usage.limit > 0) {
      quotaWrap.hidden = false;
      $('bmQuotaNums').textContent = `${usage.used} / ${usage.limit} used (${usage.remaining} left)`;
      const pct = Math.min(100, Math.round((usage.used / usage.limit) * 100));
      $('bmQuotaFill').style.width = `${pct}%`;
    } else if (quotaWrap) {
      quotaWrap.hidden = true;
    }
  } else {
    planName.textContent = 'Starter (Free)';
    statusPill.textContent = 'FREE';
    statusPill.className = 'bm-status-pill';
    if (billing?.scopeMissing) {
      planMeta.textContent = 'In-app subscription sync is finishing setup. You can view or cancel your subscription anytime in the Customer Portal below.';
      if (activeActions) activeActions.hidden = false;
      if (cancelBtn) cancelBtn.hidden = true;
      if (resumeBtn) resumeBtn.hidden = true;
    } else {
      planMeta.textContent = 'Subscribe to automatically unlock unlimited clean & minified exports and monthly Detailed AI Reviews across devices.';
      if (activeActions) activeActions.hidden = true;
    }
    if (quotaWrap) quotaWrap.hidden = true;
    if (confirmBox) confirmBox.hidden = true;
    if (upgradeGrid) {
      upgradeGrid.querySelectorAll('.bm-sub-btn').forEach((btn) => { btn.hidden = false; });
      upgradeGrid.hidden = false;
    }
  }
}

async function refreshAccountBilling({ fresh = false, unlockCurrent = false } = {}) {
  if (!state.clerkUser) {
    state.accountBilling = null;
    state.accountAiUsage = null;
    renderAccountUI();
    return null;
  }
  try {
    const res = await fetch(`/api/billing/me${fresh ? '?fresh=1' : ''}`, {
      headers: await getAuthHeaders(),
    });
    if (!res.ok) return null;
    const data = await res.json();
    state.accountBilling = data.billing || null;
    state.accountAiUsage = data.aiUsage || null;
    renderAccountUI();

    if (unlockCurrent && data.billing?.active && state.scanId && !state.unlocked && !state.isSample) {
      const uRes = await fetch(`/api/scan/${encodeURIComponent(state.scanId)}/unlock-with-account`, {
        method: 'POST',
        headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ fresh }),
      });
      const uData = await uRes.json();
      if (uRes.ok && uData.unlocked) {
        saveLastScanSession(state.scanId, { unlocked: true, isSample: false });
        if (uData.report) {
          renderResults(state.scanId, uData.report, { scroll: false, unlocked: true, tier: uData.tier || state.tier, isSample: false });
        } else {
          updateExportGate(true, uData.tier || state.tier);
        }
        setStatus(`Welcome back! Your ${uData.tier?.name || 'Pro'} subscription unlocked this sweep automatically.`);
      }
    }
    return data;
  } catch {
    return null;
  }
}

function openBillingModal() {
  const modal = $('billingModal');
  if (!modal) return;
  setBillingModalNotice('');
  modal.hidden = false;
  renderBillingModalContent();
  refreshAccountBilling({ fresh: true });
}

function closeBillingModal() {
  const modal = $('billingModal');
  if (modal) modal.hidden = true;
  if ($('bmCancelConfirm')) $('bmCancelConfirm').hidden = true;
}

function hcTrack(eventName, props = {}) {
  try {
    window.__heycatch?.trackEvent?.(eventName, props);
  } catch { /* ignore */ }
}

function showAuthToast(msg) {
  let el = document.getElementById('authLoadToast');
  if (!el) {
    el = document.createElement('div');
    el.id = 'authLoadToast';
    el.style.cssText = 'position:fixed;top:16px;left:50%;transform:translateX(-50%);z-index:2147483647;background:#0b0d21;color:#fff;border:1px solid rgba(255,255,255,0.22);padding:10px 18px;font:500 13px/1.4 Geist,sans-serif;box-shadow:0 14px 36px rgba(0,0,0,0.35);max-width:92vw;text-align:center;';
    document.body.appendChild(el);
  }
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(showAuthToast._t);
  showAuthToast._t = setTimeout(() => { el.hidden = true; }, 5000);
}

function restoreSignInButton(btn) {
  if (!btn) return;
  if (btn.dataset.origLabel) btn.textContent = btn.dataset.origLabel;
  btn.disabled = false;
}

function showInAppAuthHintIfNeeded() {
  if (!/Instagram|FBAN|FBAV|TikTok|Line\/|Twitter|MicroMessenger/i.test(navigator.userAgent || '')) return;
  if (document.getElementById('inAppAuthHint')) return;
  const bar = document.createElement('div');
  bar.id = 'inAppAuthHint';
  bar.style.cssText = 'position:fixed;top:12px;left:50%;transform:translateX(-50%);z-index:2147483647;display:flex;align-items:center;gap:12px;background:#0b0d21;color:#fff;border:1px solid rgba(255,255,255,0.24);padding:10px 14px;font:500 13px/1.35 Geist,sans-serif;box-shadow:0 14px 36px rgba(0,0,0,0.4);max-width:94vw;';
  bar.innerHTML = '<span>In an in-app browser? Use Email sign-in below, or open in Safari/Chrome for Google sign-in.</span><button type="button" aria-label="Dismiss" style="background:none;border:0;color:#fff;font-size:18px;line-height:1;cursor:pointer;padding:0 2px;">×</button>';
  bar.querySelector('button').addEventListener('click', () => bar.remove());
  document.body.appendChild(bar);
}

function openClerkSignIn({ redirectToDashboard = true, triggerBtn = null } = {}) {
  hcTrack('signin_opened', { source: triggerBtn?.id || 'programmatic' });
  showInAppAuthHintIfNeeded();
  if (!window.Clerk || !state.clerkReady) {
    state.pendingSignIn = { redirectToDashboard, triggerBtn };
    if (triggerBtn) {
      if (!triggerBtn.dataset.origLabel) triggerBtn.dataset.origLabel = triggerBtn.textContent;
      triggerBtn.textContent = 'Opening…';
      triggerBtn.disabled = true;
    }
    return;
  }
  restoreSignInButton(triggerBtn);
  state.redirectAfterSignIn = Boolean(redirectToDashboard);
  window.Clerk.openSignIn({
    appearance: {
      variables: {
        colorPrimary: '#0b0d21',
        colorDanger: '#e63e26',
        borderRadius: '0px',
      },
    },
  });
}

$('navSignInBtn')?.addEventListener('click', (e) => openClerkSignIn({ redirectToDashboard: true, triggerBtn: e.currentTarget }));
$('studioSignInBtn')?.addEventListener('click', (e) => {
  openClerkSignIn({ redirectToDashboard: !state.scanId || state.isSample, triggerBtn: e.currentTarget });
});
$('navBillingBtn')?.addEventListener('click', openBillingModal);
$('studioBillingBtn')?.addEventListener('click', (e) => {
  if (state.clerkUser) openBillingModal();
  else openClerkSignIn({ triggerBtn: e.currentTarget });
});
$('bmCloseBtn')?.addEventListener('click', closeBillingModal);
$('billingModal')?.addEventListener('click', (e) => {
  if (e.target === $('billingModal')) closeBillingModal();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && $('billingModal') && !$('billingModal').hidden) closeBillingModal();
});

$('bmRefreshBtn')?.addEventListener('click', async () => {
  setBillingModalNotice('Refreshing subscription status…');
  await refreshAccountBilling({ fresh: true, unlockCurrent: true });
  setBillingModalNotice('Subscription status updated.');
});

$('bmPortalBtn')?.addEventListener('click', async () => {
  const btn = $('bmPortalBtn');
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Opening…';
  try {
    const res = await fetch('/api/billing/portal', {
      method: 'POST',
      headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
    });
    const data = await res.json();
    if (data.url) window.open(data.url, '_blank', 'noopener');
  } catch {
    setBillingModalNotice('Could not open billing portal right now.', true);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$('bmCancelInitBtn')?.addEventListener('click', () => {
  const endDate = fmtDateShort(state.accountBilling?.subscription?.currentPeriodEnd);
  const tierName = state.accountBilling?.tier?.name || 'Pro';
  $('bmCancelConfirmText').textContent = endDate
    ? `Cancel automatic renewal? You will keep full ${tierName} access until ${endDate}.`
    : `Cancel automatic renewal? You will keep full ${tierName} access until the end of your current billing cycle.`;
  $('bmCancelConfirm').hidden = false;
});

$('bmCancelAbortBtn')?.addEventListener('click', () => {
  $('bmCancelConfirm').hidden = true;
});

$('bmCancelConfirmBtn')?.addEventListener('click', async () => {
  const btn = $('bmCancelConfirmBtn');
  btn.disabled = true;
  btn.textContent = 'Canceling…';
  try {
    const res = await fetch('/api/billing/cancel', {
      method: 'POST',
      headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Unable to cancel subscription.');
    state.accountBilling = data.billing;
    state.accountAiUsage = data.aiUsage;
    $('bmCancelConfirm').hidden = true;
    renderAccountUI();
    setBillingModalNotice('Subscription canceled. You will not be charged again and keep access through the end of your paid period.');
  } catch (err) {
    setBillingModalNotice(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Confirm Cancellation';
  }
});

$('bmResumeBtn')?.addEventListener('click', async () => {
  const btn = $('bmResumeBtn');
  btn.disabled = true;
  btn.textContent = 'Resuming…';
  try {
    const res = await fetch('/api/billing/resume', {
      method: 'POST',
      headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
    });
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
    btn.textContent = 'Resume Subscription';
  }
});

$('bmSignOutBtn')?.addEventListener('click', async () => {
  try {
    if (window.Clerk) await window.Clerk.signOut();
  } catch { /* ignore */ }
  state.clerkUser = null;
  state.accountBilling = null;
  state.accountAiUsage = null;
  closeBillingModal();
  renderAccountUI();
  setStatus('Signed out.');
});

document.querySelectorAll('.bm-sub-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const plan = btn.dataset.plan || 'pro';
    const attachScanId = state.scanId && !state.isSample && !state.unlocked ? state.scanId : '';
    startSubscriptionCheckout({ plan, interval: state.billingInterval, scanId: attachScanId, buttonEl: btn });
  });
});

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

let lastHandledClerkUserId = null;
async function handleClerkStateChange() {
  const user = window.Clerk?.user || null;
  const userId = user?.id || null;
  state.clerkUser = user;
  renderAccountUI();

  if (userId && userId !== lastHandledClerkUserId) {
    lastHandledClerkUserId = userId;
    const data = await refreshAccountBilling({ fresh: true, unlockCurrent: true });

    const hcEmail = user?.primaryEmailAddress?.emailAddress || user?.emailAddresses?.[0]?.emailAddress;
    const hcName = user?.fullName || [user?.firstName, user?.lastName].filter(Boolean).join(' ') || undefined;
    const hcPlan = data?.billing?.active ? (data.billing.planId || 'pro') : 'free';
    const hcProps = { plan: hcPlan };
    if (hcEmail) hcProps.email = hcEmail;
    if (hcName) hcProps.name = hcName;
    const hcOnce = user?.createdAt ? { signup_date: new Date(user.createdAt).toISOString() } : undefined;
    window.__heycatch?.setIdentity(userId, hcProps, hcOnce);
    hcTrack('signin_completed', { plan: hcPlan });

    // If user clicked Subscribe while logged out, fire sign-up conversion and allow beacons to flush before checkout redirect
    if (state.pendingCheckout) {
      state.redirectAfterSignIn = false;
      const fired = trackXSignUpConversion(user);
      if (fired) await new Promise((r) => setTimeout(r, 350));
      const pending = state.pendingCheckout;
      state.pendingCheckout = null;
      const alreadyCovers =
        data?.billing?.active &&
        getPlanRank(data.billing.planId) >= getPlanRank(pending.plan);
      if (alreadyCovers) {
        setStatus(`You already have an active ${data.billing.tier?.name || 'Pro'} subscription! Exports are unlocked.`);
      } else {
        startSubscriptionCheckout(pending);
      }
      return;
    }

    // If redirecting straight to /dashboard, let dashboard.js fire tw-rocza-roe7x cleanly on the stable page (avoids beacon abort)
    if (state.redirectAfterSignIn) {
      state.redirectAfterSignIn = false;
      window.location.href = '/dashboard';
      return;
    }

    trackXSignUpConversion(user);
  } else if (!userId && lastHandledClerkUserId) {
    lastHandledClerkUserId = null;
    window.__heycatch?.resetIdentity();
    state.accountBilling = null;
    state.accountAiUsage = null;
    renderAccountUI();
  }
}

async function initClerkAuth() {
  try {
    const cfgRes = await fetch('/api/config');
    if (!cfgRes.ok) return;
    const cfg = await cfgRes.json();
    if (cfg.portalUrl && $('portalManageLink')) $('portalManageLink').href = cfg.portalUrl;
    state.clerkEnabled = Boolean(cfg.clerkEnabled && cfg.clerkPublishableKey && cfg.clerkFrontendApi);
    if (!state.clerkEnabled) return;

    const loadExternalScript = (src, dataset = {}) =>
      new Promise((resolve) => {
        const script = document.createElement('script');
        script.async = true;
        script.crossOrigin = 'anonymous';
        Object.entries(dataset).forEach(([k, v]) => { script.dataset[k] = v; });
        script.src = src;
        script.onload = resolve;
        script.onerror = resolve;
        document.head.appendChild(script);
      });

    await Promise.all([
      loadExternalScript(
        `https://${cfg.clerkFrontendApi}/npm/@clerk/ui@1/dist/ui.browser.js`,
        { clerkPublishableKey: cfg.clerkPublishableKey }
      ),
      loadExternalScript(
        `https://${cfg.clerkFrontendApi}/npm/@clerk/clerk-js@6/dist/clerk.browser.js`,
        { clerkPublishableKey: cfg.clerkPublishableKey }
      ),
    ]);

    if (!window.Clerk) {
      if (state.pendingSignIn) {
        const pending = state.pendingSignIn;
        state.pendingSignIn = null;
        restoreSignInButton(pending.triggerBtn);
        showAuthToast('Sign-in could not load right now. Please refresh and try again.');
      }
      return;
    }
    const loadOpts = window.__internal_ClerkUICtor
      ? { ui: { ClerkUI: window.__internal_ClerkUICtor } }
      : {};
    await window.Clerk.load(loadOpts);
    state.clerkReady = true;
    window.Clerk.addListener(handleClerkStateChange);
    await handleClerkStateChange();
    if (state.pendingSignIn) {
      const pending = state.pendingSignIn;
      state.pendingSignIn = null;
      openClerkSignIn(pending);
    }
  } catch {
    if (state.pendingSignIn) {
      const pending = state.pendingSignIn;
      state.pendingSignIn = null;
      restoreSignInButton(pending.triggerBtn);
      showAuthToast('Sign-in could not load right now. Please refresh and try again.');
    }
    // Graceful degradation if Clerk DNS/CDN is not yet reachable
  }
}

async function validateAndApplyLicense(rawKey, { silent = false, unlockCurrentScan = true } = {}) {
  const key = String(rawKey || '').trim();
  if (!key) {
    if (!silent) setStatus('Paste your ShipSweep license key first.', true);
    return false;
  }
  const btn = $('activateLicBtn');
  if (btn && !silent) {
    btn.disabled = true;
    btn.textContent = 'Validating…';
  }
  try {
    const res = await fetch('/api/license/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: key }),
    });
    const data = await res.json();
    if (!res.ok || !data.valid) {
      if (!silent) setStatus(data.error || 'License key is invalid or inactive.', true);
      state.licenseInfo = null;
      if (silent) setSavedLicenseKey('');
      renderLicenseBar();
      return false;
    }
    setSavedLicenseKey(key);
    state.licenseInfo = data;
    renderLicenseBar();

    // If user already ran a locked non-sample scan, unlock it immediately in place!
    if (unlockCurrentScan && state.scanId && !state.unlocked && !state.isSample) {
      const uRes = await fetch(`/api/scan/${encodeURIComponent(state.scanId)}/unlock-with-license`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-shipsweep-license': key },
        body: JSON.stringify({ licenseKey: key }),
      });
      const uData = await uRes.json();
      if (uRes.ok && uData.unlocked) {
        saveLastScanSession(state.scanId, { unlocked: true, isSample: false });
        if (uData.report) {
          renderResults(state.scanId, uData.report, { scroll: false, unlocked: true, tier: uData.tier || state.tier, isSample: false });
        } else {
          updateExportGate(true, uData.tier || state.tier);
        }
        if (!silent) setStatus(`${data.tier.name} license active! Full artifacts and Detailed AI Review unlocked.`);
        return true;
      }
      if (!silent && uData.error) {
        setStatus(uData.error, true);
        return true;
      }
    }

    if (!silent) {
      setStatus(`${data.tier.name} license active (${data.aiUsage?.remaining ?? data.tier.monthlyAiQuota} AI audits left this month). Upload a ZIP or paste a GitHub repo to sweep.`);
    }
    return true;
  } catch {
    if (!silent) setStatus('Could not reach license server right now. Please try again.', true);
    return false;
  } finally {
    if (btn && !silent) {
      btn.disabled = false;
      btn.textContent = 'Activate';
    }
  }
}

$('activateLicBtn')?.addEventListener('click', () => {
  validateAndApplyLicense($('licenseKeyInput')?.value || '', { silent: false, unlockCurrentScan: true });
});
$('licenseKeyInput')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    validateAndApplyLicense($('licenseKeyInput')?.value || '', { silent: false, unlockCurrentScan: true });
  }
});
$('clearLicBtn')?.addEventListener('click', () => {
  setSavedLicenseKey('');
  state.licenseInfo = null;
  if ($('licenseKeyInput')) $('licenseKeyInput').value = '';
  renderLicenseBar();
  setStatus('License key cleared from this browser.');
});

// ── Annual / Monthly Billing Toggle (Annual ON by default!) ──────────────────
function setBillingInterval(interval) {
  const isAnnual = interval !== 'monthly';
  state.billingInterval = isAnnual ? 'annual' : 'monthly';

  const sw = $('billingSwitch');
  const btM = $('btMonthly');
  const btA = $('btAnnual');
  const table = $('pricingTable');
  if (sw) {
    sw.classList.toggle('annual', isAnnual);
    sw.setAttribute('aria-checked', String(isAnnual));
  }
  if (btM) btM.classList.toggle('active', !isAnnual);
  if (btA) btA.classList.toggle('active', isAnnual);
  if (table) table.dataset.interval = state.billingInterval;

  for (const planId of ['pro', 'studio', 'scale']) {
    const p = PLAN_PRICING[planId];
    const strikeEl = document.querySelector(`[data-plan-strike="${planId}"]`);
    const amountEl = document.querySelector(`[data-plan-amount="${planId}"]`);
    const subEl = document.querySelector(`[data-plan-sub="${planId}"]`);
    const badgeEl = document.querySelector(`[data-plan-badge="${planId}"]`);
    if (strikeEl) {
      strikeEl.textContent = p.monthly;
      strikeEl.hidden = !isAnnual;
    }
    if (amountEl) {
      amountEl.textContent = isAnnual ? p.annualPerMonth : p.monthly;
    }
    if (subEl) {
      subEl.textContent = isAnnual
        ? `Billed ${p.annualTotal} annually`
        : 'Billed monthly · Cancel anytime';
    }
    if (badgeEl) {
      badgeEl.hidden = !isAnnual;
    }
  }

  if (!state.unlocked) {
    updateExportGate(false, state.tier);
  }

  // Keep Billing Modal toggle & upgrade buttons in sync with the main Pricing toggle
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
}

$('billingSwitch')?.addEventListener('click', () => {
  setBillingInterval(state.billingInterval === 'annual' ? 'monthly' : 'annual');
});
$('btMonthly')?.addEventListener('click', () => setBillingInterval('monthly'));
$('btAnnual')?.addEventListener('click', () => setBillingInterval('annual'));
$('bmBillingSwitch')?.addEventListener('click', () => {
  setBillingInterval(state.billingInterval === 'annual' ? 'monthly' : 'annual');
});
$('bmBtMonthly')?.addEventListener('click', () => setBillingInterval('monthly'));
$('bmBtAnnual')?.addEventListener('click', () => setBillingInterval('annual'));

async function startSubscriptionCheckout({ plan, interval, scanId = '', buttonEl = null } = {}) {
  // If Clerk is ready and user is signed out, prompt clean sign-in first so subscription auto-links to their account!
  if (state.clerkReady && !state.clerkUser) {
    state.pendingCheckout = { plan, interval: interval || state.billingInterval, scanId };
    openClerkSignIn({ redirectToDashboard: false });
    return;
  }

  const origText = buttonEl ? buttonEl.textContent : '';
  if (buttonEl) {
    buttonEl.disabled = true;
    buttonEl.textContent = 'Opening Checkout…';
  }
  try {
    const coInterval = interval || state.billingInterval;
    const coVal = typeof PLAN_PRICING !== 'undefined' ? PLAN_PRICING?.[plan]?.[coInterval] : undefined;
    hcTrack('checkout_started', { plan, interval: coInterval });
    if (typeof window.gtag === 'function') {
      const bc = {
        currency: 'USD',
        items: [{ item_id: `${plan}_${coInterval}`, item_name: `ShipSweep ${plan}`, item_category: 'Subscription', quantity: 1 }],
      };
      if (typeof coVal === 'number') bc.value = coVal;
      window.gtag('event', 'begin_checkout', bc);
    }
    const endpoint = scanId ? `/api/scan/${encodeURIComponent(scanId)}/checkout` : '/api/checkout';
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ plan, interval: interval || state.billingInterval, scanId, ref: getSavedRef() }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Checkout error');
    if (data.alreadyUnlocked) {
      if (buttonEl) {
        buttonEl.disabled = false;
        buttonEl.textContent = origText;
      }
      closeBillingModal();
      await refreshAccountBilling({ fresh: true, unlockCurrent: true });
      if (data.upgraded) {
        const upgPlan = data.tier?.id || plan;
        const upgInterval = interval || state.billingInterval;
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
    const studio = $('studio');
    if (studio && !scanId) studio.scrollIntoView({ behavior: 'smooth', block: 'start' });
    if (buttonEl) {
      buttonEl.disabled = false;
      buttonEl.textContent = origText;
    }
  }
}

document.querySelectorAll('.subscribe-plan-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const plan = btn.dataset.plan || 'pro';
    const attachScanId = state.scanId && !state.isSample && !state.unlocked ? state.scanId : '';
    startSubscriptionCheckout({
      plan,
      interval: state.billingInterval,
      scanId: attachScanId,
      buttonEl: btn,
    });
  });
});

function saveLastScanSession(scanId, { unlocked, isSample, receiptToken } = {}) {
  try {
    if (isSample) return;
    localStorage.setItem(LS_LAST_SCAN, JSON.stringify({ scanId, unlocked: Boolean(unlocked), receiptToken: receiptToken || null, ts: Date.now() }));
  } catch { /* ignore storage errors */ }
}

function getPendingCredit() {
  try { return localStorage.getItem(LS_CREDIT) || ''; } catch { return ''; }
}

function setPendingCredit(token) {
  try {
    if (token) localStorage.setItem(LS_CREDIT, token);
    else localStorage.removeItem(LS_CREDIT);
  } catch { /* ignore */ }
}

$('scanZipBtn').addEventListener('click', async () => {
  if (!state.file) return;
  setStatus(`Sweeping ${state.file.name}…`);
  try {
    const creditToken = getPendingCredit();
    const licenseKey = state.licenseKey || getSavedLicenseKey();
    const data = await runWithProgress(async () => {
      const fd = new FormData();
      fd.append('repo', state.file);
      Object.entries(getOptions()).forEach(([k, v]) => fd.append(k, String(v)));
      if (creditToken) fd.append('creditToken', creditToken);
      const headers = await getAuthHeaders(creditToken ? { 'x-shipsweep-credit': creditToken } : {});
      const res = await fetch('/api/scan/zip', {
        method: 'POST',
        headers,
        body: fd,
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Scan failed');
      return json;
    });
    if (data.unlockedByAccount) {
      setStatus(`Swept & automatically unlocked via your ${data.unlockedTier?.name || data.tier?.name || 'Pro'} subscription in ${data.report.meta.durationMs} ms.`);
    } else if (data.unlockedByLicense) {
      setStatus(`Swept & unlocked via license key in ${data.report.meta.durationMs} ms · $0.00 AI tokens spent.`);
    } else if (data.licenseUpgradeNeeded) {
      const needed = data.report?.requiresEnterprise
        ? 'Contact support@reveolabs.com for an Enterprise quota'
        : `upgrade to ${data.tier?.name || 'a higher plan'} (${(data.tier?.maxLoc || 75000).toLocaleString()} LOC)`;
      setStatus(`Swept ${data.report.meta.projectName} (${data.report.meta.totalLoc.toLocaleString()} LOC). Exceeds your current plan's LOC cap; ${needed}.`, true);
    } else if (data.redeemedCredit) {
      setPendingCredit('');
      setStatus(`Paid credit redeemed! ${data.report.meta.projectName} unlocked in ${data.report.meta.durationMs} ms.`);
    } else {
      setStatus(`Sweep complete in ${data.report.meta.durationMs} ms · $0.00 AI tokens spent.`);
    }
    saveLastScanSession(data.scanId, { unlocked: data.unlocked, isSample: false, receiptToken: data.receiptToken });
    renderResults(data.scanId, data.report, { scroll: true, unlocked: data.unlocked !== false, tier: data.tier, isSample: false });
    hcTrack('scan_completed', { mode: 'zip', score: data.report?.score, findings: data.report?.summary?.totalFindings });
  } catch (err) {
    setStatus(err.message, true);
  }
});

// Public GitHub URL scan
async function triggerGithubScan() {
  const repoUrl = $('ghUrlInput')?.value.trim();
  if (!repoUrl) {
    setStatus('Paste a public GitHub repo URL or owner/repo first.', true);
    return;
  }
  setStatus(`Fetching & sweeping ${repoUrl}…`);
  try {
    const creditToken = getPendingCredit();
    const licenseKey = state.licenseKey || getSavedLicenseKey();
    const data = await runWithProgress(async () => {
      const headers = await getAuthHeaders({
        'Content-Type': 'application/json',
        ...(creditToken ? { 'x-shipsweep-credit': creditToken } : {}),
      });
      const res = await fetch('/api/scan/github', {
        method: 'POST',
        headers,
        body: JSON.stringify({ ...getOptions(), repoUrl, creditToken }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'GitHub sweep failed');
      return json;
    });
    if (data.unlockedByAccount) {
      setStatus(`Swept & automatically unlocked ${data.report.meta.projectName} via your ${data.unlockedTier?.name || data.tier?.name || 'Pro'} subscription in ${data.report.meta.durationMs} ms.`);
    } else if (data.unlockedByLicense) {
      setStatus(`Swept & unlocked ${data.report.meta.projectName} via license key in ${data.report.meta.durationMs} ms.`);
    } else if (data.licenseUpgradeNeeded) {
      const needed = data.report?.requiresEnterprise
        ? 'Contact support@reveolabs.com for an Enterprise quota'
        : `upgrade to ${data.tier?.name || 'a higher plan'} (${(data.tier?.maxLoc || 75000).toLocaleString()} LOC)`;
      setStatus(`Swept ${data.report.meta.projectName} (${data.report.meta.totalLoc.toLocaleString()} LOC). Exceeds your current plan's LOC cap; ${needed}.`, true);
    } else if (data.redeemedCredit) {
      setPendingCredit('');
      setStatus(`Paid credit redeemed! ${data.report.meta.projectName} unlocked in ${data.report.meta.durationMs} ms.`);
    } else {
      setStatus(`Swept ${data.report.meta.projectName} in ${data.report.meta.durationMs} ms · $0.00 AI tokens spent.`);
    }
    saveLastScanSession(data.scanId, { unlocked: data.unlocked, isSample: false, receiptToken: data.receiptToken });
    renderResults(data.scanId, data.report, { scroll: true, unlocked: data.unlocked !== false, tier: data.tier, isSample: false });
    hcTrack('scan_completed', { mode: 'github', score: data.report?.score, findings: data.report?.summary?.totalFindings });
  } catch (err) {
    setStatus(err.message, true);
  }
}

$('scanGhBtn')?.addEventListener('click', triggerGithubScan);
$('ghUrlInput')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') triggerGithubScan();
});

// Live Outside-In URL Deployment Security Probe (zero source code upload needed!)
async function triggerLiveUrlProbe() {
  const url = $('liveUrlInput')?.value.trim();
  if (!url) {
    setStatus('Enter a live staging or production URL (e.g. https://myapp.vercel.app).', true);
    return;
  }
  setStatus(`Running outside-in security probe on ${url}...`);
  try {
    const creditToken = getPendingCredit();
    const data = await runWithProgress(async () => {
      const headers = await getAuthHeaders({
        'Content-Type': 'application/json',
        ...(creditToken ? { 'x-shipsweep-credit': creditToken } : {}),
      });
      const res = await fetch('/api/scan/url', {
        method: 'POST',
        headers,
        body: JSON.stringify({ url, creditToken }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Live URL probe failed');
      return json;
    });
    const lc = data.report?.meta?.liveChecks || {};
    const summaryBits = `${lc.jsBundlesScanned || 0} live JS bundles · ${lc.sourceMapsExposed || 0} exposed maps · ${data.report.meta.durationMs} ms`;
    if (data.unlockedByAccount) {
      setStatus(`Live outside-in probe unlocked via ${data.unlockedTier?.name || 'Pro'} (${summaryBits}).`);
    } else if (data.unlockedByLicense) {
      setStatus(`Live outside-in probe unlocked via license key (${summaryBits}).`);
    } else {
      setStatus(`Live bundle & RLS check complete (${summaryBits}). Subscribe to unblur all findings and run Detailed AI Review.`);
    }
    saveLastScanSession(data.scanId, { unlocked: data.unlocked, isSample: false, receiptToken: data.receiptToken });
    renderResults(data.scanId, data.report, { scroll: true, unlocked: data.unlocked !== false, tier: data.tier, isSample: false });
    hcTrack('scan_completed', { mode: 'url', score: data.report?.score, findings: data.report?.summary?.totalFindings });
  } catch (err) {
    setStatus(err.message, true);
  }
}

$('scanUrlBtn')?.addEventListener('click', triggerLiveUrlProbe);
$('liveUrlInput')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') triggerLiveUrlProbe();
});

// Subscription checkout unlock inside Studio
$('unlockBtn')?.addEventListener('click', () => {
  if (!state.scanId) return;
  if (state.report?.requiresEnterprise) {
    window.location.href = 'mailto:support@reveolabs.com?subject=ShipSweep%20Enterprise%20Quota';
    return;
  }
  const planId = getRequiredPlanId(state.tier);
  startSubscriptionCheckout({
    plan: planId,
    interval: state.billingInterval,
    scanId: state.scanId,
    buttonEl: $('unlockBtn'),
  });
});

// Live re-sweep when options change on sample repo only (never overwrite user ZIP or GitHub scans!)
document.querySelectorAll('.opt-chip input').forEach((inp) => {
  inp.addEventListener('change', () => {
    if (state.isSample && state.report) {
      runSampleScan({ scrollToStudio: false, silent: true });
    }
  });
});

// ── Tabs & Filters ───────────────────────────────────────────────────────────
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

// Copy CLI & Prompt
const cliCopyBtn = $('cliCopyBtn');
if (cliCopyBtn) {
  cliCopyBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('cliText').textContent);
      cliCopyBtn.textContent = 'Copied ✓';
      setTimeout(() => (cliCopyBtn.textContent = 'Copy'), 1500);
    } catch {
      cliCopyBtn.textContent = 'Copy';
    }
  });
}

$('aiUpsellBtn')?.addEventListener('click', () => {
  if (state.report?.requiresEnterprise) {
    window.location.href = 'mailto:support@reveolabs.com?subject=ShipSweep%20Enterprise%20Quota';
    return;
  }
  const planId = getRequiredPlanId(state.tier);
  startSubscriptionCheckout({
    plan: planId,
    interval: state.billingInterval,
    scanId: state.scanId && !state.isSample ? state.scanId : '',
    buttonEl: $('aiUpsellBtn'),
  });
});

// Structured Detailed AI Review Renderer (server-included OR BYO key)
function renderAiResult(data) {
  const box = $('aiStructuredOutput');
  const rawOut = $('aiReviewOutput');
  if (!box) return;

  if (data.structured && Array.isArray(data.structured.findings)) {
    if (rawOut) rawOut.hidden = true;
    box.hidden = false;
    const { summary, findings } = data.structured;
    const usageText = data.usage
      ? `${data.usage.prompt_tokens || 0} in / ${data.usage.completion_tokens || 0} out tokens`
      : '';
    const cards = findings
      .map((item, idx) => {
        const verdictLabel =
          item.verdict === 'real_risk'
            ? 'REAL RISK'
            : item.verdict === 'false_positive'
              ? 'FALSE POSITIVE'
              : 'NEEDS REVIEW';
        const fixId = `ai-fix-${idx}`;
        return `
          <div class="ai-card ai-v-${escapeHtml(item.verdict)}">
            <div class="ai-card-head">
              <div class="ai-card-badges">
                <span class="ai-verdict ai-verdict-${escapeHtml(item.verdict)}">${verdictLabel}</span>
                <span class="sev sev-${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span>
              </div>
              <span class="finding-loc">${escapeHtml(item.file)}:${item.line}</span>
            </div>
            <p class="ai-impact">${escapeHtml(item.impact)}</p>
            ${
              item.fixCode
                ? `<div class="ai-fix-wrap">
                     <div class="ai-fix-bar">
                       <span>SUGGESTED FIX</span>
                       <button class="ai-copy-fix" type="button" data-fix-target="${fixId}">Copy Fix</button>
                     </div>
                     <pre class="ai-fix-code" id="${fixId}">${highlightCode(item.fixCode)}</pre>
                   </div>`
                : ''
            }
            ${item.explanation ? `<p class="ai-note">${escapeHtml(item.explanation)}</p>` : ''}
          </div>`;
      })
      .join('');

    box.innerHTML = `
      <div class="ai-summary-banner">
        <div>
          <strong>Detailed AI Review</strong>
          <p>${escapeHtml(summary || '')}</p>
        </div>
        ${usageText ? `<span class="token-pill">${escapeHtml(usageText)}${data.cached ? ' · cached' : ''}</span>` : ''}
      </div>
      <div class="ai-cards-grid">${cards || '<div class="finding-empty">No high-risk findings flagged.</div>'}</div>
    `;

    box.querySelectorAll('.ai-copy-fix').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const el = document.getElementById(btn.dataset.fixTarget);
        if (!el) return;
        try {
          await navigator.clipboard.writeText(el.textContent);
          btn.textContent = 'Copied ✓';
          setTimeout(() => (btn.textContent = 'Copy Fix'), 1400);
        } catch {
          btn.textContent = 'Copy';
        }
      });
    });
    return;
  }

  // Fallback raw text (safe even when #aiReviewOutput is not in DOM)
  if (rawOut) {
    box.hidden = true;
    rawOut.hidden = false;
    rawOut.textContent = data.raw || data.review || 'No output returned.';
  } else {
    box.hidden = false;
    box.innerHTML = `<pre class="ai-fix-code">${escapeHtml(data.raw || data.review || 'No output returned.')}</pre>`;
  }
}

async function executeAiReview() {
  if (!state.scanId) return;
  const box = $('aiStructuredOutput');
  const rawOut = $('aiReviewOutput');
  box.hidden = false;
  if (rawOut) rawOut.hidden = true;
  box.innerHTML = `<div class="finding-empty">Running Detailed AI Review…</div>`;
  try {
    const headers = await getAuthHeaders({ 'Content-Type': 'application/json' });
    const res = await fetch(`/api/scan/${state.scanId}/ai-review`, {
      method: 'POST',
      headers,
      body: JSON.stringify({}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'AI review failed');
    if (data.aiUsage) {
      if (state.accountBilling?.active) state.accountAiUsage = data.aiUsage;
      if (state.licenseInfo) state.licenseInfo.aiUsage = data.aiUsage;
      renderAccountUI();
    }
    renderAiResult(data);
  } catch (err) {
    box.innerHTML = `<div class="status-msg error">${escapeHtml(err.message)}</div>`;
  }
}

$('runIncludedAiBtn')?.addEventListener('click', () => executeAiReview());

// ── Animated Master-Detail Findings Screen Viewer ────────────────────────────
function getFilteredFindings() {
  if (!state.report) return [];
  return state.report.findings.filter(
    (f) => state.sevFilter === 'all' || f.severity === state.sevFilter
  );
}

function buildCodeLinesHtml(finding) {
  if (!finding.snippet) {
    const fallback = finding.match
      ? `// Flagged token in ${finding.file}\n${finding.match}`
      : `// Reported at ${finding.file}:${finding.line}`;
    return `<div class="sv-code-line sv-line-hot"><span class="sv-ln">${finding.line}</span><span class="sv-lc">${highlightCode(fallback)}</span></div>`;
  }
  const rawLines = finding.snippet.split('\n');
  // Parse numbered lines from pipeline ("  15 | const ...") and center tightly (±5 lines)
  const parsed = rawLines.map((l) => {
    const m = l.match(/^\s*(\d+)\s*\|\s?(.*)$/);
    return m ? { num: Number(m[1]), text: m[2] } : { num: null, text: l };
  });
  const targetPos = parsed.findIndex((p) => p.num === finding.line);
  let slice = parsed;
  if (targetPos !== -1) {
    const start = Math.max(0, targetPos - 4);
    const end = Math.min(parsed.length, targetPos + 6);
    slice = parsed.slice(start, end);
  } else {
    slice = parsed.slice(0, 10);
  }

  return slice
    .map((p) => {
      const isHot = p.num === finding.line;
      // Redact visible API key strings on secret findings inside code viewer
      const display =
        finding.category === 'secrets' && isHot && finding.match
          ? p.text.replace(/(sk-(?:proj-|ant-)?|sk_live_|rk_live_|AKIA|ghp_|xox[baprs]-)[A-Za-z0-9_-]{8,}/g, '$1••••••••••••')
          : p.text;
      return `<div class="sv-code-line ${isHot ? 'sv-line-hot' : ''}"><span class="sv-ln">${p.num ?? ''}</span><span class="sv-lc">${highlightCode(display)}</span></div>`;
    })
    .join('');
}

function renderActiveInspector(items) {
  const stage = $('svInspector');
  const countEl = $('findingsVisibleCount');
  const crumb = $('svCrumb');
  if (!items.length) {
    if (countEl) countEl.textContent = '00 / 00';
    stage.innerHTML = `<div class="finding-empty">No findings match this severity filter.</div>`;
    return;
  }

  if (state.activeFindingIdx >= items.length) state.activeFindingIdx = 0;
  if (state.activeFindingIdx < 0) state.activeFindingIdx = items.length - 1;

  const f = items[state.activeFindingIdx];
  if (countEl) {
    countEl.textContent = `${String(state.activeFindingIdx + 1).padStart(2, '0')} / ${String(items.length).padStart(2, '0')}`;
  }
  if (crumb) {
    crumb.textContent = `${state.report.meta.projectName} / ${f.file}:${f.line}`;
  }

  // Highlight active row in rail & gently keep it visible without jumping page scroll
  const rail = $('findingsList');
  rail.querySelectorAll('.sv-row').forEach((row, idx) => {
    const isAct = idx === state.activeFindingIdx;
    row.classList.toggle('active', isAct);
    row.setAttribute('aria-selected', String(isAct));
    if (isAct) {
      const rTop = row.offsetTop;
      const rBot = rTop + row.offsetHeight;
      if (rTop < rail.scrollTop) rail.scrollTop = rTop - 8;
      else if (rBot > rail.scrollTop + rail.clientHeight) rail.scrollTop = rBot - rail.clientHeight + 8;
    }
  });

  // Trigger crisp enter animation on inspector pane
  stage.classList.remove('sv-animate');
  void stage.offsetWidth;
  if (f.redacted) {
    const planId = getRequiredPlanId(state.tier);
    const planLabel = state.report?.requiresEnterprise ? 'Enterprise' : PLAN_PRICING[planId]?.name || 'Pro';
    stage.innerHTML = `
      <div class="sv-insp-head">
        <div class="sv-insp-badges">
          <span class="sev sev-${f.severity}">${f.severity}</span>
          <span class="sv-cat">${escapeHtml(f.category)}</span>
        </div>
        <span class="sv-insp-loc">Locked on Free Tier</span>
      </div>
      <div class="sv-blur-wrap">
        <div class="sv-blur-content">
          <h4 class="sv-insp-title">${escapeHtml(f.title)}</h4>
          <div class="sv-code-frame">
            <div class="sv-code-head">
              <span>${escapeHtml(f.file)}</span>
              <span>LINE •• FLAGGED</span>
            </div>
            <div class="sv-code-body">
              <div class="sv-code-line"><span class="sv-ln">1</span><span class="sv-lc">const handler = async (req, res) =&gt; {</span></div>
              <div class="sv-code-line sv-line-hot"><span class="sv-ln">2</span><span class="sv-lc">  // sensitive vulnerability details hidden</span></div>
              <div class="sv-code-line"><span class="sv-ln">3</span><span class="sv-lc">  return executeProtectedOperation(input);</span></div>
              <div class="sv-code-line"><span class="sv-ln">4</span><span class="sv-lc">};</span></div>
            </div>
          </div>
          <div class="sv-advice">
            <span class="sv-advice-tag">REMEDIATION</span>
            <p>Upgrade to reveal the exact line, vulnerability details, and remediation guidance.</p>
          </div>
        </div>
        <div class="sv-blur-overlay">
          <strong>${f.severity.toUpperCase()} vulnerability hidden on Free Tier</strong>
          <p>Subscribe to ${planLabel} to reveal exact file paths, vulnerable code lines, clean ZIP downloads, and Detailed AI Review.</p>
          <button type="button" class="btn-vermilion btn-sm sv-unlock-inline">${state.report?.requiresEnterprise ? 'Contact Sales (250k+ LOC) →' : 'Unlock Critical &amp; High Findings →'}</button>
        </div>
      </div>
    `;
    stage.querySelector('.sv-unlock-inline')?.addEventListener('click', (e) => {
      if (state.report?.requiresEnterprise) {
        window.location.href = 'mailto:support@reveolabs.com?subject=ShipSweep%20Enterprise%20Quota';
        return;
      }
      startSubscriptionCheckout({ plan: planId, interval: state.billingInterval, scanId: state.scanId, buttonEl: e.currentTarget });
    });
  } else {
    stage.innerHTML = `
      <div class="sv-insp-head">
        <div class="sv-insp-badges">
          <span class="sev sev-${f.severity}">${f.severity}</span>
          <span class="sv-cat">${escapeHtml(f.category)}</span>
          ${f.isProofPreview ? '<span class="badge-proof">FREE PROOF PREVIEW</span>' : ''}
          ${f.autoFixable ? '<span class="badge-subtle">Auto-fixed in clean ZIP</span>' : ''}
        </div>
        <span class="sv-insp-loc">${escapeHtml(f.file)}:${f.line}</span>
      </div>
      <h4 class="sv-insp-title">${escapeHtml(f.title.replace(/`/g, ''))}</h4>
      <div class="sv-code-frame">
        <div class="sv-code-head">
          <span>${escapeHtml(f.file)}</span>
          <span>LINE ${f.line} FLAGGED</span>
        </div>
        <div class="sv-code-body">${buildCodeLinesHtml(f)}</div>
      </div>
      <div class="sv-advice">
        <span class="sv-advice-tag">REMEDIATION</span>
        <p>${escapeHtml(f.advice || f.remediation || '')}</p>
      </div>
    `;
  }
  stage.classList.add('sv-animate');

  // Reset animated tour bar
  const fill = $('svTourProgress');
  if (fill) {
    fill.classList.remove('running');
    void fill.offsetWidth;
    if (state.tourPlaying) fill.classList.add('running');
  }
}

function renderFindingsViewer() {
  const items = getFilteredFindings();
  const rail = $('findingsList');
  if (!items.length) {
    rail.innerHTML = `<div class="finding-empty">Clean</div>`;
    rail.scrollTop = 0;
  renderActiveInspector(items);
    return;
  }

  rail.innerHTML = items
    .map(
      (f, idx) => `
      <button class="sv-row ${idx === state.activeFindingIdx ? 'active' : ''}" data-idx="${idx}" type="button" role="option">
        <span class="sv-dot sv-dot-${f.severity}"></span>
        <span class="sv-row-main">
          <strong>${escapeHtml(f.title.replace(/`/g, ''))}</strong>
          <small>${escapeHtml(f.file)}:${f.line}</small>
        </span>
      </button>`
    )
    .join('');

  rail.querySelectorAll('.sv-row').forEach((btn) => {
    btn.addEventListener('click', () => {
      stopTour();
      state.activeFindingIdx = Number(btn.dataset.idx);
      renderActiveInspector(getFilteredFindings());
    });
  });

  rail.scrollTop = 0;
  renderActiveInspector(items);
}

function stopTour() {
  state.tourPlaying = false;
  clearInterval(state.tourTimer);
  const btn = $('svTourBtn');
  const lbl = $('svTourLabel');
  const fill = $('svTourProgress');
  if (btn) btn.classList.remove('active');
  if (lbl) lbl.textContent = 'Paused';
  if (fill) fill.classList.remove('running');
}

function startTour() {
  clearInterval(state.tourTimer);
  state.tourPlaying = true;
  const btn = $('svTourBtn');
  const lbl = $('svTourLabel');
  const fill = $('svTourProgress');
  if (btn) btn.classList.add('active');
  if (lbl) lbl.textContent = 'Auto-Tour';
  if (fill) {
    fill.classList.remove('running');
    void fill.offsetWidth;
    fill.classList.add('running');
  }
  state.tourTimer = setInterval(() => {
    if (!state.tourPlaying) return;
    const items = getFilteredFindings();
    if (items.length <= 1) return;
    state.activeFindingIdx = (state.activeFindingIdx + 1) % items.length;
    renderActiveInspector(items);
  }, 3600);
}

$('svTourBtn')?.addEventListener('click', () => {
  if (state.tourPlaying) stopTour();
  else startTour();
});
$('svPrevBtn')?.addEventListener('click', () => {
  stopTour();
  const items = getFilteredFindings();
  if (!items.length) return;
  state.activeFindingIdx = (state.activeFindingIdx - 1 + items.length) % items.length;
  renderActiveInspector(items);
});
$('svNextBtn')?.addEventListener('click', () => {
  stopTour();
  const items = getFilteredFindings();
  if (!items.length) return;
  state.activeFindingIdx = (state.activeFindingIdx + 1) % items.length;
  renderActiveInspector(items);
});
$('findingsViewer')?.addEventListener('mouseenter', () => {
  if (state.tourPlaying) {
    clearInterval(state.tourTimer);
    $('svTourProgress')?.classList.remove('running');
  }
});
$('findingsViewer')?.addEventListener('mouseleave', () => {
  if (state.tourPlaying) startTour();
});

// ── Master-Detail Diff Viewer ────────────────────────────────────────────────
function renderActiveDiff() {
  const container = $('diffsList');
  const crumb = $('diffCrumb');
  if (state.report.diffsLocked) {
    if (crumb) crumb.textContent = 'shipsweep.patch (Locked)';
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
      const planId = getRequiredPlanId(state.tier);
      startSubscriptionCheckout({ plan: planId, interval: state.billingInterval, scanId: state.scanId, buttonEl: e.currentTarget });
    });
    return;
  }
  const diffs = state.report.diffs;
  if (!diffs.length) {
    container.innerHTML = `<div class="finding-empty">No modifications needed.</div>`;
    return;
  }
  const d = diffs[state.activeDiffIdx] || diffs[0];
  if (crumb) crumb.textContent = `${d.file}  (${fmtBytes(d.beforeBytes)} → ${fmtBytes(d.afterBytes)})`;

  $('diffFileList')?.querySelectorAll('.sv-row').forEach((row, i) => {
    row.classList.toggle('active', i === state.activeDiffIdx);
  });

  const lines = d.patch
    .split('\n')
    .map((line) => {
      if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@') || line.startsWith('===')) {
        return `<span class="diff-meta">${escapeHtml(line)}</span>`;
      }
      if (line.startsWith('+')) return `<span class="diff-add">+${highlightCode(line.slice(1))}</span>`;
      if (line.startsWith('-')) return `<span class="diff-del">-${highlightCode(line.slice(1))}</span>`;
      return `${highlightCode(line)}\n`;
    })
    .join('');

  container.innerHTML = `<div class="diff-body sv-diff-code">${lines}</div>`;
}

function renderDiffsViewer() {
  const rail = $('diffFileList');
  const countEl = $('diffsVisibleCount');
  const diffs = state.report.diffs;
  if (countEl) countEl.textContent = `${diffs.length} modified file${diffs.length === 1 ? '' : 's'}`;
  if (!diffs.length) {
    rail.innerHTML = `<div class="finding-empty">None</div>`;
    renderActiveDiff();
    return;
  }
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
  const table = $('sizesTable');
  const rows = state.report.sizeStats.perFile;
  if (!rows.length) {
    table.innerHTML = `<div class="muted">No size changes recorded.</div>`;
    return;
  }
  table.innerHTML = rows
    .map((r) => {
      const pctRemaining = r.originalBytes > 0 ? Math.max(4, Math.round((r.minifiedBytes / r.originalBytes) * 100)) : 100;
      return `
        <div class="size-row">
          <span class="size-file" title="${escapeHtml(r.file)}">${escapeHtml(r.file)}</span>
          <div class="bar-track"><div class="bar-min" style="width:${pctRemaining}%"></div></div>
          <span class="size-nums">${fmtBytes(r.originalBytes)} → ${fmtBytes(r.minifiedBytes)} <strong>-${r.savedPct}%</strong></span>
        </div>`;
    })
    .join('');
}

function updateExportGate(unlocked, tier) {
  state.unlocked = unlocked;
  state.tier = tier || null;
  const unlockBtn = $('unlockBtn');
  const gated = [$('dlClean'), $('dlMin'), $('dlPatch'), $('dlReport')];
  if (!unlocked) {
    if (unlockBtn) {
      unlockBtn.hidden = false;
      unlockBtn.disabled = false;
      if (state.report?.requiresEnterprise) {
        unlockBtn.textContent = 'Contact Sales (250k+ LOC) →';
      } else {
        const planId = getRequiredPlanId(tier);
        const p = PLAN_PRICING[planId];
        const isAnnual = state.billingInterval !== 'monthly';
        unlockBtn.textContent = isAnnual
          ? `Subscribe ${p.name} (${p.annualPerMonth}/mo · 22% off)`
          : `Subscribe ${p.name} (${p.monthly}/mo)`;
      }
    }
    gated.forEach((a) => {
      if (a) a.classList.add('dl-locked');
    });
  } else {
    if (unlockBtn) unlockBtn.hidden = true;
    gated.forEach((a) => {
      if (a) a.classList.remove('dl-locked');
    });
  }
}

function renderResults(scanId, report, { scroll = false, unlocked = true, tier = null, isSample = false } = {}) {
  state.scanId = scanId;
  state.report = report;
  state.isSample = Boolean(isSample);
  state.activeFindingIdx = 0;
  $('results').hidden = false;
  updateExportGate(unlocked, tier);

  const circ = 326.72;
  const ring = $('scoreRing');
  ring.style.strokeDashoffset = String(circ - (report.score / 100) * circ);
  ring.style.stroke =
    report.score >= 85 ? '#3730a3' : report.score >= 60 ? '#c96a0b' : '#e63e26';

  $('scoreValue').textContent = report.score;
  $('gradeLabel').textContent = report.grade;
  $('repoMeta').textContent = `${report.meta.filesScanned} files · ${report.meta.totalLoc.toLocaleString()} LOC · ${report.meta.durationMs} ms`;
  $('stackPills').innerHTML = report.meta.stacks
    .map((s) => `<span class="stack-pill">${escapeHtml(s)}</span>`)
    .join('');

  const critHigh = report.countsBySeverity.critical + report.countsBySeverity.high;
  $('kpiIssues').textContent = critHigh;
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

  renderFindingsViewer();
  renderDiffsViewer();
  renderSizes();

  const savingsClause = ab.tokenSavingsPct >= 15
    ? ` (${ab.tokenSavingsPct}% fewer tokens than full-repo scanning)`
    : '';
  $('aiBudgetSummary').textContent =
    `${ab.targetsCount} high-priority risk target${ab.targetsCount === 1 ? '' : 's'} queued for Detailed AI Review${savingsClause}.`;
  const upsellCard = $('aiUpsellCard');
  if (upsellCard) upsellCard.hidden = unlocked && !state.isSample;
  if ($('runIncludedAiBtn')) $('runIncludedAiBtn').hidden = !unlocked || state.isSample;
  const aiStruct = $('aiStructuredOutput');
  if (aiStruct) { aiStruct.hidden = true; aiStruct.innerHTML = ''; }
  if ($('aiReviewOutput')) $('aiReviewOutput').hidden = true;

  startTour();

  if (scroll) {
    setTimeout(() => $('results').scrollIntoView({ behavior: 'smooth', block: 'start' }), 100);
  }
}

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
  } catch { /* ignore storage errors */ }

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
  } catch { /* ignore storage errors */ }

  return true;
}

// Verify Polar checkout with automatic retry polling (handles 1-5s confirmation latency cleanly)
async function pollVerifyPayment(scanId, sessionId) {
  const maxAttempts = 8;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    setStatus(`Confirming payment (${attempt}/${maxAttempts})…`);
    try {
      const res = await fetch(`/api/scan/${encodeURIComponent(scanId)}/verify`, {
        method: 'POST',
        headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ sessionId }),
      });
      const data = await res.json();
      if (res.ok && data.unlocked) return data;
      if (!data.retryable && res.status !== 402) return null;
    } catch {
      // transient network hiccup, retry
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  return null;
}

// Handle Clerk auth boot, post-Polar redirect unlock, subscription welcome, OR default sample repo!
window.addEventListener('DOMContentLoaded', async () => {
  // Annual billing toggle defaults to ON
  setBillingInterval('annual');

  // Boot Clerk Auth & auto-sync active subscription
  await initClerkAuth();

  // Auto-restore optional saved CLI license key
  const savedLic = getSavedLicenseKey();
  if (savedLic) {
    await validateAndApplyLicense(savedLic, { silent: true, unlockCurrentScan: false });
  }

  const params = new URLSearchParams(window.location.search);
  const unlockedId = params.get('unlocked');
  const subscribed = params.get('subscribed');
  const sessionId = params.get('session_id');
  const planParam = params.get('plan');
  const intervalParam = params.get('interval');
  const cancelledScan = params.get('scan');

  // 1a. Returning from direct pricing-card subscription checkout (no scan attached yet)
  if (subscribed === '1') {
    const studio = $('studio');
    if (studio) studio.scrollIntoView({ behavior: 'smooth', block: 'start' });
    const billingRes = await refreshAccountBilling({ fresh: true });
    if ((sessionId && !/^\{/.test(sessionId)) || billingRes?.billing?.active) {
      trackXPurchaseConversion({
        plan: planParam || billingRes?.billing?.planId || 'pro',
        interval: intervalParam || billingRes?.billing?.interval || 'annual',
        conversionId: sessionId || (billingRes?.billing?.subscriptionId ? `sub_${billingRes.billing.subscriptionId}` : ''),
      });
    }
    setStatus('Subscription active! Your account is unlocked automatically across all sweeps. Manage or cancel anytime under Billing.');
    window.history.replaceState({}, '', '/#studio');
    runSampleScan({ scrollToStudio: false, silent: true });
    return;
  }

  // 1b. Returning from successful Polar checkout with an attached scan
  if (unlockedId && sessionId) {
    const studio = $('studio');
    if (studio) studio.scrollIntoView({ behavior: 'smooth', block: 'start' });
    const data = await pollVerifyPayment(unlockedId, sessionId);
    const billingRes = await refreshAccountBilling({ fresh: true });
    if ((data && (data.unlocked || data.needsReupload)) || billingRes?.billing?.active) {
      trackXPurchaseConversion({
        plan: data?.tier?.id || planParam || billingRes?.billing?.planId || 'pro',
        interval: intervalParam || billingRes?.billing?.interval || 'annual',
        conversionId: sessionId,
      });
    }
    if (data && data.needsReupload && data.creditToken) {
      setPendingCredit(data.creditToken);
      setStatus(data.message || 'Subscription verified! Re-upload your repo to unlock immediately.');
      window.history.replaceState({}, '', '/#studio');
      runSampleScan({ scrollToStudio: false, silent: true });
      return;
    }
    if (data && data.unlocked && data.report) {
      saveLastScanSession(data.scanId, { unlocked: true, isSample: false, receiptToken: data.receiptToken });
      setStatus('Subscription verified! Full artifacts & Detailed AI Review unlocked. Manage or cancel anytime under Billing.');
      renderResults(data.scanId, data.report, { scroll: true, unlocked: true, tier: data.tier, isSample: false });
      if (data.aiReview) renderAiResult(data.aiReview);
      window.history.replaceState({}, '', '/#studio');
      return;
    }
    setStatus('Subscription is still confirming. Refresh in a few seconds or open Billing in the header.', true);
  }

  // 2. Returning from canceled checkout -> restore their scan so they don't lose work
  if (cancelledScan) {
    try {
      const res = await fetch(`/api/scan/${encodeURIComponent(cancelledScan)}`);
      if (res.ok) {
        const data = await res.json();
        setStatus('Checkout cancelled. Your scan is still ready whenever you want to subscribe or enter a license key.');
        renderResults(data.scanId, data.report, { scroll: true, unlocked: data.unlocked, tier: data.tier, isSample: false });
        window.history.replaceState({}, '', '/#studio');
        return;
      }
    } catch { /* fall through */ }
  }

  // 3. Pending paid credit banner (if user had to reload before re-uploading)
  if (getPendingCredit()) {
    setStatus('You have an active sweep credit ready. Upload a ZIP or paste a GitHub URL to unlock immediately.');
  }

  // 4. Restore recent non-sample scan on page refresh (keeps paid exports alive across reloads for 24h!)
  try {
    const savedRaw = localStorage.getItem(LS_LAST_SCAN);
    if (savedRaw) {
      const saved = JSON.parse(savedRaw);
      if (saved?.scanId && saved.unlocked && Date.now() - saved.ts < 24 * 60 * 60 * 1000) {
        const res = await fetch(`/api/scan/${encodeURIComponent(saved.scanId)}`);
        if (res.ok) {
          const data = await res.json();
          setStatus(`Restored your unlocked sweep for ${data.report.meta.projectName} (valid 24h).`);
          renderResults(data.scanId, data.report, { scroll: false, unlocked: data.unlocked, tier: data.tier, isSample: false });
          if (data.aiReview) renderAiResult(data.aiReview);
          return;
        }
        // Clear expired scan ID so subsequent page loads do not trigger repeated 404 requests
        localStorage.removeItem(LS_LAST_SCAN);
      }
    }
  } catch { /* ignore */ }

  runSampleScan({ scrollToStudio: false, silent: true });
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

// Track pricing section views once per page load (IntersectionObserver + nav clicks)
(function initPricingViewTracking() {
  let sent = false;
  const mark = (source) => {
    if (sent) return;
    sent = true;
    hcTrack('pricing_viewed', { source });
  };
  document.querySelectorAll('a[href="#pricing"]').forEach((a) => {
    a.addEventListener('click', () => mark('nav_click'));
  });
  const el = document.getElementById('pricing');
  if (el && typeof IntersectionObserver === 'function') {
    const obs = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) {
        mark('scroll');
        obs.disconnect();
      }
    }, { threshold: 0.25 });
    obs.observe(el);
  }
})();
