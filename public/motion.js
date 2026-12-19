/**
 * ShipSweep Motion Engine
 * 1:1 scroll-scrubbed Vermilion Laser Scan-Beam Diff, interactive beam drag,
 * adaptive Light <-> Midnight Indigo header, sticky 4-stage architecture scrub,
 * word-by-word illumination, monospace scramble & FAQ pixel morph.
 */
(function () {
  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const clamp = (v, min = 0, max = 1) => Math.max(min, Math.min(max, v));

  // ── 1. Split words for word-by-word scroll illumination ────────────────────
  document.querySelectorAll('[data-word-reveal]').forEach((el) => {
    const words = el.textContent.trim().split(/\s+/);
    el.innerHTML = words.map((w) => `<span class="wr-word">${w}</span>`).join(' ');
  });

  // ── 2. Monospace Hex/ASCII Text Scramble ───────────────────────────────────
  const SCRAMBLE = '0123456789abcdef_#/*';
  function runScramble(el) {
    if (prefersReduced) return;
    const target = el.dataset.scrambleText || el.textContent;
    el.dataset.scrambleText = target;
    let frame = 0;
    const total = 14;
    clearInterval(el._st);
    el._st = setInterval(() => {
      frame++;
      const p = frame / total;
      el.textContent = target
        .split('')
        .map((ch, i) => (ch === ' ' || ch === '→' ? ch : i / target.length < p ? ch : SCRAMBLE[(Math.random() * SCRAMBLE.length) | 0]))
        .join('');
      if (frame >= total) {
        clearInterval(el._st);
        el.textContent = target;
      }
    }, 22);
  }
  document.querySelectorAll('[data-scramble]').forEach((el) => {
    el.dataset.scrambleText = el.textContent;
    el.addEventListener('mouseenter', () => runScramble(el));
  });

  // ── 3. FAQ Pixel + -> — Accordion ──────────────────────────────────────────
  document.querySelectorAll('.acc-trigger').forEach((btn) => {
    btn.addEventListener('click', () => {
      const item = btn.closest('.acc-item');
      const isOpen = item.classList.contains('open');
      item.parentElement.querySelectorAll('.acc-item.open').forEach((el) => {
        el.classList.remove('open');
        el.querySelector('.acc-trigger').setAttribute('aria-expanded', 'false');
      });
      if (!isOpen) {
        item.classList.add('open');
        btn.setAttribute('aria-expanded', 'true');
      }
    });
  });

  // ── 4. Laser Beam Drag / Hover Override + Scroll Scrub ─────────────────────
  const siteHeader = document.getElementById('siteHeader');
  const hdrCoord = document.getElementById('hdrCoord');
  const darkSections = document.querySelectorAll('[data-theme="dark"]');

  const beamWrap = document.getElementById('scan-beam');
  const beamStage = document.getElementById('beamStage');
  const beamPct = document.getElementById('beamPct');
  const beamFlags = document.getElementById('beamFlags');
  const beamBytes = document.getElementById('beamBytes');
  const beamLaserTag = document.getElementById('beamLaserTag');
  const beamHint = document.getElementById('beamHint');

  const archWrap = document.getElementById('architecture');
  const archSteps = document.querySelectorAll('.arch-step');
  const archPanels = document.querySelectorAll('.arch-panel');
  const archCounter = document.getElementById('archCounter');
  const archBarFill = document.getElementById('archBarFill');
  const wordRevealEl = document.querySelector('[data-word-reveal]');

  let pointerOverride = null;

  /**
   * Sweep progress p in [0, 1] moves smoothly LEFT -> RIGHT:
   *  - 0.00: 100% raw vulnerable code (red −)
   *  - 0.50: half sanitized (green +) on left, half raw (red −) on right
   *  - 1.00: 100% swept & ship-ready!
   */
  function applyBeam(p) {
    if (!beamWrap) return;
    const bp = clamp(p, 0, 1);
    beamWrap.style.setProperty('--bp', bp.toFixed(4));
    beamWrap.classList.toggle('beam-done', bp >= 0.995);

    if (beamPct) beamPct.textContent = `${String(Math.round(bp * 100)).padStart(2, '0')}%`;
    if (beamFlags) beamFlags.textContent = String(Math.max(0, Math.round((1 - bp) * 5))).padStart(2, '0');
    if (beamBytes) beamBytes.textContent = `-${String(Math.round(bp * 52)).padStart(2, '0')}%`;
    if (beamLaserTag) beamLaserTag.textContent = bp >= 0.99 ? 'DONE' : 'SWEEP';
    if (beamHint) beamHint.textContent = bp >= 0.99 ? '✓ Sweep complete. Drag to compare.' : 'Scroll or drag left ↔ right';
  }

  if (beamStage) {
    let dragging = false;
    const setFromClientX = (clientX) => {
      const r = beamStage.getBoundingClientRect();
      pointerOverride = clamp((clientX - r.left) / Math.max(1, r.width), 0, 1);
      applyBeam(pointerOverride);
    };
    beamStage.addEventListener('pointerdown', (e) => {
      dragging = true;
      beamStage.setPointerCapture(e.pointerId);
      setFromClientX(e.clientX);
    });
    beamStage.addEventListener('pointermove', (e) => {
      if (dragging) setFromClientX(e.clientX);
    });
    beamStage.addEventListener('pointerup', () => { dragging = false; });
    beamStage.addEventListener('mouseleave', () => { dragging = false; });
  }

  function updateScroll() {
    const sy = window.scrollY;
    const vh = window.innerHeight;
    const hdrH = 58;

    if (hdrCoord) hdrCoord.textContent = `Y:${String(Math.round(sy)).padStart(4, '0')}`;

    // Adaptive Midnight Indigo header blending
    if (siteHeader && darkSections.length) {
      let onDark = false;
      darkSections.forEach((sec) => {
        const r = sec.getBoundingClientRect();
        if (r.top <= 42 && r.bottom >= 42) onDark = true;
      });
      siteHeader.classList.toggle('on-dark', onDark);
    }

    // Laser Scan-Beam Scrub: exact 0.00 -> 1.00 across sticky travel, completing cleanly BEFORE section exits!
    if (beamWrap) {
      const rect = beamWrap.getBoundingClientRect();
      const stickyH = vh - hdrH;
      const travel = Math.max(1, beamWrap.offsetHeight - stickyH);
      // Map [0.05..0.90] of sticky travel cleanly to [0..1] so it finishes cleanly at 100% with a brief hold!
      const raw = clamp((hdrH - rect.top) / travel, 0, 1);
      const progress = clamp((raw - 0.04) / 0.84, 0, 1);
      pointerOverride = null;
      applyBeam(progress);
    }

    // 4-Step Midnight Indigo Architecture Scrub
    if (archWrap) {
      const rect = archWrap.getBoundingClientRect();
      const stickyH = vh - hdrH;
      const total = Math.max(1, archWrap.offsetHeight - stickyH);
      const sp = clamp((hdrH - rect.top) / total, 0, 1);
      const idx = Math.min(3, Math.floor(sp * 4));
      archSteps.forEach((el, i) => el.classList.toggle('active', i === idx));
      archPanels.forEach((el, i) => el.classList.toggle('active', i === idx));
      if (archCounter) archCounter.textContent = `0${idx + 1} / 04`;
      if (archBarFill) archBarFill.style.transform = `scaleX(${Math.max(0.12, sp)})`;
    }

    // Word-by-word illumination
    if (wordRevealEl) {
      const rect = wordRevealEl.getBoundingClientRect();
      const wp = clamp((vh * 0.88 - rect.top) / (vh * 0.52));
      const words = wordRevealEl.querySelectorAll('.wr-word');
      words.forEach((w, idx) => w.classList.toggle('lit', wp >= idx / Math.max(1, words.length)));
    }
  }

  archSteps.forEach((btn, idx) => {
    btn.addEventListener('click', () => {
      if (!archWrap) return;
      const top = archWrap.offsetTop + ((idx + 0.14) / 4) * (archWrap.offsetHeight - window.innerHeight);
      window.scrollTo({ top, behavior: 'smooth' });
    });
  });

  let ticking = false;
  window.addEventListener(
    'scroll',
    () => {
      if (!ticking) {
        requestAnimationFrame(() => {
          updateScroll();
          ticking = false;
        });
        ticking = true;
      }
    },
    { passive: true }
  );
  window.addEventListener('resize', updateScroll, { passive: true });
  updateScroll();
})();
