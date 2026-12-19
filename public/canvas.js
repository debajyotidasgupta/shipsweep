/**
 * ShipSweep Hero Optical Sweep Canvas (60fps, DPR-aware)
 * Monochrome White & Deep Indigo aesthetic with surgical Vermilion anomaly markers.
 * Left of the vertical scan plane: chaotic, jittering raw threads & vermilion leak dots.
 * Right of the scan plane: crisp, aligned, silent indigo horizontal precision streams.
 */
(function () {
  const canvas = document.getElementById('sweepCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let w = 0;
  let h = 0;
  let dpr = Math.min(window.devicePixelRatio || 1, 2);
  let targetBeam = 0.56;
  let beamFrac = 0.56;
  let time = 0;

  const ROWS = 24;
  const particles = [];

  function initParticles() {
    particles.length = 0;
    for (let i = 0; i < 64; i++) {
      particles.push({
        x: Math.random(),
        row: Math.floor(Math.random() * ROWS),
        speed: 0.00045 + Math.random() * 0.00085,
        amp: 6 + Math.random() * 18,
        freq: 2.2 + Math.random() * 3.5,
        phase: Math.random() * Math.PI * 2,
        isVermilion: Math.random() < 0.24,
        len: 10 + Math.random() * 26,
      });
    }
  }

  function resize() {
    const rect = canvas.parentElement.getBoundingClientRect();
    w = rect.width;
    h = rect.height;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.max(1, Math.floor(w * dpr));
    canvas.height = Math.max(1, Math.floor(h * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  window.addEventListener('resize', resize, { passive: true });
  window.addEventListener(
    'mousemove',
    (e) => {
      if (prefersReduced) return;
      const ratio = e.clientX / Math.max(1, window.innerWidth);
      targetBeam = 0.38 + ratio * 0.34;
    },
    { passive: true }
  );

  resize();
  initParticles();

  function draw() {
    ctx.clearRect(0, 0, w, h);

    // Subtle ease of scan plane toward cursor
    beamFrac += (targetBeam - beamFrac) * 0.045;
    const beamX = w * beamFrac;
    const topPad = h * 0.14;
    const usableH = h * 0.72;
    const rowStep = usableH / (ROWS - 1);

    // 1. Hairline dot-matrix architectural grid (whisper indigo)
    ctx.fillStyle = 'rgba(49, 46, 129, 0.11)';
    const colGap = 42;
    for (let x = colGap; x < w; x += colGap) {
      for (let r = 0; r < ROWS; r += 2) {
        const y = topPad + r * rowStep;
        ctx.fillRect(x, y, 1.2, 1.2);
      }
    }

    // 2. Subtle clean-zone indigo tint to the right of the scan plane
    const grad = ctx.createLinearGradient(beamX, 0, beamX + 160, 0);
    grad.addColorStop(0, 'rgba(55, 48, 163, 0.055)');
    grad.addColorStop(1, 'rgba(55, 48, 163, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(beamX, 0, 160, h);

    // 3. Draw horizontal precision tracks (chaotic on left, razor-straight on right)
    for (let r = 0; r < ROWS; r++) {
      const baseY = topPad + r * rowStep;
      const isMajor = r % 4 === 0;

      // Left (raw noisy wave)
      ctx.beginPath();
      const segs = 28;
      for (let s = 0; s <= segs; s++) {
        const t = s / segs;
        const x = t * beamX;
        const edgeDamp = Math.pow(1 - t, 0.75);
        const wave =
          Math.sin(t * 11 + time * 1.1 + r * 0.9) * (isMajor ? 10 : 5) * edgeDamp +
          Math.cos(t * 19 - time * 0.8 + r * 1.7) * 3.5 * edgeDamp;
        const y = baseY + wave;
        if (s === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = isMajor ? 'rgba(14, 16, 38, 0.095)' : 'rgba(14, 16, 38, 0.04)';
      ctx.lineWidth = 1;
      ctx.stroke();

      // Right (swept crisp straight line)
      ctx.beginPath();
      ctx.moveTo(beamX, baseY);
      ctx.lineTo(w, baseY);
      ctx.strokeStyle = isMajor ? 'rgba(55, 48, 163, 0.14)' : 'rgba(55, 48, 163, 0.045)';
      ctx.lineWidth = 1;
      ctx.stroke();
    }

    // 4. Particles crossing the scan plane (Vermilion anomalies get neutralized into Indigo dashes!)
    for (const p of particles) {
      if (!prefersReduced) {
        p.x += p.speed;
        if (p.x > 1.04) p.x = -0.04;
      }
      const px = p.x * w;
      const baseY = topPad + p.row * rowStep;

      if (px < beamX) {
        const distNorm = Math.min(1, (beamX - px) / Math.max(1, beamX));
        const jitterY = Math.sin(px * 0.025 + time * 2 + p.phase) * p.amp * distNorm;
        const py = baseY + jitterY;

        if (p.isVermilion) {
          // Flagged anomaly: sharp vermilion square
          ctx.fillStyle = 'rgba(230, 62, 38, 0.78)';
          ctx.fillRect(px - 2.5, py - 2.5, 5, 5);
        } else {
          ctx.fillStyle = 'rgba(14, 16, 38, 0.24)';
          ctx.fillRect(px - 1.5, py - 1.5, 3, 3);
        }
      } else {
        // Right side: crystallized into sleek aligned indigo precision bar
        const fade = Math.max(0.08, 1 - (px - beamX) / (w - beamX + 1));
        ctx.fillStyle = `rgba(55, 48, 163, ${(0.36 * fade).toFixed(3)})`;
        ctx.fillRect(px, baseY - 1, p.len, 2);
      }
    }

    // 5. Razor-sharp 1px Vermilion optical scan plane
    ctx.beginPath();
    ctx.moveTo(beamX, 0);
    ctx.lineTo(beamX, h);
    ctx.strokeStyle = 'rgba(230, 62, 38, 0.42)';
    ctx.lineWidth = 1;
    ctx.stroke();

    // Small architectural tick mark at top of scan plane
    ctx.fillStyle = '#e63e26';
    ctx.fillRect(beamX - 2, topPad - 12, 4, 4);

    if (!prefersReduced) {
      time += 0.016;
      requestAnimationFrame(draw);
    }
  }

  draw();
})();
