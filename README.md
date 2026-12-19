# ShipSweep

**Deterministic pre-launch code sanitizer, security scanner, comment cleaner & minifier (`$0` AI tokens).**

Upload a `.zip`, paste a public GitHub repo URL, or run locally via CLI. ShipSweep catches real exploit-class vulnerabilities (SQLi, RCE, path traversal, JWT auth bypass, XSS, SSRF, unsafe deserialization, leaked keys), strips noisy AI comments without touching directives or docstrings, builds a separate `esbuild` minified production copy, and generates a deduplicated `±20 line` AI prompt pack for optional review.

---

## Quick Start (Web App)

```bash
npm install
npm start
# Open http://localhost:4177
```

By default, ShipSweep runs in **Free Demo Mode**. To turn on per-sweep Stripe Checkout gating (`$15` Indie ≤ 25k LOC / `$39` Agency ≤ 150k LOC):

```bash
cp .env.example .env
# Set PUBLIC_URL, STRIPE_SECRET_KEY, and STRIPE_WEBHOOK_SECRET
# Point a Stripe webhook at POST https://your-domain.com/api/webhook/stripe
# listening to event: checkout.session.completed
```

---

## Local CLI Usage

Run ShipSweep locally with zero uploads:

```bash
# Audit any local folder (exits with code 2 if critical issues found)
node bin/shipsweep.js scan ./my-app --minify --strip-console

# Export clean-source.zip, minified.zip, shipsweep.patch & report.json
node bin/shipsweep.js scan ./my-app --minify --out ./shipsweep-out

# Machine-readable JSON output for CI pipelines
node bin/shipsweep.js scan ./my-app --json
```

Once published to npm (`npm publish`), developers can run `npx shipsweep scan ./my-app --minify` directly.

---

## Run Tests

```bash
npm test
```

---

## Deploy (1-Click Docker)

Works out of the box on **Render** (`render.yaml` included), **Railway**, **Fly.io**, or **Google Cloud Run** using the included `Dockerfile`.

```bash
docker build -t shipsweep .
docker run -p 4177:4177 -e PUBLIC_URL=http://localhost:4177 shipsweep
```
