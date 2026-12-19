# ShipSweep — Multi-Platform Launch Kit

Tailored specifically to each platform’s rules and audience signals (avoiding copy-paste marketing fluff that gets flagged on HN or ignored on Uneed/Microlaunch).

---

## 1. Launch Sequence (Recommended Order)
1. **Day 0 (Prep):** Deploy Docker container to Render/Railway/Fly, configure custom domain + Stripe live keys, publish `shipsweep` CLI to npm (`npm publish`), record a 25-second screen recording of the **0% → 100% Scan-Beam Diff + Live Studio Auto-Tour**.
2. **Day 1 (Tue–Thu):** Queue **Uneed** (with a launch Deal discount) + start **Microlaunch** 30-day launch window.
3. **Day 3:** Publish **Product Hunt** launch at 12:01 AM PT with 4 clean monochrome screenshots + 25s demo video.
4. **Day 5:** Post **Show HN** (human prose, leading with the local CLI and deterministic-first `$0` token architecture — **never** paste promotional copy here).
5. **Day 7 (Evergreen SEO):** Submit to **SaaSHub**, **AlternativeTo** (listed as a lightweight alternative to Snyk / SonarQube / Semgrep Cloud for solo builders), and **DevHunt**.

---

## 2. Uneed (`uneed.best`)
- **Tagline (utility-first, <60 chars):**  
  `Pre-launch code sanitizer, security sweep & minifier`
- **Short description:**  
  Drop a repo ZIP or paste a public GitHub URL before launching. ShipSweep catches SQLi, RCE, path traversal, auth bypasses, and leaked keys, strips stale AI comments without touching `@ts-ignore` or docstrings, and exports a separate `esbuild` minified ZIP — all deterministically at `$0` AI token cost.
- **Launch Deal Badge suggestion:**  
  `UNEED40` — 40% off your first Indie Sweep (`$9` instead of `$15`).

---

## 3. Microlaunch (`microlaunch.net`)
- **Pitch:**  
  Built for indie builders shipping fast with AI coding assistants. Instead of burning tokens dumping a whole codebase into an LLM, ShipSweep runs deterministic static SAST, a string-safe comment cleaner, and `esbuild` minification first — then merges only `±20 line` windows around critical findings into a tiny copy-ready AI prompt pack.
- **30-Day Changelog Drops (keeps you visible across the full monthly cycle):**
  - *Week 1:* Launch + Public GitHub URL scanning.
  - *Week 2:* Local `npx shipsweep` CLI release + JSON CI exit codes.
  - *Week 3:* Python & TypeScript rule expansion (JWT bypass, SSRF, unsafe deserialization).
  - *Week 4:* GitHub Action template for pre-push sweeps.

---

## 4. Product Hunt
- **Tagline:**  
  `Clean code before you ship — $0-token sanitizer & minifier`
- **Maker Comment (first comment):**  
  Hey Product Hunt! When shipping fast with coding agents, it’s way too easy to push a hardcoded staging key, an unparameterized query, `cors({ origin: '*' })`, or 200 lines of redundant comments.

  Dumping an entire repo into an LLM to "clean it up" burns tokens and hallucinates edits. So I built **ShipSweep** around a deterministic-first 4-stage pipeline:
  1. **Triage (`$0`):** Drops `node_modules`, lockfiles, binaries, and already-minified assets.
  2. **Secrets & SAST (`$0`):** Flags real vulnerabilities (SQLi, RCE, path traversal, unverified `jwt.decode`, XSS, SSRF, leaked keys) and unused deps.
  3. **Safe Comment Clean & Minify (`$0`):** Preserves `@ts-ignore`, `# noqa`, docstrings, and `TODO`s; exports a readable `clean-source.zip` + unified `.patch` AND a separate `esbuild` minified ZIP.
  4. **Capped AI Pass:** Merges overlapping `±20 line` windows around critical/high flags only (cutting prompt tokens up to 95%+). Copy free or run with your own key.

  Try the interactive sample sweep directly on the page — zero signup required. Would love your brutally honest feedback!

---

## 5. Hacker News (`Show HN`)
> **Important HN rule:** Keep it plain, technical, and 100% human-written. Lead with the local CLI & engineering trade-offs.

- **Title:**  
  `Show HN: ShipSweep – Deterministic pre-launch code sanitizer, SAST, and minifier`
- **First Comment (keep factual & concise):**  
  I built ShipSweep because I kept seeing developers paste whole repositories into LLMs just to check for leaked keys, remove debug logs/stale comments, and flag basic security mistakes before shipping.

  Most of that work doesn't need an LLM. ShipSweep runs a deterministic 3-stage pass locally via CLI (`npx shipsweep scan ./dir`) or in-memory on the web:
  - Stage 0 filters vendor/build directories, lockfiles, and binaries.
  - Stage 1 runs curated pattern checks for common web/API footguns (SQL interpolation, `subprocess(..., shell=True)`, `fs.readFileSync` on `req.query`, unverified `jwt.decode`, `pickle.loads`, hardcoded live keys, weak hashes, wildcard CORS, unused deps).
  - Stage 2 cleans comments with a small state-machine tokenizer (so URLs like `https://` and template strings don't break, and `@ts-ignore` / `# noqa` / docstrings / `TODO`s are kept), strips `debugger` / optional `console.log`, patches `.gitignore`, and runs `esbuild.transform` on an isolated copy to measure real minification savings.
  - Only if you want an LLM pass afterward, Stage 3 merges overlapping `±20 line` windows around critical/high findings into one small prompt so you aren't paying to send untouched files.

  Uploads on the web version stay strictly in memory and auto-expire after 30 minutes, and the CLI runs completely offline. Happy to hear what false positives or missing rules you hit on real repos.
