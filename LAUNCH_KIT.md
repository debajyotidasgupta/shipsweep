# ShipSweep by Reveo Labs: Multi-Platform Launch Kit

Tailored specifically to each platform's rules and audience signals.

---

## 1. Launch Sequence
1. **Day 0 (Prep):** Verify `https://shipsweep.reveolabs.com`, configure Stripe live keys in Railway, publish `shipsweep` CLI to npm (`npm publish`), and record a 25-second screen capture of the 0% to 100% Scan-Beam Diff + Live Studio Auto-Tour.
2. **Day 1 (Tue to Thu):** Queue **Uneed** (with a launch Deal discount) and start the **Microlaunch** 30-day launch window.
3. **Day 3:** Publish **Product Hunt** at 12:01 AM PT with 4 crisp monochrome screenshots and the 25s demo clip.
4. **Day 5:** Post **Show HN** in plain, factual developer prose leading with the local CLI and deterministic `$0` token pipeline.
5. **Day 7 (Evergreen SEO):** Submit to **SaaSHub**, **AlternativeTo** (lightweight pre-launch alternative to Snyk / SonarQube / Semgrep Cloud for indie devs), and **DevHunt**.

---

## 2. Uneed (`uneed.best`)
- **Tagline (<60 chars):**  
  `Pre-launch code sanitizer, security sweep & minifier`
- **Short description:**  
  Drop a repo ZIP or paste a public GitHub URL before shipping. ShipSweep catches SQLi, RCE, path traversal, auth bypasses, and leaked keys, strips stale AI comments without touching `@ts-ignore` or docstrings, and exports a separate `esbuild` minified ZIP. Everything runs deterministically at `$0` AI token cost.
- **Launch Deal suggestion:**  
  `UNEED40`: 40% off your first Indie Sweep (`$9` instead of `$15`).

---

## 3. Microlaunch (`microlaunch.net`)
- **Pitch:**  
  Built for indie builders shipping fast with AI coding tools. Instead of burning tokens dumping a whole codebase into an LLM, ShipSweep runs deterministic SAST, a string-safe comment cleaner, and `esbuild` minification first. For optional AI review, it extracts only scoped high-risk slices into a compact prompt pack.
- **30-Day Changelog Drops:**
  - *Week 1:* Launch + Public GitHub URL scanning on `shipsweep.reveolabs.com`.
  - *Week 2:* Local `npx shipsweep` CLI release + JSON CI exit codes.
  - *Week 3:* Expanded Python & TypeScript vulnerability rules (JWT bypass, SSRF, unsafe deserialization).
  - *Week 4:* GitHub Action template for pre-push sweeps.

---

## 4. Product Hunt
- **Tagline:**  
  `Clean code before you ship. $0-token sanitizer & minifier.`
- **Maker Comment:**  
  Hey Product Hunt! When shipping fast with coding agents, it is way too easy to push a hardcoded staging key, an unparameterized SQL query, `cors({ origin: '*' })`, or hundreds of lines of redundant comments.

  Dumping an entire repo into an LLM to clean it up wastes tokens and hallucinates edits. So we built **ShipSweep** (at Reveo Labs) around a deterministic-first 4-stage pipeline:
  1. **Triage (`$0`):** Drops `node_modules`, lockfiles, binaries, and already-minified assets.
  2. **Secrets & SAST (`$0`):** Flags real exploit classes (SQLi, RCE, path traversal, unverified `jwt.decode`, XSS, SSRF, leaked keys) and unused deps.
  3. **Safe Comment Clean & Minify (`$0`):** Preserves `@ts-ignore`, `# noqa`, docstrings, and `TODO`s. Exports a readable `clean-source.zip` + unified `.patch` alongside a separate `esbuild` minified ZIP.
  4. **Scoped AI Pass:** Extracts and deduplicates only high-risk slices into a tiny prompt pack (cutting tokens up to 95%+). Copy free or run with your own key.

  Try the live interactive sweep directly on `https://shipsweep.reveolabs.com` with zero signup. Would love your honest feedback!

---

## 5. Hacker News (`Show HN`)
> Keep it plain, technical, and 100% human-written. Lead with the local CLI and engineering trade-offs.

- **Title:**  
  `Show HN: ShipSweep, a deterministic pre-launch code sanitizer, SAST, and minifier`
- **First Comment:**  
  I built ShipSweep because I kept seeing developers paste whole repositories into LLMs just to check for leaked keys, remove debug logs or stale comments, and flag common security mistakes before shipping.

  Most of that work does not need an LLM. ShipSweep runs a deterministic 3-stage pass locally via CLI (`npx shipsweep scan ./dir`) or in memory on the web:
  - Stage 0 filters vendor/build directories, lockfiles, and binaries.
  - Stage 1 runs curated pattern checks for common web and API footguns (SQL interpolation, `subprocess(..., shell=True)`, `fs.readFileSync` on `req.query`, unverified `jwt.decode`, `pickle.loads`, hardcoded live keys, weak hashes, wildcard CORS, unused deps).
  - Stage 2 cleans comments with a small state-machine tokenizer (so URLs like `https://` and template strings stay intact, and `@ts-ignore`, `# noqa`, docstrings, and `TODO`s are kept), strips `debugger` and optional `console.log`, patches `.gitignore`, and runs `esbuild.transform` on an isolated copy to measure real minification savings.
  - Only if you want an LLM pass afterward, Stage 3 extracts and deduplicates the flagged high-risk slices into one small prompt so you are not paying to send untouched files.

  Uploads on the web version stay strictly in memory and auto-expire after 30 minutes, and the CLI runs completely offline. Happy to hear what false positives or missing rules you hit on real repos.
