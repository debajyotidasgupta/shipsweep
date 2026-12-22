# ShipSweep — Product Requirements Document (PRD v2, Hardened)

See the full PRD, Mermaid sequence flows, paywall rules, and scale/failure-case table maintained by Reveo Labs (`support@reveolabs.com`).

## Tiers & Entitlements
- **Free Triage (`$0`):** Unlimited intake, launch score (`0–100`), full severity counts, bundle savings, **1 real unblurred Critical/High proof finding**. Remaining Critical/High findings redacted server-side and blurred. Diffs and all 4 downloads (`clean-source.zip`, `minified.zip`, `shipsweep.patch`, `report.json`) locked (`HTTP 402`).
- **Pro (`$15/mo` or `$11.58/mo` billed `$139/yr`, 22% off):** Up to **10,000 source LOC**, **25 Detailed AI Reviews/month**, unlimited sweeps, full exports, CLI license key.
- **Studio (`$35/mo` or `$27.42/mo` billed `$329/yr`, 22% off):** Up to **75,000 source LOC**, **150 Detailed AI Reviews/month**, unlimited sweeps, full exports, CLI license key.
- **Scale (`$99/mo` or `$77.42/mo` billed `$929/yr`, 22% off):** Up to **250,000 source LOC**, **500 Detailed AI Reviews/month**, unlimited sweeps, full exports, CLI license key.
- **Enterprise / Higher Quota (`Custom`):** 250,000+ source LOC and custom quotas. Contact `support@reveolabs.com`.
- **Affiliates (`/affiliates`):** 30% recurring commission for 12 months (`$250` minimum payout, Net-30 batch via Wise/PayPal). `?ref=CODE` attached to Polar Checkout `metadata.ref`.

## Security & IP Protection Rules
1. `aiBudget.promptPack` is strictly server-side only (never returned in any API response or download).
2. Unpaid requests to `POST /api/scan/:id/ai-review` return `HTTP 402` (no free BYO key bypass).
3. All 4 artifact downloads (`clean-source.zip`, `minified.zip`, `shipsweep.patch`, `report.json`) return `HTTP 402` when locked.
4. ZIP extraction enforces hard limits: max 2,500 files, max 2 MB per file, max 100 MB cumulative decompressed bytes, and null-byte binary filtering.
5. `app.set('trust proxy', 1)` with automatic rate-bucket pruning.
6. Active-subscription guard before creating Polar checkouts (prevents double-charging).
7. Stale-while-revalidate grace on transient Polar outages (prevents false downgrades).
