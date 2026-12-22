# ShipSweep Security Threat Model

**Product:** ShipSweep by Reveo Labs (`https://shipsweep.reveolabs.com`)  
**Scope:** Web Studio, Dashboard, Repository Archive & Public Repo Intake, Deterministic Security & Cleanup Engine, Zero-Leak Detailed AI Review, and Optional Live Deployment Check  
**Last Updated:** December 22, 2026  
**Security Contact:** `support@reveolabs.com`

---

## 1. Security Objectives & Assets Protected

ShipSweep processes sensitive pre-release engineering assets. Our security architecture is designed around four non-negotiable guarantees:

1. **Source Code Confidentiality:** Keep 90%+ of a customer's proprietary codebase strictly inside deterministic processing so entire repositories are never transmitted to third-party AI models.
2. **Credential & Secret Containment:** Detect and mask live API keys, private keys, and environment file values server-side before report persistence, UI rendering, or optional Detailed AI Review.
3. **Zero Untrusted Code Execution:** Never execute uploaded repository code, build scripts, or package hooks on ShipSweep servers, eliminating multi-tenant remote code execution (RCE) risk.
4. **Ephemeral Lifecycle:** Retain scan artifacts only in temporary container storage with automatic time-to-live (TTL) expiration (60 minutes for free previews; 24 hours for unlocked sessions) and zero permanent source-code database.

---

## 2. Data Flow & Trust Boundaries

```
[Developer Browser / Repo Archive]
        |  TLS 1.3 (HTTPS + HSTS)
        v
[Boundary 1: Ingestion & Archive Safety Gate]
  - Per-route rate limiting & request size caps (25 MB)
  - Zip-bomb uncompressed byte cap, file count cap, zip-slip path traversal rejection
  - Zero execution of uploaded files or package scripts
        |
        v
[Boundary 2: Deterministic Security, CVE & Build-Safety Engine]
  - Static rules + real-time dependency CVE lookups (package names/versions only; no source sent)
  - Automatic secret file quarantine -> safe redacted templates
  - Server-side credential masking before report/diff serialization
  - Multi-layer verification: syntax check + public export preservation + unified patch dry-run
        |
        +---> [Optional, User-Triggered Boundary 3: Zero-Leak Detailed AI Review]
        |       - Paid users only, explicit click required
        |       - Sends ONLY small, secret-redacted vulnerable code segments (90%+ of repo omitted)
        |       - Zero-training API inference terms
        |
        v
[Boundary 4: Tenant-Scoped Ephemeral Store (Auto-Purged)]
  - 128-bit cryptographic scan IDs
  - Signed HttpOnly session cookies + authenticated owner verification
  - Automated TTL sweeper purges free scans at 60m and unlocked scans at 24h
```

---

## 3. Threat Matrix & Concrete Mitigations

| ID | Threat / Attack Vector | Impact | ShipSweep Mitigation | Verification |
|---|---|---|---|---|
| **T1** | **Full-Repo IP Leakage / AI Model Training** | Proprietary business logic exposed to consumer AI pipelines | Deterministic rules and cleanup run locally first; Detailed AI Review is opt-in, sends only narrow vulnerable slices, and runs under zero-training API terms | Automated benchmark measures `99.8%` payload reduction on 10k+ LOC repo |
| **T2** | **Raw Credentials Leaked to Reports, UI, or AI** | Compromised cloud, payment, or database keys | Server-side redaction masks detected secrets across findings, diff previews, and AI prompts; live secret files are quarantined from clean archives | Automated leakage gate asserts `0/N` raw secrets in reports, diffs, and AI payloads |
| **T3** | **Malicious Upload (ZIP Bomb, Zip-Slip, RCE)** | Denial of service, filesystem escape, or host compromise | Strict compressed/uncompressed byte & file-count ceilings, canonical path normalization rejecting `..` and absolute paths, and zero server-side execution of user code | Covered by adversarial unit tests and isolated non-root container runtime |
| **T4** | **SSRF via Repo Fetch or Live URL Check** | Probing internal container network or cloud metadata (`169.254.169.254`) | Strict `http`/`https` allowlist, DNS resolution check rejecting RFC1918, loopback, link-local, and metadata IPs, redirect validation, and strict response caps | Automated SSRF unit tests verify private/metadata hosts return `400` |
| **T5** | **Cross-Tenant Scan Access (IDOR) & XSS** | Unauthorized access to another user's scan report or exports | 128-bit unguessable scan IDs, HMAC-signed `HttpOnly; Secure; SameSite=Lax` session cookies, strict owner checks on results/exports/AI routes, strict CSP + output escaping | Covered by authenticated E2E authorization tests |
| **T6** | **Long-Term Breach Exposure of Stored Code** | Historical source code leaked if storage is compromised | No permanent source-code database; ephemeral temp storage auto-purged by background TTL sweeper (60m free / 24h unlocked) | Verified by TTL cleanup logic and health checks |
| **T7** | **Silent Patch or Build Regression** | Automated cleanup breaks syntax or removes exported functions | Every modified file passes syntax verification, public export preservation check, and unified diff dry-run apply verification; any failing file is automatically rolled back | Verified by 100% syntax, symbol, dry-run, and post-patch unit test benchmark |

---

## 4. Explicit Non-Goals & Shared Responsibility

Transparency matters more than marketing promises. ShipSweep explicitly does **not**:

- **Execute your application or test suite on our servers:** Running untrusted `npm test`, `pytest`, or build scripts on a shared multi-tenant server introduces severe sandbox-escape risk. Instead, ShipSweep performs zero-execution syntax, symbol, and patch-apply verification server-side and bundles `shipsweep-verify.sh` inside your clean export so you run your full build and test suite safely on your own machine or CI.
- **Guarantee zero vulnerabilities or replace penetration testing:** Automated static analysis cannot detect every complex business-logic flaw, multi-service runtime race condition, or zero-day exploit. ShipSweep is an automated pre-launch security gate, not a legal warranty or compliance certification.
- **Store or rotate your credentials:** When ShipSweep flags a leaked credential, you must rotate or revoke it immediately at the issuing provider.

---

## 5. Subprocessor Trust Boundaries

- **Authentication:** Managed identity and session verification provider (receives account email and auth session tokens; never receives repository source code).
- **Billing (Merchant of Record):** Payment, tax/VAT, subscription, and invoice processing (never receives repository source code).
- **Zero-Training AI Inference:** Invoked strictly when a paid user clicks *Run Detailed AI Review*, receiving only narrow, server-side secret-redacted code slices under zero-training API terms.

---

## 6. Vulnerability Disclosure

If you discover a security vulnerability in ShipSweep, email **`support@reveolabs.com`** with reproduction steps. We acknowledge reports within 48 hours and prioritize remediation immediately.
