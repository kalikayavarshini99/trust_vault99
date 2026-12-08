# TrustVault — Architectural Decisions

## 1. Why Server-Rendered Pages (Thymeleaf + Spring MVC)
Server-rendered Thymeleaf templates backed by the exact same service layer as `/api` keep authentication, server-side sessions, CSRF enforcement, and HTML escaping (`th:text`) under one server-side trust boundary. There is no SPA client token in `localStorage` and no duplicate frontend authorization logic that can drift from `Gatekeeper`.

## 2. Why GridFS for Document Storage
Uploaded bytes are stored in a private MongoDB GridFS bucket (`vault`) via `FileStore` rather than ephemeral container disks or public/presigned object-storage URLs. Because there are no static or presigned URLs, every byte read must pass through authenticated Spring MVC routes and `Gatekeeper.require(...)`.

## 3. Why the `Gatekeeper` Is Centralized
Scattering authorization conditionals across controllers risks missed deletion checks, missed revocation checks, or inconsistent `404`/`403` error bodies. Centralizing every document decision in `Gatekeeper.require(actor, docPublicId, Capability)` ensures one auditable truth table (`// AUTHZ:` branches), uniform `404` responses for strangers/malformed/deleted docs, and consistent `ACCESS_DENIED` ledger events.

## 4. Why MongoDB Permissions Are Checked Fresh on Every Request
Storing document permissions in `HttpSession`, cookies, or bearer tokens creates a revocation delay until expiration or re-login. Querying `VaultDocument` and active `AccessGrant` rows directly from MongoDB on every request—paired with `Cache-Control: no-store`—guarantees revocation (`G2`) takes effect on the very next request across all UI and API routes.

## 5. Why the Audit Ledger Uses HMAC-SHA256 Chaining
Standard database audit rows can be altered or deleted silently if database write access is misused. Computing `mac = HMAC-SHA256(TV_LEDGER_KEY, canonical(fields | prevMac))` across monotonic sequence numbers starting at genesis `#0` links every record to its predecessor using a secret held outside MongoDB and the repository, enabling `LedgerVerifier` to pinpoint the exact first broken sequence.
