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

## 6. Why Tail-Truncation Protection Uses Signed Monotonic Checkpoints
Deleting only the newest tail rows of a hash chain leaves a valid-looking prefix. `LedgerCheckpointStore` anchors an HMAC-SHA256 signed monotonic checkpoint (`seq`, `mac`, `at`) in `ledger_checkpoints` (plus optional isolated `TV_CHECKPOINT_MONGODB_URI` / `TV_CHECKPOINT_FILE`) after commit so `LedgerVerifier` fails closed if `latestSeq < checkpoint.seq`, sequence numbers are negative/gapped, or signatures mismatch.

## 7. Why TOTP 2FA Uses `AES-256-GCM` Secrets and a Pre-Route Filter (`MfaEnforcementFilter`)
TOTP shared secrets are encrypted at rest (`SecretCipher`) using `TV_TOTP_ENCRYPTION_KEY` (or an HKDF subkey derived from `TV_LEDGER_KEY`), and replay attacks are blocked by monotonic `totpLastUsedStep`. Once password authentication succeeds for a 2FA-enabled user, `LoginAuditHandlers` marks the server session `TV_MFA_PENDING=true`, and `MfaEnforcementFilter` denies all UI/API routes except `/login/2fa`, `/api/auth/2fa/verify`, `/logout`, `/api/csrf`, `/healthz`, and static assets until second-factor verification completes.

## 8. Why Trash Soft-Deletes Revoke Grants Immediately and Never Auto-Restore
Moving a document to Trash (`DocumentService.moveToTrash`) atomically revokes every `ACTIVE` grant inside the same MongoDB transaction so collaborators lose access immediately (`G2`), while retaining GridFS bytes until explicit purge or `TV_TRASH_RETENTION_DAYS` expiration (`30` days default). Restoring from Trash keeps prior grants `REVOKED` so confidential shares cannot silently resurrect without explicit owner intent.

## 9. Why Starred Status Remains Per-User and Checked Against Live Permissions
`StarredDocument` stores `(userId, documentId)` independently from document ownership, allowing recipients to star shared files without modifying the owner's metadata. `StarredService` gates starring through `Gatekeeper.require(..., Capability.VIEW)` and filters `starred` lists against live ownership/active grants so revoked or trashed files vanish immediately.
