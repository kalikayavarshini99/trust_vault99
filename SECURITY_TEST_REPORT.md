# TrustVault — Security Test & Verification Report

## Scope & Execution Environment
All automated unit, architecture, migration, MVC security, and embedded-MongoDB replica-set (`Flapdoodle 6.0.15 rs0`) integration tests executed against the actual Spring Security 7 + MongoDB + GridFS + Gatekeeper + AuditLedger stack (zero mocked `Gatekeeper` or `AuditLedger`).

- **Latest Full Local Test Command:**
  `.\mvnw.cmd clean test "-Dmaven.compiler.showWarnings=true" "-Dmaven.compiler.showDeprecation=true" "-Dmaven.compiler.compilerArgs=-Xlint:all,-processing" "-Dmaven.compiler.failOnWarning=true"` followed by `.\mvnw.cmd verify ...`
- **Local Compilation Result:** `90` main source files + `19` test source files compiled with **0 errors, 0 warnings**.
- **Local Surefire Result:** `Tests run: 59, Failures: 0, Errors: 0, Skipped: 0` (`BUILD SUCCESS`).
  *(Live Failsafe suite `LiveAttackSuiteIT` skips automatically unless `-Dgroups=live -Dtv.target=<url>` is supplied.)*

---

## Mandatory Security Gate Matrix

| Gate | Requirement | Primary Controls & Files | Automated Verification Suite(s) | Status |
|---|---|---|---|---|
| **G1** | Unauthorized Access Prevention | `Gatekeeper.require`/`evaluate` (MongoDB fresh check, uniform `404` for strangers/malformed/deleted/trashed), `PublicIdGenerator` (128-bit IDs), `SecurityConfig` deny-by-default | `G1_UnauthorizedAccessTest`, `StrangerSweepTest` (all 25 `{docId}` UI & API routes verified), `HealthAndSecurityBaselineTest`, `PersonalVaultStarTrashRenameTest` | **PASSED** (locally; re-verify live post-deploy) |
| **G2** | Immediate Revocation | Zero permission caching, `SharingService.revoke` by `(documentId, granteeId)`, `DocumentService.moveToTrash` atomic grant revocation, `StarredService` live grant filtering, `Cache-Control: no-store` | `G2_ImmediateRevocationTest`, `PersonalVaultStarTrashRenameTest` | **PASSED** (locally; re-verify live post-deploy) |
| **G3** | `VIEW` vs `DOWNLOAD` Enforcement | `Capability.DOWNLOAD` required on `/d/{docId}/download` & `/api/documents/{docId}/download`; `PreviewRenderer` serves watermarked PNG (`<= 10` PDF pages @ `80 DPI`, `<= 6000 px` images, `<= 200 KB` escaped text) | `G3_ViewDownloadPermissionTest`, `PreviewRendererTest` | **PASSED** (locally; re-verify live post-deploy) |
| **G4** | Owner-Only Management | `Capability.MANAGE` required for share, update, revoke, rename, trash, delete, trail; `ADMIN` retains `MANAGE` (`403` on content per `trustvault-rules.md` / `T24`); Trash views/restore/purge restricted strictly to owner | `G4_OwnerAuthorizationTest`, `PersonalVaultStarTrashRenameTest`, `StrangerSweepTest`, `ArchitectureTest` | **PASSED** (locally; `ADMIN` `MANAGE` documented in `THREATS.md` `T24`) |
| **G5** | Tamper-Evident Audit Ledger | Append-only `AuditLedger` (`MongoTemplate.insert` only), transactional append + `LedgerCheckpointStore` primary anchoring, `HMAC-SHA256` chaining, parity/fork/rollback checks, `LedgerAction` coverage across auth/2FA/vault/share ops | `G5_LedgerIntegrityTest`, `TwoFactorAndAccountSecurityTest`, `PersonalVaultStarTrashRenameTest`, `ArchitectureTest` | **PASSED** (locally; note optional external checkpoint below) |

---

## Feature-Specific Verification Evidence

- **Authentication, TOTP 2FA & Sessions (`TwoFactorAndAccountSecurityTest`, `AuthAndSessionSecurityTest`):**
  - Confirmed `BCrypt(12)` password hashing, role-mass-assignment immunity (`T08`), persistent `login_throttle` (`T09`), session fixation rotation & logout invalidation (`T10`), and global CSRF (`T11`).
  - Confirmed TOTP secret AES-256-GCM encryption at rest (`SecretCipher`), QR code PNG generation, MFA-pending isolation (`403` JSON on `/api/documents`, `302 -> /login/2fa` on `/documents`), TOTP replay rejection (`totpLastUsedStep`), single-use `BCrypt` recovery code consumption, password+2FA requirement to disable/regenerate, private sanitized profile photo storage (`GET /account/photo`), live individual session revocation, and re-authenticated account deletion.
- **Personal Vault, Starred, Rename & Trash (`PersonalVaultStarTrashRenameTest`, `Phase6UiRenderingTest`):**
  - Confirmed extension-preserving rename validation, per-user Starred persistence and isolation (`G1`/`G2`), Trash soft-delete revoking active shares immediately, owner-private Trash restore keeping old grants `REVOKED`, permanent purge removing GridFS bytes, and `/camera` template + JS wiring with device upload fallback.
- **Architecture & Migrations (`ArchitectureTest`, `MigrationRunnerTest`):**
  - Confirmed zero repository dependencies inside `..web..`, strict `DocumentRepository` confinement to `..vault..`/`..access..`, exclusive `"ledger_events"` collection access inside `..ledger..`/`V001_Indexes`, and idempotent migrations `V001`–`V008`.

---

## Remaining Risks & Operational Limitations

1. **External Ledger Checkpoint (`T26`):** `LedgerCheckpointStore` supports independent external checkpoint storage via `TV_CHECKPOINT_MONGODB_URI` / `TV_CHECKPOINT_FILE`; unless set in production environment variables, checkpoints reside only in primary MongoDB `ledger_checkpoints` (detects partial ledger tampering, but cluster-wide DB admin write compromise would control both collections).
2. **Dedicated TOTP Encryption Key (`T29`):** Setting `TV_TOTP_ENCRYPTION_KEY` provides dedicated key separation for encrypted TOTP secrets; if omitted in `prod`, `SecretCipher` falls back to a domain-separated HKDF subkey derived from `TV_LEDGER_KEY`.
3. **Antivirus Scanning (`T32`):** Uploads undergo size caps (`10 MB`), filename sanitization, Tika magic-byte validation, extension agreement, image dimension checks, and server re-encoding, but an external malware scanner daemon (such as ClamAV) is not bundled on Render Free containers.
4. **Live Camera Execution:** Camera capture relies on browser `navigator.mediaDevices.getUserMedia` hardware permissions and was verified via template/controller/pipeline tests rather than a physical webcam inside headless CI.
