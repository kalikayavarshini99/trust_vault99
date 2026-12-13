# TrustVault

> **Share a file. Take it back. Prove who opened it.**

TrustVault is a security-first confidential document-sharing and tamper-evident auditing platform built with Java 21, Spring Boot 4.1, Spring Security 7, Thymeleaf, and MongoDB (GridFS + HMAC-chained audit ledger).

- **Live URL:** https://trust-vault99.onrender.com
---

## Security Gates (G1–G5)
1. **G1 — Unauthorized Access Prevention:** No access to any document you do not own or hold an active grant for (`404` indistinguishable from missing, zero metadata/byte leakage, no Mongo ObjectIds exposed).
2. **G2 — Immediate Revocation:** Revoking a grant by `(documentId, granteeId)` takes effect on the very next HTTP request—even inside an already-authenticated session.
3. **G3 — `VIEW` vs `DOWNLOAD` Separation:** `VIEW` grantees only see watermarked server-rendered previews (PDF <= 10 pages at 80 DPI, re-encoded metadata-stripped images `<= 6000 px`, or escaped text `<= 200 KB`), never raw bytes. Attempting to download returns `403`.
4. **G4 — Owner-Only Management:** Only the document owner (or an `ADMIN` with `MANAGE` least-privilege only) can share, update grants, revoke, delete, or view a document's audit trail. Grantees cannot re-share.
5. **G5 — Tamper-Evident Audit Ledger:** Every security action emits exactly one `HMAC-SHA256` chained `LedgerEvent` via `AuditLedger` (`MongoTemplate.insert` only). `VIEW`/`DOWNLOAD` fail closed (`503`) if logging fails.

---

## Technology Stack
- **Backend:** Java 21, Spring Boot `4.1.3` (`spring-boot-starter-webmvc`), Spring Security `7.1.3`, Thymeleaf, Bean Validation
- **Database & Sessions:** MongoDB (GridFS bucket `vault`, `MongoTransactionManager`), `org.mongodb:mongodb-spring-session:4.0.0` (`JdkMongoSessionConverter`)
- **File Inspection & Previews:** Apache Tika `4.2.0` (`tika-core`), Apache PDFBox `3.0.8`, Nayuki QR (`io.nayuki:qrcodegen:1.8.0`)
- **Testing:** JUnit 5, MockMvc, Flapdoodle Embedded MongoDB `4.33.0` (`spring4x` single-node replica set `rs0`), ArchUnit `1.5.1`, Java `HttpClient` (`LiveAttackSuiteIT`)
- **Frontend:** Server-rendered Thymeleaf (`th:text` only), self-hosted CSS3 (`vault.css`, `landing.css`, `auth.css`), vanilla JS (`app.js`)

---

## Architecture

```mermaid
flowchart LR
    Browser["Browser / API Client"] -->|HTTPS + CSRF + Session Cookie| Filter["Spring Security 7<br/>(LoginThrottle + Session + Headers)"]
    Filter --> UI["web/ui (Thymeleaf)"]
    Filter --> API["web/api (/api JSON)"]
    UI --> Services["Service Layer<br/>(DocumentService, SharingService, SignupService)"]
    API --> Services
    Services --> GK["Gatekeeper.require(actor, docId, Capability)"]
    GK -->|Fresh read| Mongo[("MongoDB<br/>users, documents, grants, sessions")]
    Services --> FS["FileStore (GridFS vault)"]
    Services --> Ledger["AuditLedger<br/>(MongoTemplate.insert + HMAC-SHA256)"]
    GK -->|ACCESS_DENIED| Ledger
    Ledger --> MongoLedger[("ledger_events<br/>seq 0..N")]
```

---

## Directory Structure

```text
trustvault/
├── .agents/rules/trustvault-rules.md
├── .env.example
├── .gitignore
├── pom.xml / mvnw / mvnw.cmd
├── ARCHITECTURE.md
├── DECISIONS.md
├── THREATS.md
├── deployment/
│   ├── Dockerfile
│   ├── entrypoint.sh
│   └── deployment-notes.md
└── src/
    ├── main/java/com/trustvault/
    │   ├── TrustVaultApplication.java
    │   ├── config/        (MongoConfig, SecurityConfig, VaultProperties, WebConfig)
    │   ├── identity/      (User, UserRepository, SignupService, AccountSettingsService, TotpService, SecretCipher, SessionManagementService, MfaEnforcementFilter, LoginHistoryEntry, VaultPrincipal, VaultUserDetailsService, LoginThrottle, LoginAuditHandlers)
    │   ├── vault/         (VaultDocument, DocumentRepository, DocumentService, StarredDocument, StarredRepository, StarredService, DashboardService, FileStore, UploadInspector, PreviewRenderer)
    │   ├── access/        (AccessGrant, GrantRepository, SharingService, NotificationService, Gatekeeper, Capability, Decision, GrantLevel, GrantStatus)
    │   ├── ledger/        (LedgerEvent, LedgerAction, LedgerOutcome, LedgerEntry, AuditLedger, LedgerMac, LedgerCheckpoint, LedgerCheckpointStore, LedgerIndexes, LedgerVerifier, LedgerVerificationResult)
    │   ├── migration/     (Migration, MigrationRecord, MigrationRunner, V001_Indexes .. V008_SecurityAndVaultEnhancements)
    │   ├── web/
    │   │   ├── ui/        (AuthController, MfaController, DocumentUiController, ActivityAndLedgerUiController, NotificationUiController, AccountSettingsController, UiFormatHelper, UiModelAdvice)
    │   │   ├── api/       (HealthController, CsrfApiController, AccountApiController, DocumentApiController, LedgerApiController)
    │   │   └── error/     (GlobalExceptionHandler)
    │   └── common/        (dto/, exception/, util/)
    ├── main/resources/
    │   ├── application*.yml
    │   ├── templates/     (landing, fragments, auth, dashboard, documents, activity, notifications, settings, admin, error)
    │   └── static/        (css/vault.css, landing.css, auth.css, js/app.js)
    └── test/java/com/trustvault/
        ├── architecture/  (ArchitectureTest)
        ├── config/        (VaultPropertiesValidationTest)
        ├── identity/      (AuthAndSessionSecurityTest, TwoFactorAndAccountSecurityTest)
        ├── migration/     (MigrationRunnerTest)
        ├── vault/         (UploadInspectorTest, PreviewRendererTest)
        ├── web/           (HealthAndSecurityBaselineTest, Phase6UiRenderingTest)
        └── integration/   (G1..G5 tests, PersonalVaultStarTrashRenameTest, SecurityHardeningAndHeadersTest, StrangerSweepTest, LiveAttackSuiteIT)
```

---

## Authorization Flow (`Gatekeeper`)

Every UI and `/api` document operation routes through `Gatekeeper.require(actor, docPublicId, Capability)`:

| Relationship | `VIEW` | `DOWNLOAD` | `MANAGE` |
|---|---|---|---|
| Owner | Allowed | Allowed | Allowed |
| Active `DOWNLOAD` grantee | Allowed | Allowed | `403` |
| Active `VIEW` grantee | Allowed | `403` | `403` |
| Non-owner `ADMIN` (no grant) | `403` | `403` | Allowed |
| Stranger / `REVOKED` / `DELETED` / malformed ID | `404` | `404` | `404` |

Every `404` and `403` denial records one `ACCESS_DENIED` event in `ledger_events` via `AuditLedger.appendIsolated` (`PROPAGATION_REQUIRES_NEW`).

---

### In-Flight Streaming Behavior During Revocation
- `Gatekeeper.require(actor, docPublicId, Capability)` evaluates fresh MongoDB state at the start of every HTTP request (`VIEW` and `DOWNLOAD` never use cached grants, `Range` requests, or `Cache-Control` caching).
- If a grantee initiates a `DOWNLOAD` stream milliseconds *before* `SharingService.revoke(...)` commits, that single already-authorized `StreamingResponseBody` transfer completes; every subsequent HTTP request from that user or session is denied immediately (`404` for revoked/unrelated grantees).

---

## Audit Ledger & Verification

Each `LedgerEvent` computes:
```text
mac = HMAC-SHA256(TV_LEDGER_KEY, canonical(seq | atMillis | actorId | actorEmail | action | documentId | documentName | subjectUserId | detail | outcome | ip | prevMac))
```
- Genesis event `seq = 0` is inserted once by `V003_LedgerGenesis` with `prevMac = "0".repeat(64)`.
- `AuditLedger` uses `MongoTemplate.insert` only, enforces sequential monotonicity with a fair lock and up to 6 retries with jittered backoff on duplicate key / write conflict, and never exposes update/delete/save methods.
- `LedgerCheckpointStore` anchors an HMAC-signed monotonic checkpoint (`ledger_checkpoints` plus optional external `TV_CHECKPOINT_MONGODB_URI` / `TV_CHECKPOINT_FILE`) strictly after transaction commit so `LedgerVerifier` fails closed on tail truncation.
- Admins verify the complete chain and checkpoint via `GET /api/admin/ledger/verify` or `POST /admin/ledger/verify`.

---

## Environment Variables & Local Setup (No Docker Required)

1. **Prerequisites:** Java 21 (JDK 21) and a MongoDB Atlas cluster (or local MongoDB replica set) for running the app. Tests run automatically against embedded Flapdoodle MongoDB (`rs0`).
2. Copy `.env.example` to `.env` (never commit `.env`):
   - `SPRING_PROFILES_ACTIVE=dev` (or `prod` in production)
   - `MONGODB_URI` — MongoDB connection string (separate DBs for `dev` and `prod`)
   - `TV_LEDGER_KEY` — Base64-encoded secret >= 32 bytes (`openssl rand -base64 32`)
   - `TV_TOTP_ENCRYPTION_KEY` — Dedicated Base64-encoded 32-byte AES-256-GCM key for TOTP secrets at rest (if omitted in `prod`, derives a domain-separated HKDF subkey from `TV_LEDGER_KEY` with a startup warning)
   - `TV_ADMIN_EMAIL` — initial `ADMIN` email seeded by `V002_SeedAdmin`
   - `TV_ADMIN_PASSWORD` — initial `ADMIN` password (min 10 chars)
   - `TV_TRASH_RETENTION_DAYS` — soft-delete retention window in days before automatic permanent purge (default `30`)

Run locally (`dev` profile):
```bash
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev
```
On Windows PowerShell:
```powershell
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.profiles=dev"
```
Verify liveness at `GET http://localhost:8080/healthz` -> `{"status":"ok"}`.

---

## Running Tests

### Unit & Security Integration Suite (Embedded MongoDB Replica Set)
```bash
./mvnw test
```
Or full build + package verification:
```bash
./mvnw verify
```

### Live Attack Suite (`LiveAttackSuiteIT`)
Targets a running deployment (local or Render HTTPS URL):
```bash
./mvnw verify -Dgroups=live -Dtv.target=https://your-service.onrender.com
```
Optionally supply admin credentials (`-Dtv.adminEmail=... -Dtv.adminPassword=...`) to include live `/api/admin/ledger/verify` verification.

---

## API & `curl` Examples

All state-changing API calls require a CSRF token from `GET /api/csrf` and an authenticated session cookie.

```bash
BASE="http://localhost:8080"

# 1. Fetch CSRF token & initial cookie
CSRF=$(curl -s -c cookies.txt -b cookies.txt "$BASE/api/csrf")
TOKEN=$(echo "$CSRF" | jq -r .token)

# 2. Register a new account
curl -s -c cookies.txt -b cookies.txt -X POST "$BASE/signup" \
  -H "Content-Type: application/json" \
  -H "X-CSRF-TOKEN: $TOKEN" \
  -d '{"email":"alice@example.com","displayName":"Alice","password":"StrongPassword123!"}'

# 3. Sign in (session ID rotates on login)
curl -i -c cookies.txt -b cookies.txt -X POST "$BASE/login" \
  -H "X-CSRF-TOKEN: $TOKEN" \
  -d "email=alice@example.com&password=StrongPassword123!"

# 4. Refresh CSRF token for the rotated session
TOKEN=$(curl -s -c cookies.txt -b cookies.txt "$BASE/api/csrf" | jq -r .token)

# 5. Upload a document
DOC_JSON=$(curl -s -c cookies.txt -b cookies.txt -X POST "$BASE/api/documents" \
  -H "X-CSRF-TOKEN: $TOKEN" \
  -F "file=@./board-pack.pdf")
DOC_ID=$(echo "$DOC_JSON" | jq -r .publicId)

# 6. Share VIEW access with Bob
curl -s -c cookies.txt -b cookies.txt -X POST "$BASE/api/documents/$DOC_ID/grants" \
  -H "Content-Type: application/json" \
  -H "X-CSRF-TOKEN: $TOKEN" \
  -d '{"email":"bob@example.com","level":"VIEW"}'

# 7. Revoke Bob's access immediately (replace <BOB_USR_ID> with Bob's usr_... ID)
curl -i -c cookies.txt -b cookies.txt -X DELETE "$BASE/api/documents/$DOC_ID/grants/<BOB_USR_ID>" \
  -H "X-CSRF-TOKEN: $TOKEN"

# 8. Admin ledger verification
curl -s -b cookies.txt "$BASE/api/admin/ledger/verify"
```

### API Route Summary
- `GET /healthz` — Public liveness probe (`{"status":"ok"}`)
- `GET /api/csrf` — Fetch CSRF header/parameter/token
- `POST /signup`, `POST /login`, `POST /logout`, `POST /api/auth/2fa/verify` — Account authentication and second-factor TOTP/recovery challenge
- `GET /api/account/profile`, `POST /api/account/profile`, `POST /api/account/photo`, `POST /api/account/password`, `POST /api/account/privacy` — Profile, avatar, password, privacy toggles
- `POST /api/account/2fa/setup`, `POST /api/account/2fa/confirm`, `POST /api/account/2fa/recovery-codes`, `POST /api/account/2fa/disable` — Encrypted TOTP 2FA setup and recovery codes
- `GET /api/account/sessions`, `DELETE /api/account/sessions/{handle}`, `POST /api/account/sessions/revoke-all`, `GET /api/account/login-history`, `POST /api/account/delete` — Active session management, login history, re-authenticated deletion
- `GET /api/documents`, `POST /api/documents`, `GET /api/documents/starred`, `GET /api/documents/trash` — Owned docs, upload, Starred, Trash
- `GET /api/documents/{docId}`, `POST /api/documents/{docId}/rename`, `POST /api/documents/{docId}/star`, `DELETE /api/documents/{docId}/star`, `POST /api/documents/{docId}/trash`, `POST /api/documents/{docId}/restore`, `DELETE /api/documents/{docId}/purge`, `DELETE /api/documents/{docId}` — Metadata, rename, personal star, Trash soft-delete/restore/purge, hard delete
- `GET /api/documents/{docId}/view`, `GET /api/documents/{docId}/download` — Preview JSON vs original stream
- `GET /api/documents/{docId}/grants`, `POST /api/documents/{docId}/grants`, `DELETE /api/documents/{docId}/grants/{userId}` — Sharing & immediate revocation
- `GET /api/documents/{docId}/events` — Scoped document trail (`MANAGE`)
- `GET /api/admin/ledger`, `GET /api/admin/ledger/verify` — Full ledger & HMAC verification (`ADMIN`)

---

## Two-Factor Authentication, Sessions & Personal Vault
- **TOTP 2FA (`TotpService`, `SecretCipher`, `MfaEnforcementFilter`):** RFC 6238 `HMAC-SHA1` (`30s` steps, `±1` step tolerance) with monotonic `totpLastUsedStep` replay defense, server-side PNG QR rendering (`io.nayuki:qrcodegen`), `AES-256-GCM` encryption at rest, 8 `BCrypt(12)` single-use recovery codes, 5-attempt/15-min lockout, and `MfaEnforcementFilter` blocking all protected UI/API routes while `TV_MFA_PENDING` is set.
- **Sessions & Profile:** `SessionManagementService` lists active MongoDB Spring Sessions via `FindByIndexNameSessionRepository` using SHA-256 opaque `ses_...` handles, supports single-session and all-device revocation, stores `PNG`/`JPEG` avatars sanitized (`<= 2 MB`, `<= 2048 px`, metadata-stripped) in GridFS, and requires password + 2FA for self-deletion.
- **Personal Vault (`Rename`, `Starred`, `Trash`, `Camera`):** `StarredService` tracks per-user stars verified against live active grants/ownership; `DocumentService.moveToTrash` revokes active shares while keeping GridFS bytes until `TV_TRASH_RETENTION_DAYS` expiry (`30` days default) or permanent deletion; `restoreFromTrash` never restores prior grants; `/camera` captures PNG scans via browser `getUserMedia` and uploads directly through `UploadInspector`.

---

## Deployment (Render + MongoDB Atlas)

1. Provision a MongoDB Atlas cluster with separate `trustvault_dev` and `trustvault_prod` databases and dedicated database users.
   - *(Hardening recommendation)* Restrict the production Atlas DB user on `ledger_events` to `find` + `insert` only (plus `createIndex` during migrations) and read/write on the remaining collections.
2. Create a **Render Docker Web Service** pointing to `deployment/Dockerfile` (build context `.`), health check path `/healthz`.
3. Configure production environment variables in Render (`SPRING_PROFILES_ACTIVE=prod`, `MONGODB_URI`, `TV_LEDGER_KEY`, `TV_ADMIN_EMAIL`, `TV_ADMIN_PASSWORD`, plus optional `TV_TOTP_ENCRYPTION_KEY`, `TV_TRASH_RETENTION_DAYS`, `TV_CORS_ALLOWED_ORIGINS`, `TV_CHECKPOINT_MONGODB_URI`, `TV_CHECKPOINT_FILE`).
   - Production fails fast if any required secret is missing or weak, and sets `Secure` + `__Host-tv_session` cookies alongside `server.forward-headers-strategy=framework`.
4. *(Note for Render free tier)* Free Render services sleep after inactivity; the first HTTP request after idle may take ~45–60 seconds while the container wakes.

---

## 5-Minute Security Demo Walkthrough

1. **Create two accounts (`Owner` & `Recipient`):** Register two users at `/signup` (or open two private browser windows). Notice `POST /signup` enforces password complexity and ignores any `role` manipulation (`UserRole.USER` only).
2. **Upload confidential file (`Owner`):** Open **New File -> Upload** (`/upload`) or **Camera** (`/camera`) and upload a `.pdf`, `.png`, or `.txt` file. Note its opaque `doc_...` public ID in the URL `/d/{docId}`.
3. **Verify G1 (`Stranger`):** Copy `/d/{docId}` and `/api/documents/{docId}/download` into an unauthenticated or third-user browser. Direct access returns uniform `404` and records `ACCESS_DENIED` in the ledger.
4. **Verify G3 (`VIEW` vs `DOWNLOAD`):** Share the document with `Recipient` at permission `VIEW`. As `Recipient`, open `/shared` -> view the watermarked preview (`{email} · {timestamp} · VIEW ONLY`), then attempt `/d/{docId}/download` or `/api/documents/{docId}/download` -> receives `403`.
5. **Verify G2 (Immediate Revocation) & G4 (Owner Control):** As `Recipient`, confirm `Recipient` has no Share/Revoke controls (`403` on API). As `Owner`, click **Revoke** on `Recipient`'s grant, then have `Recipient` immediately reload the previously working preview URL in the same open session -> denied (`404`) on the very next request.
6. **Verify G5 (Tamper-Evident Audit Trail):** As `Owner`, inspect **Trail** (`/d/{docId}/trail`) or as `ADMIN` open **Audit Ledger** (`/admin/ledger`) to verify contiguous HMAC-chained events (`UPLOAD`, `SHARE`, `VIEW`, `REVOKE`, `ACCESS_DENIED`) and checkpoint verification (`Verified: Valid`).

---

## Known Limitations
- `LoginThrottle` persists failed attempts in MongoDB `login_throttle` (5 failures / 15 minutes per normalized email + IP); distributed attacks rotating across many distinct IPs or target emails remain an inherent rate-limit trade-off.
- Authenticated sharing by email (`SharingService`) reports when an email has no registered TrustVault account (accepted risk `T22` for collaboration usability).
- Tail-truncation detection anchors monotonic `HMAC-SHA256` checkpoints in `ledger_checkpoints` and optional `TV_CHECKPOINT_MONGODB_URI` / `TV_CHECKPOINT_FILE`; for isolation against an attacker holding primary MongoDB cluster admin credentials, set `TV_CHECKPOINT_MONGODB_URI` to an independent secondary cluster/account (or `TV_CHECKPOINT_FILE` on persistent volume storage).
- Image previews require Java `ImageIO` format support (`PNG`/`JPEG`) and files `<= 6000 px` per side; unsupported or oversized dimensions display `"Preview unavailable"`.
