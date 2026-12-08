# TrustVault

> **Share a file. Take it back. Prove who opened it.**

TrustVault is a security-first confidential document-sharing and tamper-evident auditing platform built with Java 21, Spring Boot 4.1, Spring Security 7, Thymeleaf, and MongoDB (GridFS + HMAC-chained audit ledger).

---

## Security Gates (G1–G5)
1. **G1 — Unauthorized Access Prevention:** No access to any document you do not own or hold an active grant for (`404` indistinguishable from missing, zero metadata/byte leakage, no Mongo ObjectIds exposed).
2. **G2 — Immediate Revocation:** Revoking a grant by `(documentId, granteeId)` takes effect on the very next HTTP request—even inside an already-authenticated session.
3. **G3 — `VIEW` vs `DOWNLOAD` Separation:** `VIEW` grantees only see watermarked server-rendered previews (PDF <= 10 pages at 96 DPI, re-encoded metadata-stripped images `<= 6000 px`, or escaped text `<= 200 KB`), never raw bytes. Attempting to download returns `403`.
4. **G4 — Owner-Only Management:** Only the document owner (or an `ADMIN` with `MANAGE` least-privilege only) can share, update grants, revoke, delete, or view a document's audit trail. Grantees cannot re-share.
5. **G5 — Tamper-Evident Audit Ledger:** Every security action emits exactly one `HMAC-SHA256` chained `LedgerEvent` via `AuditLedger` (`MongoTemplate.insert` only). `VIEW`/`DOWNLOAD` fail closed (`503`) if logging fails.

---

## Technology Stack
- **Backend:** Java 21, Spring Boot `4.1.3` (`spring-boot-starter-webmvc`), Spring Security `7.1.3`, Thymeleaf, Bean Validation
- **Database & Sessions:** MongoDB (GridFS bucket `vault`, `MongoTransactionManager`), `org.mongodb:mongodb-spring-session:4.0.0` (`JdkMongoSessionConverter`)
- **File Inspection & Previews:** Apache Tika `4.2.0` (`tika-core`), Apache PDFBox `3.0.8`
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
│   └── deployment-notes.md
└── src/
    ├── main/java/com/trustvault/
    │   ├── TrustVaultApplication.java
    │   ├── config/        (MongoConfig, SecurityConfig, VaultProperties, WebConfig)
    │   ├── identity/      (User, UserRepository, SignupService, VaultUserDetailsService, LoginThrottle, LoginAuditHandlers)
    │   ├── vault/         (VaultDocument, DocumentRepository, DocumentService, DashboardService, FileStore, UploadInspector, PreviewRenderer)
    │   ├── access/        (AccessGrant, GrantRepository, SharingService, Gatekeeper, Capability, Decision, GrantLevel, GrantStatus)
    │   ├── ledger/        (LedgerEvent, LedgerAction, LedgerOutcome, LedgerEntry, AuditLedger, LedgerMac, LedgerVerifier, LedgerVerificationResult)
    │   ├── migration/     (Migration, MigrationRecord, MigrationRunner, V001_Indexes, V002_SeedAdmin, V003_LedgerGenesis)
    │   ├── web/
    │   │   ├── ui/        (AuthController, DocumentUiController, ActivityAndLedgerUiController, UiFormatHelper, UiModelAdvice)
    │   │   ├── api/       (HealthController, CsrfApiController, DocumentApiController, LedgerApiController)
    │   │   └── error/     (GlobalExceptionHandler)
    │   └── common/        (dto/, exception/, util/)
    ├── main/resources/
    │   ├── application*.yml
    │   ├── templates/     (landing, fragments, auth, dashboard, documents, activity, admin, error)
    │   └── static/        (css/vault.css, landing.css, auth.css, js/app.js)
    └── test/java/com/trustvault/
        ├── architecture/  (ArchitectureTest)
        ├── config/        (VaultPropertiesValidationTest)
        ├── identity/      (AuthAndSessionSecurityTest)
        ├── migration/     (MigrationRunnerTest)
        ├── vault/         (UploadInspectorTest, PreviewRendererTest)
        ├── web/           (HealthAndSecurityBaselineTest, Phase6UiRenderingTest)
        └── integration/   (G1..G5 tests, SecurityHardeningAndHeadersTest, StrangerSweepTest, LiveAttackSuiteIT)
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

## Audit Ledger & Verification

Each `LedgerEvent` computes:
```text
mac = HMAC-SHA256(TV_LEDGER_KEY, canonical(seq | atMillis | actorId | actorEmail | action | documentId | documentName | subjectUserId | detail | outcome | ip | prevMac))
```
- Genesis event `seq = 0` is inserted once by `V003_LedgerGenesis` with `prevMac = "0".repeat(64)`.
- `AuditLedger` uses `MongoTemplate.insert` only, enforces sequential monotonicity with a fair lock and up to 3 retries on duplicate key / write conflict, and never exposes update/delete/save methods.
- Admins verify the complete chain via `GET /api/admin/ledger/verify` or `POST /admin/ledger/verify`.

---

## Environment Variables & Local Setup (No Docker Required)

1. **Prerequisites:** Java 21 (JDK 21) and a MongoDB Atlas cluster (or local MongoDB replica set) for running the app. Tests run automatically against embedded Flapdoodle MongoDB (`rs0`).
2. Copy `.env.example` to `.env` (never commit `.env`):
   - `SPRING_PROFILES_ACTIVE=dev` (or `prod` in production)
   - `MONGODB_URI` — MongoDB connection string (separate DBs for `dev` and `prod`)
   - `TV_LEDGER_KEY` — Base64-encoded secret >= 32 bytes (`openssl rand -base64 32`)
   - `TV_ADMIN_EMAIL` — initial `ADMIN` email seeded by `V002_SeedAdmin`
   - `TV_ADMIN_PASSWORD` — initial `ADMIN` password (min 10 chars)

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
- `POST /signup`, `POST /login`, `POST /logout` — Account lifecycle
- `GET /api/documents`, `POST /api/documents`, `GET /api/documents/{docId}`, `DELETE /api/documents/{docId}` — Owned docs, upload, metadata, soft-delete
- `GET /api/documents/{docId}/view`, `GET /api/documents/{docId}/download` — Preview JSON vs original stream
- `GET /api/documents/{docId}/grants`, `POST /api/documents/{docId}/grants`, `DELETE /api/documents/{docId}/grants/{userId}` — Sharing & immediate revocation
- `GET /api/documents/{docId}/events` — Scoped document trail (`MANAGE`)
- `GET /api/admin/ledger`, `GET /api/admin/ledger/verify` — Full ledger & HMAC verification (`ADMIN`)

---

## Deployment (Render + MongoDB Atlas)

1. Provision a MongoDB Atlas cluster with separate `trustvault_dev` and `trustvault_prod` databases and dedicated database users.
   - *(Hardening recommendation)* Restrict the production Atlas DB user on `ledger_events` to `find` + `insert` only (plus `createIndex` during migrations) and read/write on the remaining collections.
2. Create a **Render Docker Web Service** pointing to `deployment/Dockerfile` (build context `.`), health check path `/healthz`.
3. Configure production environment variables in Render (`SPRING_PROFILES_ACTIVE=prod`, `MONGODB_URI`, `TV_LEDGER_KEY`, `TV_ADMIN_EMAIL`, `TV_ADMIN_PASSWORD`).
   - Production fails fast if any required secret is missing or weak, and sets `Secure` + `__Host-tv_session` cookies alongside `server.forward-headers-strategy=framework`.
4. *(Note for Render free tier)* Free Render services sleep after inactivity; the first HTTP request after idle may take ~45–60 seconds while the container wakes.

---

## Known Limitations
- `LoginThrottle` uses an in-memory bounded sliding window (`10,000` keys), so rate-limit counters reset on container restart and are per-instance.
- Authenticated sharing by email (`SharingService`) reports when an email has no registered TrustVault account (accepted risk `T22` for collaboration usability).
- Truncating the *newest* tail events directly in MongoDB without modifying earlier events leaves a valid prefix unless anchored externally (documented under `T16`).
- Image previews require Java `ImageIO` format support (`PNG`/`JPEG`) and files `<= 6000 px` per side; unsupported or oversized dimensions display `"Preview unavailable"`.
