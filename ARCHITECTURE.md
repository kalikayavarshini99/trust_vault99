# TrustVault — Architecture & Phase Execution Plan

> **Status:** Implemented & Verified (Phases 1–8 + 2FA, Session Controls, Personal Vault & Security Hardening)  
> **Tagline:** *Share a file. Take it back. Prove who opened it.*  
> **Core Principle:** Security gates (G1–G5) > Working flows > Tests > Appearance.

---

## 1. Repository & Runtime Baseline

- **Workspace:** `d:\trustvault` (Spring Boot `4.1.3` / Spring Security `7.1.3` / MongoDB + GridFS)
- **Java runtime:** OpenJDK `21` LTS
- **Build tool:** Maven Wrapper (`./mvnw` / `.\mvnw.cmd`)
- **Project Rules:** [`.agents/rules/trustvault-rules.md`](.agents/rules/trustvault-rules.md)

---

## 2. Technology Stack & Spring Boot 4.1 Compatibility

| Component | Artifact / Coordinate | Version | Spring Boot 4.1 Notes |
|---|---|---|---|
| Parent POM | `org.springframework.boot:spring-boot-starter-parent` | `4.1.3` | Spring Framework 7, Jakarta EE 11, Java 21 baseline |
| Web MVC | `org.springframework.boot:spring-boot-starter-webmvc` | Managed (`4.1.3`) | Replaces deprecated `spring-boot-starter-web` |
| Security | `org.springframework.boot:spring-boot-starter-security` | Managed (`4.1.3`) | Spring Security 7.1 |
| Thymeleaf | `org.springframework.boot:spring-boot-starter-thymeleaf` | Managed (`4.1.3`) | + `thymeleaf-extras-springsecurity6` (or Boot-managed security dialect; verify in Phase 1) |
| Validation | `org.springframework.boot:spring-boot-starter-validation` | Managed (`4.1.3`) | Jakarta Bean Validation |
| MongoDB | `org.springframework.boot:spring-boot-starter-data-mongodb` | Managed (`4.1.3`) | Connection URI moved to `spring.mongodb.uri` |
| Spring Session | `org.mongodb:mongodb-spring-session` | `4.0.0` | Official MongoDB-maintained Spring Session 4 integration (`org.mongodb.spring.session.*`) |
| Upload Inspection | `org.apache.tika:tika-core` | `4.2.0` | Java 17+ compatible; magic-byte MIME detection |
| PDF Previews | `org.apache.pdfbox:pdfbox` | `3.0.8` | PDFBox 3 (`Loader.loadPDF(...)` API) |
| 2FA QR Code | `io.nayuki:qrcodegen` | `1.8.0` | Server-side TOTP provisioning QR SVG/PNG rendering |
| Core Test | `org.springframework.boot:spring-boot-starter-test` | Managed (`4.1.3`) | JUnit 5, AssertJ, Mockito |
| WebMVC Test | `org.springframework.boot:spring-boot-starter-webmvc-test` | Managed (`4.1.3`) | Required in Boot 4 for `@WebMvcTest` / MockMvc auto-config |
| Security Test | `org.springframework.boot:spring-boot-starter-security-test` | Managed (`4.1.3`) | Required in Boot 4 for security filter chain in tests |
| Mongo Test | `org.springframework.boot:spring-boot-starter-data-mongodb-test` | Managed (`4.1.3`) | Required in Boot 4 for Mongo test slices |
| Embedded Mongo | `de.flapdoodle.embed:de.flapdoodle.embed.mongo.spring4x` | `4.33.0` | Uses `de.flapdoodle.mongodb.embedded.*` properties + replica set for transactions |
| Architecture Tests | `com.tngtech.archunit:archunit-junit5` | `1.5.1` | Enforces package boundaries & repository isolation |

> **Critical Spring Boot 4.1 Migration Points:**
> 1. `spring.mongodb.uri` replaces `spring.data.mongodb.uri` (while `spring.data.mongodb.gridfs.bucket` and `auto-index-creation` remain under `spring.data.mongodb`).
> 2. `org.mongodb:mongodb-spring-session` uses package `org.mongodb.spring.session.*`, not `org.springframework.session.data.mongo.*`.
> 3. Jackson 3 is used in Boot 4; verify session serializer (`JacksonMongoSessionConverter` vs `JdkMongoSessionConverter`) with Spring Security `SecurityContext` serialization in Phase 2.
> 4. `layertools` was removed in Boot 4.1; multi-stage `Dockerfile` uses standard `java -Djarmode=tools -jar app.jar extract` or standard fat-jar execution with `-XX:MaxRAMPercentage=75`.

---

## 3. Target Directory & Package Architecture

Base package: `com.trustvault`.

```text
trustvault/
├── .agents/rules/trustvault-rules.md
├── .gitignore
├── .env.example
├── pom.xml
├── mvnw / mvnw.cmd / .mvn/
├── README.md
├── ARCHITECTURE.md
├── DECISIONS.md
├── THREATS.md
├── PROMPTS.md
├── SECURITY_TEST_REPORT.md
├── deployment/
│   ├── Dockerfile
│   ├── entrypoint.sh
│   └── deployment-notes.md
└── src/
    ├── main/
    │   ├── java/com/trustvault/
    │   │   ├── TrustVaultApplication.java
    │   │   ├── config/        (SecurityConfig, WebConfig, MongoConfig, VaultProperties)
    │   │   ├── identity/      (User, UserRepository, SignupService, AccountSettingsService, TotpService, SecretCipher, SessionManagementService, MfaEnforcementFilter, LoginHistoryEntry, VaultPrincipal, VaultUserDetailsService, LoginThrottle, LoginAuditHandlers)
    │   │   ├── vault/         (VaultDocument, DocumentStatus, DocumentRepository, DocumentService, StarredDocument, StarredRepository, StarredService, DashboardService, FileStore, UploadInspector, PreviewRenderer)
    │   │   ├── access/        (AccessGrant, GrantLevel, GrantStatus, GrantRepository, SharingService, NotificationService, Gatekeeper, Capability, Decision)
    │   │   ├── ledger/        (LedgerEvent, LedgerAction, LedgerOutcome, LedgerEntry, AuditLedger, LedgerMac, LedgerCheckpoint, LedgerCheckpointStore, LedgerIndexes, LedgerVerifier, LedgerVerificationResult)
    │   │   ├── migration/     (Migration, MigrationRecord, MigrationRunner, V001_Indexes .. V008_SecurityAndVaultEnhancements)
    │   │   ├── web/
    │   │   │   ├── ui/        (AuthController, MfaController, DocumentUiController, ActivityAndLedgerUiController, NotificationUiController, AccountSettingsController, UiFormatHelper, UiModelAdvice)
    │   │   │   ├── api/       (HealthController, CsrfApiController, AccountApiController, DocumentApiController, LedgerApiController)
    │   │   │   └── error/     (GlobalExceptionHandler)
    │   │   └── common/        (dto/, exception/, util/)
    │   └── resources/
    │       ├── application*.yml
    │       ├── templates/     (landing, fragments, auth, dashboard, documents, activity, notifications, settings, admin, error)
    │       └── static/        (css/vault.css, tokens.css, landing.css, auth.css, js/app.js)
    └── test/java/com/trustvault/
        ├── identity/      (AuthAndSessionSecurityTest, TwoFactorAndAccountSecurityTest)
        ├── config/        (VaultPropertiesValidationTest)
        ├── vault/         (UploadInspectorTest, PreviewRendererTest)
        ├── web/           (HealthAndSecurityBaselineTest, Phase6UiRenderingTest)
        ├── migration/     (MigrationRunnerTest)
        ├── architecture/  (ArchitectureTest)
        └── integration/
            ├── G1_UnauthorizedAccessTest.java
            ├── G2_ImmediateRevocationTest.java
            ├── G3_ViewDownloadPermissionTest.java
            ├── G4_OwnerAuthorizationTest.java
            ├── G5_LedgerIntegrityTest.java
            ├── PersonalVaultStarTrashRenameTest.java
            ├── SecurityHardeningAndHeadersTest.java
            ├── OversizedUploadTomcatTest.java
            ├── StrangerSweepTest.java
            └── LiveAttackSuiteIT.java
```

---

## 4. Database Collection Design (MongoDB)

All collections live in the configured TrustVault database (`trustvault_dev` / `trustvault_prod`). Public IDs use `prefix_` + 22 Base64URL characters (128 bits from `SecureRandom`). MongoDB `_id` (`ObjectId`) is strictly internal and **never** returned in URLs, JSON responses, or HTML templates.

### 4.1 `users`
- **Fields:** `_id` (ObjectId), `publicId` (`usr_...`), `email` (trimmed + lowercased), `passwordHash` (BCrypt strength 12), `displayName`, `role` (`USER` | `ADMIN`), `createdAt` (UTC `Instant`).
- **Indexes:**
  - Unique: `email`
  - Unique: `publicId`

### 4.2 `documents`
- **Fields:** `_id` (ObjectId), `publicId` (`doc_...`), `ownerId` (`usr_...`), `fileName` (sanitized, max 120 chars), `contentType` (Tika-verified canonical MIME), `sizeBytes` (long, <= 10 MB), `sha256` (hex), `gridFsId` (ObjectId in GridFS bucket `vault`), `status` (`ACTIVE` | `DELETED`), `createdAt`, `deletedAt` (nullable).
- **Indexes:**
  - Unique: `publicId`
  - Compound: `(ownerId, status, createdAt desc)`

### 4.3 `grants`
- **Fields:** `_id` (ObjectId), `publicId` (`grt_...`), `documentId` (`doc_...`), `granteeId` (`usr_...`), `level` (`VIEW` | `DOWNLOAD`), `status` (`ACTIVE` | `REVOKED`), `grantedBy` (`usr_...`), `grantedAt`, `revokedBy` (nullable), `revokedAt` (nullable).
- **Indexes:**
  - Unique: `publicId`
  - Partial Unique: `(documentId, granteeId)` where `status == "ACTIVE"` (prevents duplicate active grants and enforces 1 active grant per `(doc, user)` pair)
  - Compound: `(granteeId, status)` for fast "Shared with me" queries.

### 4.4 `ledger_events`
- **Fields:** `_id` (ObjectId), `seq` (`long`, monotonic 0..N), `at` (UTC `Instant`), `actorId` (nullable for failed anonymous login), `actorEmail`, `action` (`LedgerAction`), `documentId` (nullable; set only if regex-valid), `documentName` (snapshot, nullable), `subjectUserId` (nullable), `detail` (sanitized summary), `outcome` (`ALLOWED` | `DENIED`), `ip`, `prevMac` (64 hex chars; `0`x64 for seq 0), `mac` (`HMAC-SHA256` hex).
- **Indexes:**
  - Unique: `seq`
  - Compound: `(documentId, seq desc)` for scoped document trail reads
  - Index: `(at desc)` / `(action, seq desc)` for activity/admin views.

### 4.5 `schema_migrations`
- **Fields:** `_id`, `version` (unique string e.g. `V001`), `description`, `checksum` (SHA-256), `appliedAt` (UTC `Instant`).
- **Indexes:** Unique: `version`.

### 4.6 `sessions` (managed by `mongodb-spring-session`)
- Stores server-side Spring Session documents with TTL index on expiration (30 min idle timeout). No document permissions or grants are ever stored in sessions.

### 4.7 GridFS Bucket `vault` (`vault.files` & `vault.chunks`)
- Private binary storage for uploaded files. Accessed exclusively through `FileStore`.

---

## 5. Authentication & Authorization Architecture

### 5.1 Authentication Flow
1. **Registration (`POST /signup`):** Accepts immutable `SignupRequest` record (`email`, `displayName`, `password` >= 10 chars; **no `role` field**). Email is trimmed and lowercased. Password hashed via `DelegatingPasswordEncoder` backed by `BCryptPasswordEncoder(12)`. Always assigns `UserRole.USER`. Duplicate email fails cleanly without leaking internal errors.
2. **Login (`POST /login`):** Spring Security `formLogin` with CSRF enforcement.
   - Before/during auth, `LoginThrottle` checks `(normalizedEmail, clientIp)` against the sliding window (max 5 failures in 15 minutes). Throttled or bad credentials return the identical generic message: `"Invalid email or password"`.
   - `SessionFixationProtectionStrategy` (`changeSessionId`) rotates the session ID upon authentication.
   - `LoginAuditHandlers` (NOT Spring `ApplicationEvent` listeners) emit **exactly one** `LOGIN_SUCCESS` or `LOGIN_FAILURE` event.
   - `LogoutSuccessHandler` / logout handler emits `LOGOUT` and invalidates the Mongo-backed session.
3. **Session & Cookie Policy:**
   - Server-side sessions in MongoDB (`30m` idle timeout).
   - Cookie: `HttpOnly`, `SameSite=Lax`.
   - In `prod`: `Secure=true`, cookie name `__Host-tv_session`, `Path=/`, no `Domain`.
   - CSRF enabled globally (`GET /api/csrf` exposes token for API clients).

### 5.2 Authorization Flow (`Gatekeeper`)
Every document access across UI and `/api` routes passes through:

```text
Gatekeeper.require(VaultPrincipal actor, String docPublicId, Capability required)
```

Execution sequence (no caching, fresh MongoDB read every request):
1. `// AUTHZ: Reject malformed docPublicId before any database query -> 404`
2. `// AUTHZ: Load VaultDocument by publicId from MongoDB; missing or DELETED -> 404`
3. `// AUTHZ: Determine actor relationship (Owner / Active Grant / Admin / Stranger)`
4. Apply Truth Table:
   - **Owner (`doc.ownerId == actor.publicId`):** `VIEW`, `DOWNLOAD`, `MANAGE` -> Allowed.
   - **Active `DOWNLOAD` Grantee:** `VIEW`, `DOWNLOAD` -> Allowed; `MANAGE` -> **403**.
   - **Active `VIEW` Grantee:** `VIEW` -> Allowed; `DOWNLOAD` / `MANAGE` -> **403**.
   - **Unrelated `ADMIN` (not owner, no active grant):** `MANAGE` -> Allowed; `VIEW` / `DOWNLOAD` -> **403** (least privilege).
   - **Stranger / Revoked Grantee / Deleted Doc:** **404** (indistinguishable from non-existent document).
5. On every `404` (after valid or invalid ID) or `403` denial triggered by an authenticated actor, write **one** `ACCESS_DENIED` ledger event (recording `docPublicId` only if regex-valid).

---

## 6. Security Gates (G1–G5) Strategy

- **G1 (Unauthorized Access):** Regex-validated `doc_` IDs, no ObjectId exposure, centralized `Gatekeeper`, 404 for strangers/deleted/malformed, body leak assertions in tests, `StrangerSweepTest` scanning all Spring MVC mappings containing document IDs.
- **G2 (Immediate Revocation):** Revoke queries by `(documentId, granteeId)` where `status = ACTIVE` and sets `REVOKED` inside a Mongo transaction. Zero permissions stored in session/cookies/cache; `Cache-Control: no-store` prevents browser cache replay.
- **G3 (VIEW vs DOWNLOAD):** VIEW routes render sanitized previews via `PreviewRenderer` (PDFBox <=10 pages as 100 DPI PNG; images checked <=6000px per side, re-encoded without EXIF/metadata; text HTML-escaped <=200KB; watermark `{email} · {UTC} · VIEW ONLY`) and never read/return raw original bytes. DOWNLOAD routes stream original bytes via `StreamingResponseBody` with `Content-Type: application/octet-stream`, `Content-Disposition: attachment; filename*=UTF-8''...`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, no `Range`.
- **G4 (Owner-Only Management):** `Capability.MANAGE` enforced by `Gatekeeper` for sharing, updating grants, revoking, deleting, and reading document trails. Grantees receive `403` on reshare/revoke. Admins can `MANAGE` but cannot `VIEW`/`DOWNLOAD` unshared content.
- **G5 (Tamper-Evident Ledger):** `AuditLedger` uses `MongoTemplate.insert` exclusively (never `MongoRepository`). Canonical string + `prevMac` signed with `HMAC-SHA256(TV_LEDGER_KEY)`. Genesis event at `seq=0` (`prevMac = "0".repeat(64)`). State change + event share one `MongoTransactionManager` transaction with up to 3 retries on write conflict/duplicate `seq`. `VIEW`/`DOWNLOAD` append *before* streaming bytes and fail closed (`503`) if append fails.

---

## 7. Security Risks & Mitigations Summary

| Risk | Mitigation |
|---|---|
| Spring Boot 4 starter/property mismatch | Verified `4.1.3` starters (`webmvc`, `-test` slices), `spring.mongodb.uri`, and `org.mongodb:mongodb-spring-session` (`4.0.0`). |
| MongoDB transaction errors in embedded tests | Configure Flapdoodle `spring4x` (`4.33.0`) as single-node replica set `rs0` via `de.flapdoodle.mongodb.embedded.*` / `MongodArguments`. |
| Duplicate login audit events | Write login/logout events in `formLogin` handlers (`LoginAuditHandlers`), never via Spring `ApplicationEvent` listeners. |
| Grant IDOR or stale permissions | Address grants exclusively via `/documents/{docId}/grants/{userId}`, verify via `Gatekeeper` (`MANAGE`), and never store grants in session. |
| Stored XSS / SVG / decompression bombs | Tika magic-byte check + extension match + allowlist (`PDF, PNG, JPEG, TXT, MD, CSV`), max 10 MB, image dimension check `<= 6000px`, `th:text` only, strict CSP, `attachment` download headers. |
| Concurrent ledger `seq` collisions | Unique index on `seq` + optimistic retry loop (max 3 attempts) inside transaction / atomic insert. |
| Weak production secrets | `VaultProperties` validates `MONGODB_URI`, `TV_LEDGER_KEY` (>=32 decoded bytes Base64), `TV_ADMIN_EMAIL`, `TV_ADMIN_PASSWORD` at startup and aborts `prod` boot if missing/weak. |

---

## 8. Phase Execution Checklist

- [x] **Phase 0:** Repository inspection, dependency verification, `ARCHITECTURE.md`, `DECISIONS.md`, `THREATS.md` baseline.
- [x] **Phase 1:** Maven Wrapper, `pom.xml`, package skeleton, `VaultProperties`, profiles, `MigrationRunner` + `V001_Indexes`, `/healthz`, Flapdoodle replica-set test, Dockerfile.
- [x] **Phase 2:** `User`, `SignupService`, `LoginThrottle`, `LoginAuditHandlers`, MongoDB Spring Session + `__Host-tv_session`, CSRF + `/api/csrf`, `V002_SeedAdmin`, T08/T09/T10 tests.
- [x] **Phase 3:** `VaultDocument`, `FileStore`, `UploadInspector`, `Gatekeeper`, `DocumentService`, UI/API doc routes, `ArchitectureTest`, G1/T01/T02/T23/G4-delete tests.
- [x] **Phase 4:** `AccessGrant`, `SharingService`, `PreviewRenderer`, `StreamingResponseBody` download, UI/API share/revoke/content routes, G2/G3/G4/T03–T07 + `StrangerSweepTest`.
- [x] **Phase 5:** `LedgerEvent`, `LedgerMac`, `AuditLedger`, `LedgerVerifier`, `V003_LedgerGenesis`, `V005_LedgerCheckpoints` + `LedgerCheckpointStore`, transactional + fail-closed wiring, G5/T15–T18 + concurrency tests.
- [x] **Phase 6:** Public landing page, responsive TrustVault dashboard & orange branding, Thymeleaf fragments, `tokens.css`/`vault.css`, `app.js`, IST formatting, browser verification.
- [x] **Phase 7:** Security headers, CORS allowlist, Tomcat upload error hardening, full security audit, `LiveAttackSuiteIT` against deployed URL.
- [x] **Phase 8:** Final `README.md`, verified `THREATS.md` (`T01`–`T32`), `DECISIONS.md`, `SECURITY_TEST_REPORT.md`, deployment verification.
- [x] **Phase 9:** Encrypted TOTP 2FA + recovery codes, active session management, private avatar storage, per-user Starred, Trash soft-delete/restore/purge, file Rename, Camera capture, and `V008_SecurityAndVaultEnhancements`.
