---
trigger: always_on
---

# TrustVault: Project Rules (always on)

## 0. Mission and priority
Secure document sharing. Five hard gates, and failing any one fails the project:
- G1: no access to a document that is not shared with you, by any id, URL, API call or client trick.
- G2: revoke takes effect on the very next request, on every path.
- G3: VIEW cannot download. Only the owner changes sharing.
- G4: only the owner (or an admin) can share, revoke or delete.
- G5: every security action writes exactly one ledger event, and no event can be edited or removed through the app.
Priority order: gates > working flows > tests > looks. If a request conflicts with a gate, stop and tell me.

## 1. Stack (pinned; ask before changing anything)
- Java 21, Spring Boot 4.1.x, Maven wrapper.
- Spring MVC + Thymeleaf UI, plus a JSON API under /api. Both call the same services.
- Spring Security 7 (form login, server-side sessions). Spring Session on MongoDB (`org.mongodb:mongodb-spring-session`).
- MongoDB (Atlas in prod). Spring Data MongoDB and MongoTemplate. File bytes in GridFS bucket `vault`.
- Apache Tika for type detection, Apache PDFBox 3 for previews.
- Tests: JUnit 5, MockMvc, Flapdoodle embedded Mongo (`spring4x`, no Docker), ArchUnit.
- No Lombok: records and plain classes only. No JS framework, no CDN assets, no Bootstrap.

## 2. Package layout: `com.trustvault`
- `config/`: SecurityConfig, WebConfig, MongoConfig, VaultProperties
- `identity/`: User, UserRepository, SignupService, VaultUserDetailsService, LoginThrottle, LoginAuditHandlers
- `vault/`: VaultDocument, DocumentRepository, DocumentService, FileStore (GridFS), UploadInspector, PreviewRenderer
- `access/`: AccessGrant, GrantRepository, SharingService, Gatekeeper, Capability, Decision
- `ledger/`: LedgerEvent, LedgerAction, AuditLedger, LedgerMac, LedgerVerifier
- `web/ui/`, `web/api/`, `web/error/`
- `migration/`: Migration, MigrationRunner, V001_Indexes, V002_SeedAdmin, V003_LedgerGenesis
Controllers never touch repositories (an ArchUnit test enforces this).

## 3. Authorization model (the core of the project)
- Every user access to a document goes through `Gatekeeper.require(actor, docPublicId, Capability)`. It returns the loaded document or throws. No other code path loads a document for a user.
- Capabilities: VIEW, DOWNLOAD, MANAGE (share, revoke, delete, read the document's trail).
- Truth table:
  - Owner: VIEW, DOWNLOAD, MANAGE.
  - ACTIVE DOWNLOAD grantee: VIEW, DOWNLOAD.
  - ACTIVE VIEW grantee: VIEW.
  - Admin who is not the owner and has no grant: MANAGE only, never content (least privilege).
  - Anyone else, a REVOKED grant, or a DELETED document: nothing.
- Read MongoDB on every decision. Never cache permissions in the session, cookies, tokens, Spring Cache, static fields or memory.
- Deny by default. A malformed id, a missing document or an actor with no relationship gets 404, with a body identical to a truly missing document. An actor who is related but lacks the capability gets 403.
- Every denial writes one ACCESS_DENIED event.
- Grants are addressed only through their document: `/documents/{docId}/grants/{granteeUserId}`. Never accept a bare grant id.
- Grantees cannot re-share. No sharing with yourself or with the owner. Level is VIEW or DOWNLOAD. Sharing again to an active grantee changes the level (SHARE_UPDATED).
- Public ids: prefix plus 22 base64url chars from SecureRandom (128 bits): `doc_`, `usr_`, `grt_`. Validate with a regex before any query. Never expose Mongo ObjectIds.
- Never rely on role-only `@PreAuthorize` for document access. Object-level checks live in the Gatekeeper.
- Mark every authorization decision with a `// AUTHZ:` comment explaining why.

## 4. View vs Download (G3)
- VIEW never returns original bytes. It returns one server-rendered response:
  - PDF: first 10 pages as PNG (PDFBox, 100 DPI or less).
  - PNG/JPEG: re-encoded, metadata stripped, dimensions checked before decoding (max 6000 px per side).
  - TXT/MD/CSV: escaped text, up to 200 KB.
  - Anything else: metadata only and "preview unavailable".
  - Each preview image is watermarked `{viewer email} · {UTC time} · VIEW ONLY`.
- DOWNLOAD streams the original via StreamingResponseBody (no Range support) with: `Content-Type: application/octet-stream`, `Content-Disposition: attachment; filename*=UTF-8''…`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.
- No static or public file URLs, no presigned URLs, no bearer links. A "link" is just the authenticated route.

## 5. Ledger (G5)
- Actions: USER_REGISTERED, LOGIN_SUCCESS, LOGIN_FAILURE, LOGOUT, UPLOAD, SHARE, SHARE_UPDATED, REVOKE, VIEW, DOWNLOAD, DELETE, ACCESS_DENIED.
- Fields: seq (unique long), at (server UTC Instant), actorId, actorEmail, action, documentId, documentName (snapshot), subjectUserId, detail, outcome (ALLOWED/DENIED), ip, prevMac, mac.
- `mac = HMAC-SHA256(TV_LEDGER_KEY, canonical(all fields) + prevMac)`. The genesis event is seq 0 with a prevMac of 64 zeros.
- `AuditLedger` is the only class that touches the `ledger_events` collection. It uses `MongoTemplate.insert` only and exposes `append`, scoped paged reads and `verify`. It never extends MongoRepository or CrudRepository. No update, delete or save exists anywhere.
- Exactly one event per action, written in the service layer at the decision point: never in controllers, filters, or both.
- Login events come from the formLogin success and failure handlers. Do not use ApplicationEvent listeners, because they can fire twice.
- A state change and its event go in one MongoDB transaction (MongoTransactionManager). GridFS bytes are written before the transaction and deleted if it fails.
- For VIEW and DOWNLOAD, append the event before sending bytes. If the append fails, refuse the request (fail closed).
- Concurrency: unique index on seq. Retry up to 3 times on duplicate key or write conflict.
- No route can modify or delete events (PUT, PATCH and DELETE return 405). Owners read events for their own documents. Admins read everything and run verification.

## 6. Accounts and sessions
- BCrypt (strength 12) via DelegatingPasswordEncoder. Passwords must be at least 10 chars. Emails are trimmed, lowercased and unique-indexed.
- The signup DTO has no role field. The admin exists only through migration V002 (from TV_ADMIN_EMAIL and TV_ADMIN_PASSWORD).
- Login errors always say "Invalid email or password". Throttle at 5 failures per 15 minutes per email+IP.
- Sessions: 30 minutes idle, id rotated on login, invalidated on logout.
- Session cookie: HttpOnly, SameSite=Lax. In prod also Secure and named `__Host-tv_session`.
- CSRF is on for forms and the API. API clients fetch a token from `GET /api/csrf`. Never disable CSRF.

## 7. Input and output hygiene
- DTOs are records with Bean Validation. Never bind entities.
- Mongo queries use Criteria or derived methods with typed values. Never build JSON query strings.
- Uploads:
  - Max 10 MB.
  - Tika magic-byte detection, and the extension must agree.
  - Allowlist: PDF, PNG, JPEG, TXT, MD, CSV. Reject HTML, SVG, XML and executables.
  - Store the sha256.
  - Filenames: strip paths and control chars, max 120 chars.
- Thymeleaf uses `th:text` only. `th:utext` is forbidden.
- Headers:
  - CSP: `default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`.
  - HSTS in prod, `Referrer-Policy: no-referrer`, nosniff.
  - `Cache-Control: no-store` on authenticated pages.
- Errors go through a global handler. Never return stack traces or exception messages. Log server-side with a correlation id.

## 8. Config, secrets, migrations
- Env vars: MONGODB_URI, TV_LEDGER_KEY (base64, 32 bytes or more), TV_ADMIN_EMAIL, TV_ADMIN_PASSWORD, SPRING_PROFILES_ACTIVE.
- Profiles: dev, test, prod. Prod fails fast if a variable is missing or weak. Never log secrets.
- `.env.example` holds placeholders only. `.env` is gitignored.
- Prod sets `server.forward-headers-strategy=framework`.
- Migrations use the `schema_migrations` collection {version, description, checksum, appliedAt}. They are ordered, idempotent and run before traffic.

## 9. UI design system ("white vault, blue ink")
- Tokens live in `static/css/vault.css`:
  - Canvas #FFFFFF, ink #0B2A55, ink-2 #3F5A87, muted #5A6E94.
  - Blue #1F57D6, blue-strong #143F9E, wash #EDF2FD, line #D8E1F0.
  - Ok #0E7A55, deny #B3261E, warn #8A5A00.
- Fonts: `"Inter","Segoe UI",system-ui,sans-serif`. Mono for ids and hashes. Tabular numbers.
- Layout: 248px white sidebar with a right border, 64px top bar, content max-width 1200px, 8px spacing grid. Cards have 10px radius and a 1px line border. No gradients, at most a 1px shadow.
- Status is never shown by color alone. Badges always carry text.
- No inline CSS or JS. A single `app.js` uses event listeners.
- Hide controls a user cannot use, but the server remains the authority.

## 10. Testing rules
- Security tests run the real stack: @SpringBootTest, MockMvc and Flapdoodle Mongo as a single-node replica set. Never mock Gatekeeper or AuditLedger in them.
- Personas: alice (owner), bob (grantee), mallory (stranger), root (admin).
- One class per gate (G1…G5). Assert the status and also that the body leaks no file bytes or filename.
- Ledger tests assert exactly +1 event per action.
- `StrangerSweepTest`: an explicit route table hit as mallory never returns 2xx. It also asserts that every mapped route containing a doc id is in the table, so a new unlisted route fails the build.
- `ArchitectureTest` (ArchUnit). `LiveAttackSuiteIT` is tagged `live` and runs against TV_TARGET_URL.
- Test names carry threat ids, e.g. `T04_revokedUsersOldDownloadUrlIsRefused`.

## 11. How you (the agent) work
- Plan first. Wait for my approval on any plan that touches security code.
- Work in small steps. After each one, run `./mvnw test` and paste the summary. Never claim tests pass without running them.
- Before adding a dependency, say why and verify the coordinates and version exist.
- Never weaken a rule to make something pass: no permitAll, no disabling CSRF, no swallowed exceptions, no skipped tests. If stuck, stop and explain.
- End every task with "Deviations & mistakes": what you got wrong, changed or assumed. I write PROMPTS.md myself; never write it for me.
- I make the git commits. Suggest a Conventional Commit message per step. Never rewrite history or commit secrets.
