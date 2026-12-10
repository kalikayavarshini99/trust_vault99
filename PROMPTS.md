# TrustVault — Development Prompts, Corrections & Decisions

This log records actual development prompts, defects identified during review/deployment, corrections made, and verification results in this repository (`https://trust-vault99.onrender.com`).

## 1. MongoDB Atlas & Render Deployment Bootstrap (`041f060`)
- **Task:** Connect the Spring Boot app to MongoDB Atlas and deploy on Render without exposing credentials.
- **Problem encountered:** Render deployment failed on boot because MongoDB defaulted to `localhost:27017` when secret env loading missed Render secret files, and `TV_LEDGER_KEY` had to decode to >= 32 bytes.
- **Correction:** Updated `deployment/entrypoint.sh` to load Render `/etc/secrets/` files safely (logging only variable state/lengths, never values), appended the target database when omitted, and validated a 32-byte Base64 `TV_LEDGER_KEY` in `VaultProperties.StartupValidator`.

## 2. CORS Scoping, Password Security & Audit Trail Hardening (`34acf8d`, `0107f24`, `12eee0f`)
- **Task:** Fix browser form/CORS issues between localhost and `https://trust-vault99.onrender.com`, add registration password rules and eye toggles, and add in-app share notifications.
- **Unsuitable approach avoided:** Wildcard `*` CORS origins or disabling CSRF/Referrer-Policy were avoided.
- **Correction:** Configured explicit `allowedOriginPatterns` in `SecurityConfig.java` / `application-prod.yml`, scoped CORS strictly to `/api/**` (`0107f24`) so `no-referrer` browser form POSTs are not rejected, kept CSRF active globally, enforced 10–128 char complexity rules in `SignupRequest.java` + `signup.html`, and added `NotificationService` backed by live active grants + documents (`G1`/`G2` safe).

## 3. Security Audit Gaps: Ledger Tail Truncation & Persistent Throttle (`05b8220`, `20bfb0b`)
- **Task:** Address G5 ledger tail-truncation risk, process-local throttling, and UI timezone formatting.
- **Problem identified:** A valid-looking HMAC chain prefix remained if an attacker deleted trailing events from `ledger_events`, process-local throttling did not survive restarts, and non-transactional `AuditLedger.append` risked drift between events and checkpoints.
- **Correction:** Added HMAC-signed monotonic `LedgerCheckpoint` anchoring (`LedgerCheckpointStore.java`, `V005_LedgerCheckpoints.java`) with optional `TV_CHECKPOINT_MONGODB_URI` / `TV_CHECKPOINT_FILE`, wrapped `AuditLedger.append` + `anchorPrimaryInTransaction` in MongoDB transactions, added whole-collection parity / negative-seq / rollback / fork checks in `LedgerVerifier.java` (verified by `G5_LedgerIntegrityTest`), moved throttling to MongoDB TTL collection `login_throttle` (`LoginThrottle.java`), and switched UI timestamps to IST (`UiFormatHelper.java`) while keeping VIEW watermarks UTC.

## 4. Oversized Upload (`413`) & Malformed Request Handling (`fd2f5d6`)
- **Task:** Eliminate Tomcat default error pages on uploads exceeding 10 MB.
- **Correction:** Permitted `DispatcherType.ERROR` in `SecurityConfig.java`, disabled whitelabel errors with `max-swallow-size: 16MB`, updated `GlobalExceptionHandler.java`, added `templates/error/413.html`, and added a client-side size guard in `app.js` (while keeping server-side `UploadInspector` authoritative), verified by `OversizedUploadTomcatTest`.

## 5. Compilation/Nullability Sweep & Duplicate-Key Fix (`c17f165`)
- **Task:** Clear IDE/compiler errors and warnings in `identity/` without changing business logic.
- **Problem identified:** `LoginThrottle.java` caught `com.mongodb.DuplicateKeyException` instead of Spring's `org.springframework.dao.DuplicateKeyException`, JSpecify nullability flagged `PasswordEncoder.encode(...)`, and `VaultPrincipal.java` had a redundant `Serializable` warning.
- **Correction:** Fixed exception import, added `Objects.requireNonNull(...)`, added `@Nullable` where appropriate, removed redundant `Serializable` on `VaultPrincipal`, and verified clean compilation with `-Xlint:all,-processing -Dmaven.compiler.failOnWarning=true`.

## 6. UI/UX Refinement, Fonts, Icon, Query Optimization & Idle Resilience (`446ffde`, `020a615`, `3a724f0`, `a570415`)
- **Task:** Self-host `Space Grotesk`, `Manrope`, and `IBM Plex Mono` fonts (zero CDN assets), apply the circular orange padlock icon with light-orange headings/accents, keep centered `/login` & `/signup` without G-case labels or vertical clipping, and improve warm page latency without caching permissions.
- **Correction:** Self-hosted `.woff2` fonts under `/fonts/**` (`immutable` cache), updated `tokens.css` / `auth.css` / `landing.css` / `vault.css`, compacted `/signup` with a `Go to Sign in` alert link (`a570415`) while preserving anti-enumeration error behavior, added `data-csrf-refresh` for idle login/signup tabs, tuned MongoDB Atlas pool idle timeouts (`MongoConfig.java`), and added query indexes (`V007_PerformanceIndexes.java`).

## 7. Known Design Decisions & Open Tradeoffs
- **G4 Admin exception:** `Gatekeeper.java` grants `ADMIN` `Capability.MANAGE` (share/revoke/delete/trail) while blocking content (`VIEW`/`DOWNLOAD` -> `403`) per `.agents/rules/trustvault-rules.md` (`T24` in `THREATS.md`).
- **G5 External checkpoint:** `TV_CHECKPOINT_MONGODB_URI` / `TV_CHECKPOINT_FILE` are supported and optional by default so Render deploys do not fail boot without a second external store provisioned.
- **Verified checks on latest code (`a570415`):**
  - Local Maven suite (`.\mvnw.cmd test` with `-Xlint:all,-processing -Dmaven.compiler.failOnWarning=true`): 56 tests passing, 0 failures/errors/skipped.
  - Live deployment suite (`.\mvnw.cmd verify "-Dgroups=live" "-Dtv.target=https://trust-vault99.onrender.com"`): `LiveAttackSuiteIT` passing (1 test, 0 failures).