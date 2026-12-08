# TrustVault Deployment Notes (Render + MongoDB Atlas)

## Target Platform: Render (No AWS)
TrustVault is deployed as a **Docker Web Service on Render** backed by **MongoDB Atlas**.

### Why Render (and not Vercel)?
TrustVault is a stateful, server-rendered **Java 21 / Spring Boot 4.1 + Thymeleaf** application with server-side MongoDB sessions (`__Host-tv_session`), strict single-origin CSRF enforcement, and GridFS binary streaming.
- **Render** builds and runs `deployment/Dockerfile` natively, handles TLS termination and `X-Forwarded-*` headers (`server.forward-headers-strategy=framework`), and serves both the Thymeleaf UI and `/api` from one origin.
- **Vercel** is built for static sites, Next.js, and Node/Edge serverless functions rather than persistent Spring Boot JVM containers. Splitting UI onto Vercel and API onto Render would also complicate `__Host-tv_session` cookies, CSRF, and same-origin CSP.

---

## Render Setup Checklist
1. Create a **Web Service** on Render connected to the private GitHub repository.
2. Select **Docker** environment and set **Dockerfile Path** to `deployment/Dockerfile` (Docker Build Context Directory: `.`).
3. Set **Health Check Path** to `/healthz`.
4. Configure environment variables in Render (never commit to Git):
   - `SPRING_PROFILES_ACTIVE=prod`
   - `MONGODB_URI=<Atlas prod connection string>`
   - `TV_LEDGER_KEY=<openssl rand -base64 32>`
   - `TV_ADMIN_EMAIL=<your admin email>`
   - `TV_ADMIN_PASSWORD=<strong 10+ char password>`
   - `PORT=8080` (Render injects `PORT`; Spring Boot binds `server.port=${PORT:8080}` — add `server.port: ${PORT:8080}` to `application.yml` if needed).

## MongoDB Atlas Setup Checklist
1. Use separate databases for dev (`trustvault_dev`) and prod (`trustvault_prod`).
2. Restrict network access appropriately and use a dedicated database user (never share credentials across environments).
3. *(Hardening, optional)* Grant the production app DB user only `find` and `insert` on `ledger_events` plus read/write on `users`, `documents`, `grants`, `sessions`, `vault.files`, `vault.chunks`, and `schema_migrations`.
