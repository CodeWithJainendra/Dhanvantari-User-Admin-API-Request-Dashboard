# Dhanvantari

Role-based admin and user dashboard for governing access to a healthcare platform's APIs, with a built-in OAuth 2.0 / OpenID Connect authorization server. Branded in-app as **CDIS Suite**.

## What it is

Dhanvantari controls **who is allowed to call which of a healthcare platform's APIs**. End users sign up (with Aadhaar/ABHA identity verification), browse a catalog of the platform's APIs — doctors, appointments, prescriptions, scheduling, telemedicine — and request access to the specific endpoints they need. Administrators review those requests, approve or reject them, and manage each user's API entitlements from a single console. The backend doubles as a standards-compliant OAuth 2.0 / OpenID Connect authorization server, so the same system also authenticates users and issues the tokens that secure that access.

It solves the access-governance problem that appears once an API platform has more than a handful of consumers: instead of granting credentials ad hoc, every request for access is captured, reviewed, granted per endpoint, auditable, and revocable.

## Key features

- **Two role-based dashboards from one app** — separate Admin and User experiences (Overview, Settings, and role-specific access views) rendered from a single React SPA.
- **Browsable API catalog** — healthcare APIs grouped by domain (Doctors, Authentication, Appointments, Prescription incl. speech-to-text and PDF generation, Schedule incl. auto-recurring, Telemedicine) with HTTP method, path, auth requirement, and sample responses.
- **Generated OpenAPI docs** — an OpenAPI 3.0 spec and embedded Swagger UI, scoped so each user sees only the endpoints granted to them (admins see the full catalog).
- **Access-request workflow** — users select endpoints and submit access requests with a note; admins see pending counts and approve or reject each request.
- **Per-user entitlement management** — admins view each user's access profile (granted APIs, request history) and can revoke individual API grants.
- **User administration** — admin dashboard stats, user listing, and user approve/delete.
- **Identity verification at signup** — Aadhaar OTP through pluggable providers (mock / ABDM / Sandbox) and an optional ABHA face-authentication handoff (web → Android app deep link → callback → browser poll) with QR code.
- **Full OAuth 2.0 + OIDC authorization server** — Authorization Code + PKCE, Pushed Authorization Requests (PAR), consent, refresh-token rotation with reuse/family detection, JWKS with automatic signing-key rotation, token introspection and revocation, and admin-managed OAuth clients. Advanced hardening includes JARM signed responses, DPoP- and mTLS-thumbprint-bound tokens, and `private_key_jwt` client authentication.
- **Security baseline** — Helmet headers, rate limiting, strict CORS allowlist, `httpOnly` signed session cookies, CSRF protection, origin/referer checks on state-changing requests, AES-256-GCM-encrypted state tokens, client-side ECDSA/DPoP request signing, and structured security audit logs.
- **Pluggable persistence** — a file-backed JSON store by default, or PostgreSQL via `DATABASE_URL`, with SQL migrations and a one-time file→Postgres import.

## Tech stack

- **Frontend:** React 18, Vite 5, plain CSS, Web Crypto API (ECDSA P-256 / DPoP), `qrcode`.
- **Backend:** Node.js (ES modules), Express 4, `jose` (JWT/JWK), Helmet, `express-rate-limit`, `cors`, `cookie-parser`.
- **Data:** PostgreSQL 16 (`pg`) or a file-backed JSON store; SQL migrations under `server/src/db/migrations`.
- **Tooling & deploy:** one-command local-stack and Cloudflare-tunnel scripts, an npm-style project scaffolder, Vercel (frontend hosting).

## Architecture

- **`client/`** — React + Vite single-page app. One `App` component renders the auth screens and the role-aware dashboard and talks to the API over credentialed `fetch` with CSRF tokens and DPoP request signing. The API base URL is configured via `VITE_API_BASE_URL` (default `http://localhost:4000`).
- **`server/`** — Express application. `src/index.js` is the composition root that wires all routes; domain logic lives in focused `*Store` modules (users, sessions, OIDC clients/tokens, the API-docs catalog and access requests, Aadhaar verification, face auth, settings). `src/db/` provides the pluggable persistence layer (file or Postgres) with migrations and import tooling.
- **`scripts/`** — local stack orchestration, Cloudflare tunnels, and the scaffolding CLI.

## Status & links

- **Status:** active personal project / working prototype.
- **Live deployment:** https://dhanvantari.vercel.app

## Running locally

Requires Node.js 18+ (and PostgreSQL 16 only if you opt into Postgres mode).

### 1. Server

```bash
cd server
cp .env.example .env      # then set ADMIN_DEFAULT_PASSWORD and COOKIE_SIGNING_SECRET
npm install
npm run dev               # starts on http://localhost:4000
```

An admin account is seeded on first run from `ADMIN_DEFAULT_USERNAME` / `ADMIN_DEFAULT_PASSWORD`. Users self-register through the signup flow.

Optional PostgreSQL mode — set `DB_MODE=postgres` and `DATABASE_URL` in `.env`, then:

```bash
npm run db:migrate         # apply schema migrations
npm run db:import-file      # one-time: import existing file-DB data (optional)
npm run dev
```

### 2. Client

```bash
cd client
npm install
npm run dev                # starts on http://localhost:5173
```

Open `http://localhost:5173`.

### One-command local stack

From the project root, `./start` (or `scripts/start-local-oauth-stack.sh`) generates secure defaults if `server/.env` is missing, installs dependencies, ensures/creates the Postgres database, runs migrations, starts both server and client, and opens the login flow. Stop it with `./stop`.

## Production notes

- Change the seeded admin credentials immediately and keep `ALLOW_DEMO_LOGIN=false`.
- Set `OIDC_ISSUER` to the public HTTPS backend URL and keep `STRICT_SESSION_BINDING=true`.
- Run `npm run db:migrate` before startup in Postgres mode.
- Use a real Aadhaar OTP provider (`AADHAAR_OTP_PROVIDER=abdm` or `sandbox`) with credentials configured, and disable mock OTP responses.
- Serve behind HTTPS with `NODE_ENV=production`, rotate secrets, and monitor the security audit logs.
