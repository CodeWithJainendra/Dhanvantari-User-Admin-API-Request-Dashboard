# Role-Based Dashboard App (React + Node)

This project now supports two dashboards:

- Admin dashboard
- User dashboard

## Auth modes

### Local auth (default)
- DB-seeded admin login on first run (defaults from `.env`):
  - Username: `Admin`
  - Password: value from `ADMIN_DEFAULT_PASSWORD`
- User signup fields:
  - name
  - email
  - phone
  - city (optional)
  - password
  - Aadhaar OTP verification (required before signup submit)
- User login with email + password.
- Demo bypass login is disabled by default (`ALLOW_DEMO_LOGIN=false`).

### Optional OAuth (as a client/RP)
OAuth endpoints are still available if configured:
- `GET /auth/oauth/login`
- `GET /auth/oauth/callback`

### Built-in OIDC provider (authorization server)
This backend also exposes OAuth 2.0 + OpenID Connect endpoints where users authenticate using email/username + password.

Minimum implemented flow: Authorization Code + PKCE.

Provider endpoints:
- `GET /.well-known/openid-configuration`
- `GET /oauth/jwks`
- `GET /oauth/login` (first-party sign-in UI)
- `POST /oauth/login`
- `GET /oauth/consent`
- `POST /oauth/consent`
- `POST /oauth/par`
- `GET /oauth/authorize`
- `POST /oauth/token`
- `GET /oauth/userinfo`
- `POST /oauth/revoke`
- `POST /oauth/introspect`
- `GET /oauth/logout`
- `POST /oauth/register` (admin only)
- `GET /oauth/clients` (admin only)
- `POST /oauth/clients/:clientId/rotate-secret` (admin only)
- `POST /oauth/clients/:clientId/revoke` (admin only)

Important validation enforced:
- exact `redirect_uri` matching
- required `state`
- required PKCE (`S256`)
- required `nonce` when `openid` scope is requested
- `prompt` (`none/login/consent`) handling
- `max_age` handling
- short-lived one-time authorization codes
- refresh token rotation with family reuse detection
- `at_hash`, `auth_time`, `amr`, `acr` claims in ID token
- login lockout protection (failed-attempt threshold)

## Security baseline included

- `httpOnly` signed session cookie
- CSRF token checks for protected POST endpoints
- Origin/referer validation for state-changing requests
- Helmet + rate limiting + strict CORS allowlist
- Pluggable DB state backend:
  - `DB_MODE=file` (default, `server/data/app-db.json`)
  - `DB_MODE=postgres` (via `DATABASE_URL`)
- Structured security audit logs
- Optional JWKS-based ID token validation for OAuth sessions
- Encrypted + authenticated state tokens (`AES-256-GCM`)
- OIDC dashboard flow uses PAR (`request_uri`) to avoid exposing full auth params in browser URL
- `private_key_jwt` client authentication support for `/oauth/token`, `/oauth/par`, `/oauth/introspect`, `/oauth/revoke`
- JARM response modes support: `query.jwt`, `form_post.jwt` (signed authorization response JWT)
- DPoP-bound and mTLS-thumbprint-bound access token support (`cnf` binding)
- `response_mode=form_post` support to reduce callback query leakage in browser history/logs
- Strict mode support: mandatory DPoP (+ nonce), header-based mTLS disabled by default, confidential clients can be forced to `private_key_jwt` only

## API endpoints for dashboards

- `POST /auth/admin/login`
- `POST /auth/user/signup`
- `POST /auth/aadhaar-otp/request`
- `POST /auth/aadhaar-otp/verify`
- `POST /auth/face/handoff/init`
- `GET /auth/face/handoff/:sessionId/status`
- `POST /auth/face/handoff/callback`
- `POST /auth/face/handoff/:sessionId/complete`
- `POST /auth/user/login`
- `GET /auth/me`
- `POST /auth/logout`
- `GET /api/admin/dashboard` (admin only)
- `GET /api/admin/users` (admin only)
- `GET /api/user/dashboard` (user only)

## Run locally

### 1. Server
```bash
cd server
cp .env.example .env
npm install
npm run dev
```

Optional Postgres mode:
```bash
cd server
# set DB_MODE=postgres and DATABASE_URL in .env first
npm run db:migrate
# optional: import existing file DB data into postgres tables (one-time)
npm run db:import-file
# if re-importing, you can clear target tables first:
# npm run db:import-file -- --truncate
npm run dev
```

### 2. Client
```bash
cd client
npm install
npm run dev
```

Open `http://localhost:5173`.

## One-command Cloudflare tunnel (Dashboard + Backend)

Run from project root:

```bash
./scripts/start-cloudflare-stack.sh
```

This will:
- start backend and client locally on dedicated ports,
- create 2 free `trycloudflare.com` tunnels,
- save generated public URLs in JSON:
  - `.runtime/cloudflare-urls.json`

Stop all related processes:

```bash
./scripts/stop-cloudflare-stack.sh
```

## One-command local OAuth stack

Run from project root:

```bash
./start
# or
./scripts/start-local-oauth-stack.sh
```

What this command does automatically:
- if `server/.env` is missing, generates secure defaults (cookie secret, face callback secret, admin password)
- installs server and client dependencies
- ensures PostgreSQL 16 is available/running (Homebrew path)
- creates DB `doctorsapp_oauth` if missing
- runs DB migrations
- imports `data/app-db.json` (if present)
- starts backend and client on localhost
- opens browser automatically to OAuth login/authorize screen

## Package-style installer (npm-like)

You can scaffold this OAuth project into any folder with one command:

```bash
npm install -g .
create-doctorsapp-oauth ./my-oauth-app --start
```

What this command does:
- copies project starter files into target folder
- auto-generates `server/.env` with strong secrets and random admin password
- installs dependencies for `server` and `client`
- optionally starts stack (`--start`) and opens login flow

Full clean recreate:

```bash
RESET_OAUTH_STACK=true ./start
```

Stop local stack:

```bash
./stop
# or
./scripts/stop-local-oauth-stack.sh
```

## Production notes

- Change default seeded admin credentials immediately.
- Keep `ALLOW_DEMO_LOGIN=false` in production.
- Keep `STRICT_SESSION_BINDING=true`.
- Set `OIDC_ISSUER` to your public HTTPS backend URL.
- For PostgreSQL mode, run `npm run db:migrate` during deployment and before app startup.
- If migrating from file DB, run `npm run db:import-file` once after migrations (`DB_IMPORT_SOURCE` can override source path).
- Keep `AADHAAR_OTP_PROVIDER=abdm` in production and disable mock OTP response.
- Configure `ABDM_CLIENT_ID`, `ABDM_CLIENT_SECRET`, and ABDM endpoints in `server/.env`.
- If using Sandbox provider, set `AADHAAR_OTP_PROVIDER=sandbox` and configure:
  - `SANDBOX_API_KEY`, `SANDBOX_API_SECRET`
  - `SANDBOX_AADHAAR_GENERATE_OTP_PATH` (default: `/kyc/aadhaar/okyc/otp`)
  - `SANDBOX_AADHAAR_VERIFY_OTP_PATH` (default: `/kyc/aadhaar/okyc/otp/verify`)
- Keep `NODE_ENV=production` behind HTTPS only.
- Rotate secrets and monitor security event logs.
