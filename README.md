# Role-Based Dashboard App (React + Node)

This project now supports two dashboards:

- Admin dashboard
- User dashboard

## Auth modes

### Local auth (default)
- DB-seeded admin login on first run (defaults from `.env`):
  - Username: `Admin`
  - Password: `Admin`
- User signup fields:
  - name
  - email
  - phone
  - city (optional)
  - password
  - Aadhaar OTP verification (required before signup submit)
- User login with email + password.
- **Demo Access**: Use `Demo` as email and `Demo` as password for instant dashboard access (bypass).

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
- installs server and client dependencies
- ensures PostgreSQL 16 is available/running (Homebrew path)
- creates DB `doctorsapp_oauth` if missing
- runs DB migrations
- imports `data/app-db.json` (if present)
- starts backend and client on localhost
- opens browser automatically to OAuth login/authorize screen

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
