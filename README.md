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

### Optional OAuth
OAuth endpoints are still available if configured:
- `GET /auth/oauth/login`
- `GET /auth/oauth/callback`

## Security baseline included

- `httpOnly` signed session cookie
- CSRF token checks for protected POST endpoints
- Origin/referer validation for state-changing requests
- Helmet + rate limiting + strict CORS allowlist
- File-based local DB on your system (`server/data/app-db.json`)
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

## Production notes

- Change default seeded admin credentials immediately.
- Keep `AADHAAR_OTP_PROVIDER=abdm` in production and disable mock OTP response.
- Configure `ABDM_CLIENT_ID`, `ABDM_CLIENT_SECRET`, and ABDM endpoints in `server/.env`.
- If using Sandbox provider, set `AADHAAR_OTP_PROVIDER=sandbox` and configure:
  - `SANDBOX_API_KEY`, `SANDBOX_API_SECRET`
  - `SANDBOX_AADHAAR_GENERATE_OTP_PATH` (default: `/kyc/aadhaar/okyc/otp`)
  - `SANDBOX_AADHAAR_VERIFY_OTP_PATH` (default: `/kyc/aadhaar/okyc/otp/verify`)
- Move from file DB to production DB (PostgreSQL/MySQL) with managed backups.
- Keep `NODE_ENV=production` behind HTTPS only.
- Rotate secrets and monitor security event logs.
