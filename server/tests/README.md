## Auth E2E Skeleton

These tests run against a live backend and validate key auth/security behavior.

### Run

1. Start stack (`./start`) so backend is running.
2. Run:

```bash
cd server
npm run test:e2e
```

Optional overrides:

- `E2E_BASE_URL` (default: `http://127.0.0.1:4000`)
- `E2E_CLIENT_ORIGIN` (default: `http://127.0.0.1:5173`)

### Playwright popup auth tests

```bash
cd server
npm install
npx playwright install chromium
npm run test:e2e:browser
```

Notes:
- This suite auto-starts backend on `http://127.0.0.1:4010` with test env defaults.
- If you want to run against an already running backend, set:
  - `PLAYWRIGHT_USE_EXISTING_SERVER=true`
  - `E2E_BASE_URL=http://127.0.0.1:4000` (or your running port)
