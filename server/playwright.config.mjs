import { defineConfig } from '@playwright/test';

const baseURL = process.env.E2E_BASE_URL || 'http://127.0.0.1:4010';
const useExistingServer = String(process.env.PLAYWRIGHT_USE_EXISTING_SERVER || 'false').toLowerCase() === 'true';

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  retries: 0,
  timeout: 30_000,
  webServer: useExistingServer
    ? undefined
    : {
      command: 'node src/index.js',
      cwd: '.',
      port: 4010,
      reuseExistingServer: true,
      timeout: 120_000,
      env: {
        PORT: '4010',
        NODE_ENV: 'test',
        CLIENT_URL: 'http://127.0.0.1:5173',
        COOKIE_SIGNING_SECRET: 'test-cookie-signing-secret-at-least-32-chars',
        ADMIN_DEFAULT_USERNAME: 'Admin',
        ADMIN_DEFAULT_PASSWORD: 'Admin123!safe'
      }
    },
  use: {
    baseURL,
    trace: 'on-first-retry',
    headless: true
  }
});
