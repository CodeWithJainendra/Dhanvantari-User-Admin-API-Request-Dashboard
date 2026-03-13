import { test, expect } from '@playwright/test';

const popupOrigin = new URL(process.env.E2E_POPUP_ORIGIN || 'http://localhost:4010').origin;

test.describe('OIDC popup launcher', () => {
  test('renders popup launcher UI', async ({ page }) => {
    await page.goto('/auth/oidc/popup-launch');
    await expect(page.getByRole('heading', { name: 'CDIS OAuth Login' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Open Login Popup' })).toBeVisible();
  });

  test('shows blocked message when browser blocks popup', async ({ page }) => {
    await page.goto('/auth/oidc/popup-launch');
    await page.evaluate(() => {
      window.open = () => null;
      document.getElementById('open')?.click();
    });
    await expect.poll(async () => (
      await page.locator('#status').textContent()
    )).toContain('Popup blocked');
  });

  test('handles popup success message and updates status', async ({ page }) => {
    await page.goto('/auth/oidc/popup-launch');
    await page.evaluate((origin) => {
      window.dispatchEvent(new MessageEvent('message', {
        origin,
        data: {
          source: 'doctorsapp-oidc-popup',
          ok: true
        }
      }));
    }, popupOrigin);
    const navigatedToClient = await Promise.race([
      page.waitForURL('**://127.0.0.1:5173/**', { timeout: 5000 }).then(() => true).catch(() => false),
      page.waitForURL('**://localhost:5173/**', { timeout: 5000 }).then(() => true).catch(() => false)
    ]);
    expect(navigatedToClient).toBe(true);
  });

  test('handles popup error message and shows failure text', async ({ page }) => {
    await page.goto('/auth/oidc/popup-launch');
    await page.evaluate((origin) => {
      window.dispatchEvent(new MessageEvent('message', {
        origin,
        data: {
          source: 'doctorsapp-oidc-popup',
          ok: false,
          message: 'OIDC login callback failed'
        }
      }));
    }, popupOrigin);
    await expect.poll(async () => (
      await page.locator('#status').textContent()
    )).toContain('OIDC login callback failed');
  });
});
