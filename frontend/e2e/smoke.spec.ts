import { expect, test } from '@playwright/test';

test.describe('AEGIS ONE Console Smoke Tests', () => {
  test('renders executive overview and sign-in modal', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByText('AEGIS ONE', { exact: true })).toBeVisible();
    const signInBtn = page.getByRole('button', { name: /sign in/i }).first();
    await expect(signInBtn).toBeVisible();
    await signInBtn.click();
    await expect(page.getByRole('heading', { name: 'Operator Sign In' })).toBeVisible();
  });

  test('unauthenticated protected domain prompts for authentication', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /App & Web Security/i }).click();
    await expect(page.getByText(/Authentication Required/i)).toBeVisible();
  });

  test('authenticated operator signs in and views DOM-D dashboard', async ({ page }) => {
    const email = process.env.E2E_ADMIN_EMAIL;
    const password = process.env.E2E_ADMIN_PASSWORD;
    test.skip(!email || !password, 'E2E_ADMIN_EMAIL / E2E_ADMIN_PASSWORD not set');

    await page.goto('/');
    await page.getByRole('button', { name: /sign in/i }).first().click();
    await expect(page.getByRole('heading', { name: 'Operator Sign In' })).toBeVisible();

    await page.locator('input[type="email"]').fill(email!);
    await page.locator('input[type="password"]').fill(password!);
    const [loginRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes('/api/v1/auth/login') && r.request().method() === 'POST'),
      page.locator('form button[type="submit"]').click(),
    ]);
    console.log('LOGIN_RESPONSE_STATUS:', loginRes.status());

    await expect(page.getByRole('heading', { name: 'Operator Sign In' })).toBeHidden({ timeout: 10000 });

    await page.getByRole('button', { name: /App & Web Security/i }).click();
    await expect(page.getByText(/DOM-D: Application & Web Security/i)).toBeVisible();
    await expect(page.getByText(/passive_read_only/i)).toBeVisible();
  });
});
