import { expect, test } from '@playwright/test';

const email = process.env.E2E_SESSION_EMAIL || process.env.E2E_ADMIN_EMAIL;
const password = process.env.E2E_SESSION_PASSWORD || process.env.E2E_ADMIN_PASSWORD;

test.describe('AEGIS ONE Session Stability & Permanent Login', () => {
  test.skip(!email || !password, 'E2E_ADMIN_EMAIL / E2E_ADMIN_PASSWORD not set');

  test('login, reload, browser reopen, multi-tab, concurrent refresh, and session revocation', async ({
    browser,
    baseURL,
  }) => {
    const resolvedBaseUrl = baseURL || 'http://127.0.0.1:4173';

    // 1. Fresh browser context: login creates exactly 1 session
    const context1 = await browser.newContext({ baseURL: resolvedBaseUrl });
    const page1 = await context1.newPage();

    await page1.goto('/');
    await page1.getByRole('button', { name: /sign in/i }).first().click();
    await page1.locator('input[type="email"]').fill(email!);
    await page1.locator('input[type="password"]').fill(password!);
    await page1.locator('form button[type="submit"]').click();
    await expect(page1.getByRole('heading', { name: 'Operator Sign In' })).toBeHidden({
      timeout: 10000,
    });
    await expect(page1.getByText(email!, { exact: true })).toBeVisible();

    // Navigate to Audit Logs & IAM to verify 1 active session
    await page1.getByRole('button', { name: 'Audit Logs & IAM', exact: true }).click();
    await expect(page1.getByText('1 / 5 active')).toBeVisible({ timeout: 10000 });
    await expect(page1.getByText('Current', { exact: true })).toBeVisible();

    // 2. Reload same tab: restores session without creating a 2nd session
    let refreshCountOnReload = 0;
    page1.on('request', (req) => {
      if (req.url().includes('/api/v1/auth/refresh') && req.method() === 'POST') {
        refreshCountOnReload += 1;
      }
    });
    await page1.reload();
    await expect(page1.getByText(email!, { exact: true })).toBeVisible({ timeout: 10000 });
    expect(refreshCountOnReload).toBe(1);

    await page1.getByRole('button', { name: 'Audit Logs & IAM', exact: true }).click();
    await expect(page1.getByText('1 / 5 active')).toBeVisible({ timeout: 10000 });

    // 2.5 Concurrent 401 refresh requests share exactly one /api/v1/auth/refresh call
    let concurrentRefreshCalls = 0;
    const onConcurrentReq = (req: import('@playwright/test').Request) => {
      if (req.url().includes('/api/v1/auth/refresh') && req.method() === 'POST') {
        concurrentRefreshCalls += 1;
      }
    };
    page1.on('request', onConcurrentReq);
    const seenUrls = new Set<string>();
    await page1.route('**/api/v1/admin/audit-logs*', async (route) => {
      const url = route.request().url();
      if (!seenUrls.has(url)) {
        seenUrls.add(url);
        await route.fulfill({ status: 401, contentType: 'application/json', body: '{"detail":"expired"}' });
        return;
      }
      await route.continue();
    });
    await page1.route('**/api/v1/auth/sessions', async (route) => {
      const url = route.request().url();
      if (route.request().method() === 'GET' && !seenUrls.has(url)) {
        seenUrls.add(url);
        await route.fulfill({ status: 401, contentType: 'application/json', body: '{"detail":"expired"}' });
        return;
      }
      await route.continue();
    });
    await page1.getByRole('button', { name: 'Verify & Refresh' }).click();
    await expect(page1.getByText('1 / 5 active')).toBeVisible({ timeout: 10000 });
    expect(concurrentRefreshCalls).toBe(1);
    page1.off('request', onConcurrentReq);
    await page1.unrouteAll({ behavior: 'ignoreErrors' });

    // 3. Multi-tab: opening a second tab restores via shared cookie/lock without duplicating sessions
    const page2 = await context1.newPage();
    await page2.goto('/');
    await expect(page2.getByText(email!, { exact: true })).toBeVisible({ timeout: 10000 });
    await page2.getByRole('button', { name: 'Audit Logs & IAM', exact: true }).click();
    await expect(page2.getByText('1 / 5 active')).toBeVisible({ timeout: 10000 });
    await page2.close();

    // 4. Simulate browser close & reopen with persistent cookies (in-memory tokens wiped)
    const storageState = await context1.storageState();
    // Ensure refresh token is NOT in localStorage or sessionStorage
    expect(JSON.stringify(storageState.origins)).not.toContain('refresh_token');
    await context1.close();

    const reopenedContext = await browser.newContext({
      baseURL: resolvedBaseUrl,
      storageState,
    });
    const reopenedPage = await reopenedContext.newPage();
    await reopenedPage.goto('/');
    await expect(reopenedPage.getByText(email!, { exact: true })).toBeVisible({ timeout: 10000 });

    await reopenedPage.getByRole('button', { name: 'Audit Logs & IAM', exact: true }).click();
    await expect(reopenedPage.getByText('1 / 5 active')).toBeVisible({ timeout: 10000 });

    // 5. Open 4 more independent browser contexts to reach 5 active sessions
    const extraContexts = [];
    for (let i = 0; i < 4; i++) {
      const ctx = await browser.newContext({ baseURL: resolvedBaseUrl });
      const p = await ctx.newPage();
      await p.goto('/');
      await p.getByRole('button', { name: /sign in/i }).first().click();
      await p.locator('input[type="email"]').fill(email!);
      await p.locator('input[type="password"]').fill(password!);
      await p.locator('form button[type="submit"]').click();
      await expect(p.getByRole('heading', { name: 'Operator Sign In' })).toBeHidden({
        timeout: 10000,
      });
      extraContexts.push(ctx);
    }

    // Reload session list in reopenedPage -> 5 / 5 active
    await reopenedPage.getByRole('button', { name: 'Reload' }).click();
    await expect(reopenedPage.getByText('5 / 5 active')).toBeVisible({ timeout: 10000 });

    // 6. 6th independent browser context is rejected with HTTP 429 session limit message
    const sixthCtx = await browser.newContext({ baseURL: resolvedBaseUrl });
    const sixthPage = await sixthCtx.newPage();
    await sixthPage.goto('/');
    await sixthPage.getByRole('button', { name: /sign in/i }).first().click();
    await sixthPage.locator('input[type="email"]').fill(email!);
    await sixthPage.locator('input[type="password"]').fill(password!);
    await sixthPage.locator('form button[type="submit"]').click();
    await expect(sixthPage.getByText(/Maximum active sessions/i)).toBeVisible({ timeout: 10000 });

    // 7. Revoke one non-current session after confirmation in reopenedPage
    const rows = reopenedPage.locator('tbody tr');
    const rowCount = await rows.count();
    let clickedRevoke = false;
    for (let i = 0; i < rowCount; i++) {
      const hasCurrentBadge = (await rows.nth(i).getByText('Current', { exact: true }).count()) > 0;
      if (!hasCurrentBadge) {
        await rows.nth(i).getByRole('button', { name: 'Revoke' }).click();
        clickedRevoke = true;
        break;
      }
    }
    expect(clickedRevoke).toBe(true);
    await expect(reopenedPage.getByText('Confirm Session Revocation')).toBeVisible();
    await reopenedPage.getByRole('button', { name: 'Confirm Revoke' }).click();
    await expect(reopenedPage.getByText('4 / 5 active')).toBeVisible({ timeout: 10000 });

    // 8. Now 6th independent browser login succeeds
    await sixthPage.locator('form button[type="submit"]').click();
    await expect(sixthPage.getByRole('heading', { name: 'Operator Sign In' })).toBeHidden({
      timeout: 10000,
    });
    await expect(sixthPage.getByText(email!, { exact: true })).toBeVisible();

    // 9. Logout from sixthPage revokes its session and leaves reopenedPage active
    await sixthPage.getByTitle('Sign Out').click();
    await expect(sixthPage.getByRole('button', { name: /sign in/i }).first()).toBeVisible({
      timeout: 10000,
    });
    await reopenedPage.getByRole('button', { name: 'Reload' }).click();
    await expect(reopenedPage.getByText('4 / 5 active')).toBeVisible({ timeout: 10000 });

    await sixthCtx.close();
    for (const ctx of extraContexts) {
      await ctx.close();
    }
    await reopenedContext.close();
  });
});
