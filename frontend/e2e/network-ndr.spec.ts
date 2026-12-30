import { expect, test } from '@playwright/test';

const email = process.env.E2E_ADMIN_EMAIL;
const password = process.env.E2E_ADMIN_PASSWORD;

test.describe('Network Security & Passive NDR — Authenticated E2E', () => {
  test.skip(!email || !password, 'E2E_ADMIN_EMAIL / E2E_ADMIN_PASSWORD not set');

  test('full authenticated NDR workflow, tabs, filters, exports, and logout', async ({ page }) => {
    const consoleErrors: string[] = [];
    const failedApiResponses: string[] = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });

    page.on('response', (res) => {
      const url = res.url();
      if ((url.includes('/api/v1/network/') || url.includes('/api/v1/auth/')) && res.status() >= 400) {
        failedApiResponses.push(`${res.status()} ${res.request().method()} ${url}`);
      }
    });

    // 1. Login succeeds
    await page.goto('/');
    await page.getByRole('button', { name: /sign in/i }).first().click();
    await expect(page.getByRole('heading', { name: 'Operator Sign In' })).toBeVisible();

    await page.locator('input[type="email"]').fill(email!);
    await page.locator('input[type="password"]').fill(password!);
    await page.locator('form button[type="submit"]').click();
    await expect(page.getByRole('heading', { name: 'Operator Sign In' })).toBeHidden({
      timeout: 10000,
    });
    await expect(page.getByText(email!, { exact: true })).toBeVisible();

    // 2 & 3. Dashboard loads and Network Security & NDR page opens
    await page.getByRole('button', { name: 'Network Security & NDR', exact: true }).click();
    await expect(page.getByText('Passive Telemetry Observation Boundary')).toBeVisible({
      timeout: 10000,
    });
    consoleErrors.length = 0;

    // 4 & 11. Overview tab renders correctly with NO_ADAPTERS (no fabricated telemetry)
    await expect(page.getByText('NO_ADAPTERS', { exact: true })).toBeVisible();
    await expect(page.getByText('No Taps Connected')).toBeVisible();
    await expect(page.getByText('0 B').first()).toBeVisible();

    // 8. 24h, 7d, 30d filters work
    for (const w of ['7d', '30d', '24h'] as const) {
      const [ovRes] = await Promise.all([
        page.waitForResponse(
          (r) =>
            r.url().includes(`/api/v1/network/dashboard/overview?window=${w}`) &&
            r.request().method() === 'GET'
        ),
        page.getByRole('button', { name: w, exact: true }).click(),
      ]);
      expect(ovRes.status()).toBe(200);
    }

    // 9. Refresh works
    const [refRes] = await Promise.all([
      page.waitForResponse(
        (r) =>
          r.url().includes('/api/v1/network/dashboard/overview') &&
          r.request().method() === 'GET'
      ),
      page.getByTitle('Refresh NDR Metrics').click(),
    ]);
    expect(refRes.status()).toBe(200);

    // 5. Threat Monitoring tab renders correctly
    await page.getByRole('button', { name: 'Threat Monitoring', exact: true }).click();
    await expect(
      page.getByText('Network Detection Stream (RULE-009 to RULE-014)')
    ).toBeVisible();

    // 6. Investigation tab renders correctly
    await page.getByRole('button', { name: 'Investigation', exact: true }).click();
    await expect(page.getByPlaceholder('Search asset by IP, MAC or hostname...')).toBeVisible();

    // 7. Pipeline Health tab renders correctly
    await page.getByRole('button', { name: 'Pipeline Health', exact: true }).click();
    await expect(page.getByText('Pipeline Ceilings & Resource Accounting')).toBeVisible();
    await expect(page.getByText('NO_ADAPTERS', { exact: true })).toBeVisible();

    // 10. Report export works with authenticated requests
    await page.getByRole('button', { name: 'Export Report' }).click();
    await expect(page.getByText('Export Network Security Report')).toBeVisible();

    const [genRes] = await Promise.all([
      page.waitForResponse(
        (r) =>
          r.url().includes('/api/v1/network/reports/generate') && r.request().method() === 'POST'
      ),
      page.getByRole('button', { name: 'Generate Assessment' }).click(),
    ]);
    expect(genRes.status()).toBe(200);
    await expect(page.getByText('Report Generated Successfully')).toBeVisible();

    const [csvAssetsRes] = await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/export/csv?section=assets') && r.request().method() === 'GET'
      ),
      page.getByRole('button', { name: /CSV Assets/i }).click(),
    ]);
    expect(csvAssetsRes.status()).toBe(200);

    const [csvThreatsRes] = await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/export/csv?section=threats') && r.request().method() === 'GET'
      ),
      page.getByRole('button', { name: /CSV Threats/i }).click(),
    ]);
    expect(csvThreatsRes.status()).toBe(200);

    const [pdfRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes('/export/pdf') && r.request().method() === 'GET'),
      page.getByRole('button', { name: /Printable PDF/i }).click(),
    ]);
    expect(pdfRes.status()).toBe(200);

    await page.getByRole('button', { name: 'Close' }).click();

    // 14. Logout works
    await page.getByTitle('Sign Out').click();
    await expect(page.getByRole('button', { name: /sign in/i }).first()).toBeVisible({
      timeout: 10000,
    });

    // 12 & 13. No unexpected API errors or browser console errors
    expect(failedApiResponses).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});
