import { test, expect } from '@playwright/test';
import { SHARED_STORAGE_STATE } from './global-setup';

// Runs against the real backend with enrolled endpoints and seeded logs.
test.use({ storageState: SHARED_STORAGE_STATE });

test.describe('Live Logs — route health', () => {
  test('every /api/** call the page makes succeeds, and no console errors fire', async ({ page }) => {
    const failedRequests: string[] = [];
    const consoleErrors: string[] = [];
    page.on('response', res => {
      if (res.url().includes('/api/') && res.status() >= 400) {
        failedRequests.push(`${res.status()} ${res.request().method()} ${res.url()}`);
      }
    });
    page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });

    await page.goto('/live-logs');
    await page.waitForLoadState('networkidle', { timeout: 20_000 });
    await page.waitForTimeout(2000); // let the WS historical backlog arrive

    expect(failedRequests, `Failed API calls:\n${failedRequests.join('\n')}`).toEqual([]);
    expect(consoleErrors, `Console errors:\n${consoleErrors.join('\n')}`).toEqual([]);
  });

  test('page renders no NaN / undefined / [object Object] artifacts', async ({ page }) => {
    await page.goto('/live-logs');
    await expect(page.getByText('EPS')).toBeVisible({ timeout: 20_000 });
    await page.waitForTimeout(2000);
    const bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toMatch(/\bNaN\b/);
    expect(bodyText).not.toMatch(/\bundefined\b/);
    expect(bodyText).not.toMatch(/\[object Object\]/);
  });

  test('connects over a real WebSocket ticket, not the static-demo no-op path', async ({ page }) => {
    const ticketRes = await page.request.post('/api/ws/ticket');
    expect(ticketRes.ok()).toBe(true);
    const { ticket } = await ticketRes.json();
    expect(ticket).not.toBe('demo-ws-ticket-noop');
    expect(ticket).toMatch(/^[0-9a-f-]{36}$/);
  });
});

test.describe('Live Logs — regression guard: dead analyst-workflow buttons are gone', () => {
  test('context shows related pages and the log menu offers supported actions', async ({ page }) => {
    await page.goto('/live-logs');
    const firstLog = page.locator('.group.relative.flex.flex-col').first();
    await expect(firstLog).toBeVisible({ timeout: 20_000 });
    await firstLog.click();

    const related = page.getByText('Related Pages', { exact: true }).locator('..');
    for (const [name, href] of [
      ['Sigma Rules', '/sigma-rules'],
      ['Hunt Workbench', '/hunt-workbench'],
      ['Cases', '/cases'],
      ['DFIR', '/dfir'],
    ]) {
      await expect(related.getByRole('link', { name, exact: true })).toHaveAttribute('href', href);
    }

    await firstLog.click({ button: 'right' });
    await expect(page.getByRole('button', { name: 'Copy Raw Message' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Open Timeline' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Create Alert Rule' })).toHaveCount(0);
  });

});

test.describe('Live Logs — Columns picker now actually works', () => {
  test('unchecking a column hides it from the table view', async ({ page }) => {
    await page.goto('/live-logs');
    await expect(page.getByText('EPS')).toBeVisible({ timeout: 20_000 });
    await page.waitForTimeout(2000);

    await page.getByRole('button', { name: /^Table$/ }).click();
    await page.getByRole('button', { name: /^Columns$/ }).click();

    const hostCheckbox = page.locator('label:has-text("Host") input[type="checkbox"]');
    await expect(hostCheckbox).toBeChecked();
    await hostCheckbox.uncheck();

    // Column header row should no longer show "Host" once unchecked.
    await expect(page.locator('.px-2.py-1\\.5.text-\\[9px\\]:has-text("Host")')).not.toBeVisible();
  });
});

test('Live Logs saves the search mode and the search controls are usable', async ({ page }) => {
  await page.goto('/live-logs');
  await page.getByRole('button', { name: '/re/', exact: true }).click();
  const pattern = page.getByPlaceholder('Regex pattern…');
  await pattern.fill('[');
  await expect(page.getByRole('alert').filter({ hasText: 'Invalid regular expression.' })).toBeVisible();
  await page.getByRole('button', { name: 'Clear search' }).click();
  await expect(pattern).toHaveValue('');

  await pattern.fill('^(auth|sshd)');
  const views = page.getByRole('button', { name: 'Views', exact: true });
  await views.click();
  await page.getByPlaceholder('Name this view…').fill('Auth patterns');
  await page.getByRole('button', { name: 'Save Current' }).click();
  await page.getByRole('button', { name: /^text$/i }).click();
  await page.getByRole('button', { name: 'Auth patterns', exact: true }).click();
  await expect(pattern).toHaveValue('^(auth|sshd)');
  await views.click();
  await page.getByRole('button', { name: 'Delete view Auth patterns' }).click();
  await expect(page.getByRole('button', { name: 'Auth patterns', exact: true })).toHaveCount(0);
});

test.describe('Live Logs — Create IOC', () => {
  test('creating an IOC from a log with a src_ip actually persists it', async ({ page }) => {
    await page.goto('/live-logs');
    await expect(page.getByText('EPS')).toBeVisible({ timeout: 20_000 });
    await page.waitForTimeout(2000);

    // Find a log line whose right-click menu offers "Create IOC:" (i.e. it
    // parsed a src_ip or domain field).
    const lines = page.locator('.group.relative.flex.flex-col');
    const count = await lines.count();
    let created = false;
    for (let i = 0; i < Math.min(count, 20) && !created; i++) {
      await lines.nth(i).click({ button: 'right' });
      const iocItem = page.locator('button:has-text("Create IOC:")').first();
      if (await iocItem.count() > 0) {
        const label = (await iocItem.textContent())!.trim();
        const indicator = label.replace('Create IOC:', '').trim();
        await iocItem.click();
        await expect(page.getByText(/IOC created/i)).toBeVisible({ timeout: 5_000 });
        const after = await (await page.request.get('/api/iocs')).json();
        const afterList = after?.data ?? after;
        expect(afterList.some((x: any) => x.indicator === indicator)).toBe(true);
        created = true;
      } else {
        await page.keyboard.press('Escape');
      }
    }
    test.skip(!created, 'no log line in the current buffer had a src_ip/domain field to create an IOC from');
  });
});

test.describe('Live Logs — Analyst Note persists within the session', () => {
  test('typing a note, switching logs, and switching back keeps the note', async ({ page }) => {
    await page.goto('/live-logs');
    await expect(page.getByText('EPS')).toBeVisible({ timeout: 20_000 });
    await page.waitForTimeout(2000);

    const lines = page.locator('.group.relative.flex.flex-col');
    const count = await lines.count();
    test.skip(count < 2, 'need at least 2 log lines in the buffer for this test');

    await lines.nth(0).click();
    const noteBox = page.getByPlaceholder('Add a note to this log…');
    await noteBox.fill('investigate this — looks like brute force');

    await lines.nth(1).click();
    await lines.nth(0).click();
    await expect(page.getByPlaceholder('Add a note to this log…')).toHaveValue('investigate this — looks like brute force');
  });
});
