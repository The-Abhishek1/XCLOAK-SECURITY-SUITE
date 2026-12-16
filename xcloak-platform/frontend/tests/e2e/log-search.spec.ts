import { expect, test } from '@playwright/test';
import { SHARED_STORAGE_STATE } from './global-setup';

test.use({ storageState: SHARED_STORAGE_STATE });

test('Log Search submits the expression to the server and displays the measured total', async ({ page }) => {
  const fixture = `fixture-absent-${Date.now()}`;
  await page.goto('/log-search');
  const expression = `(log_source:auth.log OR log_source:secure) AND "${fixture}"`;
  await page.getByRole('textbox', { name: 'Log query' }).fill(expression);
  const response = page.waitForResponse(res => res.url().includes('/api/logs/search?'));
  await page.getByRole('button', { name: 'Run', exact: true }).click();
  const search = await response;
  expect(search.status()).toBe(200);
  expect(new URL(search.url()).searchParams.get('q')).toContain(expression);
  expect(new URL(search.url()).searchParams.get('limit')).toBe('100');
  expect(await search.json()).toMatchObject({ total: 0, logs: [] });
  await expect(page.getByText('No logs matched', { exact: true })).toBeVisible();

  await page.getByRole('textbox', { name: 'Log query' }).fill('(log_source:auth.log OR');
  const invalid = page.waitForResponse(res => res.url().includes('/api/logs/search?'));
  await page.getByRole('button', { name: 'Run', exact: true }).click();
  expect((await invalid).status()).toBe(400);
  await expect(page.getByRole('alert').filter({ hasText: 'invalid log query' })).toBeVisible();
});

test('Scheduled searches persist and record a real result count', async ({ page }) => {
  await page.goto('/log-search');
  const name = `Search schedule fixture ${Date.now()}`;
  await page.getByRole('textbox', { name: 'Log query' }).fill(`"absent-${Date.now()}"`);
  await page.getByRole('button', { name: 'Schedule', exact: true }).click();
  const modal = page.locator('.g-modal').filter({ hasText: 'Schedule Search' });
  await modal.getByPlaceholder('Search name…').fill(name);
  await modal.getByLabel('Frequency').selectOption('hourly');

  const response = page.waitForResponse(res => res.url().endsWith('/api/logs/scheduled') && res.request().method() === 'POST');
  await modal.getByRole('button', { name: 'Schedule', exact: true }).click();
  const created = await response;
  expect(created.status()).toBe(201);
  const data = await created.json();
  try {
    await page.reload();
    await page.getByRole('button', { name: 'Scheduled', exact: true }).click();
    const row = page.locator('article').filter({ hasText: name });
    await expect(row.getByText('Waiting for first run')).toBeVisible();
    await row.getByRole('button', { name: 'Run now' }).click();
    await expect(row.getByText('0 matches', { exact: true })).toBeVisible();
    const saved = await (await page.request.get('/api/logs/scheduled')).json();
    expect(saved.searches.find((item: { id: number }) => item.id === data.id)).toMatchObject({ last_total: 0 });
    await row.getByRole('button', { name: `Delete schedule ${name}` }).click();
    await expect(row).toHaveCount(0);
  } finally {
    await page.request.delete(`/api/logs/scheduled/${data.id}`);
  }
});
