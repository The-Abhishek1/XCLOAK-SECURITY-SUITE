import { expect, test } from '@playwright/test';
import { SHARED_STORAGE_STATE } from './global-setup';

test.use({ storageState: SHARED_STORAGE_STATE });

test('Log Sources loads inventory, monitoring, marketplace and receiver instructions', async ({ page }) => {
  const failures: string[] = [];
  page.on('response', response => {
    if (response.url().includes('/api/log-sources') && response.status() >= 400) {
      failures.push(`${response.status()} ${response.url()}`);
    }
  });
  await page.goto('/log-sources');
  await expect(page.getByRole('region', { name: 'Configured sources' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Refresh', exact: true })).toBeEnabled();
  await page.getByRole('button', { name: 'Monitoring', exact: true }).click();
  await expect(page.getByRole('region', { name: 'Log source monitoring' })).toBeVisible();

  await page.getByRole('button', { name: 'Marketplace', exact: true }).click();
  await page.getByLabel('Template category').selectOption('Operating Systems');
  await page.getByLabel('Search templates').fill('Linux');
  await expect(page.getByRole('heading', { name: 'Linux / Unix' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Windows' })).toHaveCount(0);

  const receiverResponse = page.waitForResponse(response => response.url().endsWith('/api/log-sources/receiver'));
  await page.getByRole('button', { name: 'Pipeline', exact: true }).click();
  const receiver = await (await receiverResponse).json();
  await expect(page.getByRole('heading', { name: 'Syslog (UDP / TCP)' })).toBeVisible();
  const listeners = page.locator('dl[aria-label="Syslog listener status"]');
  for (const [protocol, listener] of [['UDP', receiver.syslog_udp], ['TCP', receiver.syslog_tcp]]) {
    const row = listeners.locator('div').filter({ hasText: protocol });
    await expect(row.locator('dd')).toHaveText(listener.status === 'listening'
      ? `Listening on backend port ${listener.port}`
      : listener.status === 'starting' ? 'Starting' : 'Unavailable');
  }
  await expect(page.getByText(`POST ${new URL(page.url()).origin}/api/ingest`, { exact: false })).toBeVisible();
  expect(failures).toEqual([]);
});

test('Log Sources verifies real receipts, parser observations and pause state', async ({ page }) => {
  const name = `Log receipt fixture ${Date.now()}-${test.info().workerIndex}`;
  await page.goto('/log-sources');
  await page.getByRole('button', { name: 'Add Source', exact: true }).click();
  await page.getByLabel('Source name').fill(name);
  await page.getByLabel('Transport').selectOption('http');
  await page.getByLabel('Expected format').fill('CEF');

  const creation = page.waitForResponse(response =>
    response.url().endsWith('/api/log-sources') && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Create source' }).click();
  const created = await creation;
  expect(created.status()).toBe(201);
  expect(created.headers()['cache-control']).toMatch(/no-store/);
  const { id, api_key: key } = await created.json();
  const sourceURL = `/api/log-sources/${id}`;
  try {
    const keyDialog = page.getByRole('dialog', { name: 'Save your source key' });
    await expect(keyDialog.getByLabel('Source key')).toHaveText(/^•+$/);
    await keyDialog.getByRole('button', { name: 'Show key' }).click();
    expect((await keyDialog.getByLabel('Source key').textContent()) === key).toBe(true);
    await keyDialog.getByRole('button', { name: 'Hide key' }).click();
    expect((await keyDialog.innerText()).includes(key)).toBe(false);
    await keyDialog.getByRole('button', { name: 'I saved the key' }).click();

    const source = page.getByRole('region', { name: 'Source details' });
    await expect(source.getByText('No events yet')).toBeVisible();
    await source.getByRole('button', { name: 'Test', exact: true }).click();
    await source.getByRole('button', { name: 'Check receipts' }).click();
    await expect(source.getByText('No events have been received yet.')).toBeVisible();

    const headers = { 'X-Api-Key': key };
    const accepted = await page.request.post('/api/ingest', {
      headers, data: [{ host: 'fixture', message: 'First receipt' }, { message: 'Second receipt' }],
    });
    expect(accepted.status()).toBe(200);
    expect(await accepted.json()).toEqual({ received: 2 });
    const invalid = await page.request.post('/api/ingest', {
      headers, data: [{ message: 'Invalid batch fixture' }, false],
    });
    expect(invalid.status()).toBe(400);

    await source.getByRole('button', { name: 'Stats', exact: true }).click();
    await expect(source.getByText('Last 24 hours')).toBeVisible();
    const stats = await page.request.get(`${sourceURL}/stats`);
    expect(await stats.json()).toMatchObject({ daily_events: 2 });

    await source.getByRole('button', { name: 'Parser', exact: true }).click();
    await expect(source.getByText('Expected format CEF')).toBeVisible();
    await expect(source.getByText('Formats in the latest 2 receipts')).toBeVisible();
    await expect(source.getByText('json', { exact: true })).toBeVisible();
    await expect(source.getByText('raw', { exact: true })).toBeVisible();

    await source.getByRole('button', { name: 'Config', exact: true }).click();
    await source.getByLabel('Source name').fill(`${name} renamed`);
    await source.getByLabel('Receive logs').uncheck();
    await source.getByRole('button', { name: 'Save configuration' }).click();
    await expect(source.getByText('Configuration saved')).toBeVisible();
    await expect(source.getByRole('heading', { name: `${name} renamed` })).toBeVisible();

    await source.getByRole('button', { name: 'Recent Logs', exact: true }).click();
    await expect(source.getByText(/First receipt/)).toBeVisible();
    await expect(source.getByText(/Second receipt/)).toBeVisible();
    const disabled = await page.request.post('/api/ingest', { headers, data: { message: 'Paused fixture' } });
    expect(disabled.status()).toBe(401);
  } finally {
    await page.request.delete(sourceURL);
  }
});
