import { test, expect, Page } from '@playwright/test';
import { SHARED_STORAGE_STATE } from './global-setup';

// Live-data integrity tests for the Agents page. Runs against a REAL backend
// + seeded DB — see dashboard.spec.ts's header comment for the dev-stack
// recipe, and global-setup.ts for why the whole suite shares one login
// instead of each spec file logging in independently.
test.use({ storageState: SHARED_STORAGE_STATE });

test('Software shows retained package sources and architecture search', async ({ page }) => {
  const response = await page.request.get('/api/agents');
  expect(response.ok()).toBe(true);
  const agents: Array<{ id: number; platform_category: string }> = await response.json();
  const desktop = agents.find(agent => agent.platform_category === 'linux' || agent.platform_category === 'windows');
  expect(desktop).toBeDefined();
  const { id } = desktop!;
  const receivedAt = '2026-12-16T09:00:01Z';
  await page.route(url => url.pathname === `/api/agents/${id}/packages` && url.searchParams.get('view') === 'snapshot', route => {
    const search = new URL(route.request().url()).searchParams.get('q');
    if (search) expect(search).toBe('x86_64');
    return route.fulfill({ json: {
      received_at: receivedAt, status: 'current', total: 51, matched: search ? 1 : 51,
      page: 1, limit: 50, snapshot: 'package-fixture',
      sources: { rpm: { state: 'failed', checked_at: receivedAt, last_success_at: receivedAt } },
      packages: [{ id: 1, agent_id: id, package_name: 'fixture-package', version: '1.2.0',
        source: 'rpm', architecture: 'x86_64', collected_at: receivedAt }],
    } });
  });
  await page.goto(`/agents/${id}`);
  await page.getByRole('button', { name: 'Software', exact: true }).click();
  const packages = page.getByRole('region', { name: 'Installed packages', exact: true });
  await expect(packages.getByRole('heading', { name: 'Installed Packages (51)' })).toBeVisible();
  await expect(packages.getByRole('status')).toContainText('rpm could not be refreshed');
  await packages.getByText('Collection sources', { exact: true }).click();
  await expect(packages.getByText(/Last successful read/)).toBeVisible();
  await packages.getByRole('textbox', { name: 'Search packages' }).fill('x86_64');
  await expect(packages.getByText(/Showing 1–1 of 1 matches/)).toBeVisible();
  await expect(packages.getByText('fixture-package', { exact: true })).toBeVisible();
});

test('Processes shows unknown metrics and expands available command details', async ({ page }) => {
  const response = await page.request.get('/api/agents');
  expect(response.ok()).toBe(true);
  const agents: Array<{ id: number; platform_category: string }> = await response.json();
  const desktop = agents.find(agent => agent.platform_category === 'linux' || agent.platform_category === 'windows');
  expect(desktop).toBeDefined();
  const { id } = desktop!;
  await page.route('**/api/auth/profile', route => route.fulfill({ json: { role: 'analyst' } }));
  await page.route(url => url.pathname === `/api/agents/${id}/processes` && url.searchParams.get('view') === 'snapshot', route => {
    const q = new URL(route.request().url()).searchParams.get('q');
    if (q) expect(q).toBe('fixture-argument');
    return route.fulfill({ json: {
      received_at: '2026-12-16T09:00:01Z', status: 'stale', total: 1, matched: 1,
      page: 1, limit: 50, snapshot: 'process-fixture', metadata_only: false,
      processes: [{ id: 1, agent_id: id, pid: 31, ppid: 1, process_name: 'fixture-process', username: 'fixture-owner',
        cpu_percent: '0', mem_percent: '', cmdline: 'fixture "fixture-argument"', exe_path: '/usr/bin/fixture' }],
    } });
  });
  await page.goto(`/agents/${id}`);
  await page.getByRole('button', { name: 'Processes', exact: true }).click();
  const region = page.getByRole('region', { name: 'Processes', exact: true });
  await expect(region.getByText(/Last available snapshot/)).toBeVisible();
  await expect(region.getByText('0.0', { exact: true })).toBeVisible();
  await expect(region.getByText('—', { exact: true })).toBeVisible();
  await region.getByText('View details', { exact: true }).click();
  await expect(region.getByText('fixture "fixture-argument"', { exact: true })).toBeVisible();
  await expect(region.getByText('Executable /usr/bin/fixture', { exact: true })).toBeVisible();
  await region.getByRole('textbox', { name: 'Search processes' }).fill('fixture-argument');
  await expect(region.getByText(/Showing 1–1 of 1 matches/)).toBeVisible();
});

test('Network preserves a stale snapshot until a confirmed empty one arrives', async ({ page }) => {
  const response = await page.request.get('/api/agents');
  expect(response.ok()).toBe(true);
  const agents: Array<{ id: number; platform_category: string }> = await response.json();
  const desktop = agents.find(agent => agent.platform_category === 'linux' || agent.platform_category === 'windows');
  expect(desktop).toBeDefined();
  const { id } = desktop!;
  const receivedAt = '2026-12-16T09:00:01Z';
  let empty = false;
  await page.route(url => url.pathname === `/api/agents/${id}/connections` && url.searchParams.get('view') === 'snapshot', route => route.fulfill({
    json: {
      received_at: receivedAt,
      status: empty ? 'current' : 'stale',
      total: empty ? 0 : 205,
      connections: empty ? [] : [{
        id: 1, agent_id: id, protocol: 'tcp', local_address: '192.0.2.1:443', remote_address: '192.0.2.2:40200',
        state: 'ESTABLISHED', pid: 620, process_name: 'fixture-socket', process_path: '/usr/bin/fixture-socket',
      }],
    },
  }));
  await page.goto(`/agents/${id}`);
  await page.getByRole('button', { name: 'Network', exact: true }).click();
  const network = page.getByRole('region', { name: 'Network', exact: true });
  await expect(network.getByText(/Last available snapshot/)).toBeVisible();
  await expect(network.getByText(/205 sockets in the snapshot/)).toBeVisible();
  await network.getByRole('textbox', { name: 'Filter displayed sockets' }).fill('620');
  await expect(network.getByText('fixture-socket', { exact: true })).toHaveAttribute('title', '/usr/bin/fixture-socket');
  empty = true;
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(network.getByText('No sockets were present in this snapshot.', { exact: true })).toBeVisible();
  await expect(network.getByText('fixture-socket', { exact: true })).toHaveCount(0);
});

test('Network searches beyond the first page and restarts when a snapshot is replaced', async ({ page }) => {
  const response = await page.request.get('/api/agents');
  expect(response.ok()).toBe(true);
  const agents: Array<{ id: number; platform_category: string }> = await response.json();
  const desktop = agents.find(agent => agent.platform_category === 'linux' || agent.platform_category === 'windows');
  expect(desktop).toBeDefined();
  const { id } = desktop!;
  const receivedAt = '2026-12-16T09:00:01Z';
  let updated = false;
  const record = (index: number) => ({
    id: index, agent_id: id, protocol: 'tcp', local_address: `192.0.2.1:${40000 + index}`, remote_address: '192.0.2.2:443',
    state: 'ESTABLISHED', pid: index, process_name: index === 76 ? 'retained-fixture' : `socket-${index}`,
  });
  await page.route(url => url.pathname === `/api/agents/${id}/connections` && url.searchParams.get('view') === 'snapshot', route => {
    const { searchParams: params } = new URL(route.request().url());
    const index = Number(params.get('page'));
    if (index > 1) {
      expect(params.get('snapshot')).toBe('before-replacement');
      if (updated) return route.fulfill({ status: 409, json: { code: 'connection_snapshot_changed' } });
    }
    const q = params.get('q');
    const records = updated ? [record(100)] : q === 'retained-fixture' ? [record(76)]
      : Array.from({ length: index === 1 ? 50 : 26 }, (_, n) => (index - 1) * 50 + n + 1).map(record);
    return route.fulfill({ json: {
      received_at: receivedAt, status: 'current', total: updated ? 1 : 76, matched: updated || q ? 1 : 76,
      page: index, limit: 50, snapshot: updated ? 'after-replacement' : 'before-replacement', connections: records,
    } });
  });
  await page.goto(`/agents/${id}`);
  await page.getByRole('button', { name: 'Network', exact: true }).click();
  const pages = page.getByRole('navigation', { name: 'Socket snapshot pages' });
  await expect(pages.getByText('Showing 1–50 of 76 sockets')).toBeVisible();
  await pages.getByRole('button', { name: 'Next' }).click();
  await expect(pages.getByText('Showing 51–76 of 76 sockets')).toBeVisible();
  const search = page.getByRole('textbox', { name: 'Search sockets' });
  await search.fill('retained-fixture');
  await expect(pages.getByText(/Showing 1–1 of 1 matches/)).toBeVisible();
  await search.clear();
  await expect(pages.getByText('Showing 1–50 of 76 sockets')).toBeVisible();
  updated = true;
  await pages.getByRole('button', { name: 'Next' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'A new socket snapshot arrived. Showing the first page.' })).toBeVisible();
  await expect(pages.getByText('Showing 1–1 of 1 sockets')).toBeVisible();
  await expect(page.getByText('socket-100', { exact: true })).toBeVisible();
});

test('Performance distinguishes scheduled collector failures from stale reports', async ({ page }) => {
  const response = await page.request.get('/api/agents');
  expect(response.ok()).toBe(true);
  const agents: Array<{ id: number; platform_category: string }> = await response.json();
  const desktop = agents.find(agent => agent.platform_category === 'linux' || agent.platform_category === 'windows');
  expect(desktop).toBeDefined();
  const { id } = desktop!;
  const detail = await page.request.get(`/api/agents/${id}`);
  expect(detail.ok()).toBe(true);
  const agent = await detail.json();
  const checked = '2026-12-16T09:00:01Z';
  let stale = false;
  await page.route(`**/api/agents/${id}`, route => route.fulfill({
    json: {
      ...agent,
      heartbeat_state: stale ? 'delayed' : 'current',
      collector_health: {
        auth_logs: { status: stale ? 'stale' : 'failed', failure: 'upload_error', interval_seconds: 120, last_success_at: checked },
        packages: { status: stale ? 'stale' : 'running', interval_seconds: 21600 },
      },
    },
  }));
  await page.goto(`/agents/${id}`);
  await page.getByRole('button', { name: 'Performance', exact: true }).click();
  const table = page.getByRole('table', { name: 'Scheduled collectors' });
  const auth = table.getByRole('row', { name: /Authentication logs/ });
  await expect(auth.getByText('Delivery failed', { exact: true })).toBeVisible();
  await expect(auth.locator('time')).toHaveAttribute('datetime', checked);
  await expect(table.getByRole('row', { name: /Packages/ }).getByText('Running', { exact: true })).toBeVisible();
  stale = true;
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(auth.getByText('Stale report', { exact: true })).toBeVisible();
  await expect(auth.locator('time')).toHaveAttribute('datetime', checked);
});

test('Login History distinguishes event and receipt times and labels failures', async ({ page }) => {
  const response = await page.request.get('/api/agents');
  expect(response.ok()).toBe(true);
  const agents: Array<{ id: number }> = await response.json();
  expect(agents.length).toBeGreaterThan(0);
  const { id } = agents[0];
  const eventAt = '2026-12-16T08:00:00.1234567Z';
  const receivedAt = '2026-12-16T09:00:01Z';

  await page.route(`**/api/agents/${id}/login-history`, route => route.fulfill({
    json: [
      { id: 2, username: 'windows-fixture', tty: '', ip: '192.0.2.8', method: '', status: 'failure', event_at: eventAt, timestamp: receivedAt, message: 'Fixture message from Security' },
      { id: 1, username: 'syslog-fixture', tty: '', ip: '', method: 'ssh', status: 'success', timestamp: receivedAt },
    ],
  }));
  await page.goto(`/agents/${id}`);
  await page.getByRole('button', { name: 'User Activity' }).click();
  const history = page.getByRole('table', { name: 'Login History' });
  await expect(history.getByRole('columnheader', { name: 'Event time (UTC)' })).toBeVisible();
  await expect(history.getByRole('columnheader', { name: 'Received (UTC)' })).toBeVisible();
  const windows = history.getByRole('row', { name: /windows-fixture/ });
  await expect(windows.getByRole('cell', { name: 'Failed', exact: true })).toBeVisible();
  await expect(windows.locator('time').nth(0)).toHaveAttribute('datetime', eventAt);
  await expect(windows.locator('time').nth(1)).toHaveAttribute('datetime', receivedAt);
  const message = windows.getByText('Fixture message from Security');
  await expect(message).toBeHidden();
  await windows.getByText('View message', { exact: true }).click();
  await expect(message).toBeVisible();
  const syslog = history.getByRole('row', { name: /syslog-fixture/ });
  await expect(syslog.getByRole('cell', { name: 'Unknown', exact: true })).toBeVisible();
  await expect(syslog.locator('time')).toHaveAttribute('datetime', receivedAt);
});

function agentCard(page: Page, hostname: string) {
  return page.locator('.g-card', { hasText: hostname }).first();
}

test.describe('Agents — route health', () => {
  test('every /api/** call the page makes succeeds, and no console errors fire', async ({ page }) => {
    const failedRequests: string[] = [];
    const consoleErrors: string[] = [];

    page.on('response', res => {
      if (res.url().includes('/api/') && res.status() >= 400) {
        failedRequests.push(`${res.status()} ${res.request().method()} ${res.url()}`);
      }
    });
    page.on('console', msg => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });

    await page.goto('/agents');
    await page.waitForLoadState('networkidle', { timeout: 15_000 });

    expect(failedRequests, `Failed API calls:\n${failedRequests.join('\n')}`).toEqual([]);
    expect(consoleErrors, `Console errors:\n${consoleErrors.join('\n')}`).toEqual([]);
  });

  test('page renders no NaN / undefined / [object Object] artifacts', async ({ page }) => {
    await page.goto('/agents');
    await expect(page.locator('.g-card').first()).toBeVisible({ timeout: 15_000 });

    const bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toMatch(/\bNaN\b/);
    expect(bodyText).not.toMatch(/\bundefined\b/);
    expect(bodyText).not.toMatch(/\[object Object\]/);
  });

  test('regression guard: no dead "Tamper protect" / "Policies" fields (no real backend source for either)', async ({ page }) => {
    await page.goto('/agents');
    await expect(page.locator('.g-card').first()).toBeVisible({ timeout: 15_000 });

    const bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toContain('Tamper protect');
    expect(bodyText).not.toMatch(/Policies\s/);
  });
});

test.describe('Agents — rendered data matches live backend', () => {
  test('online/total subtitle matches live /api/agents', async ({ page }) => {
    const agents: Array<{ status: string }> = await (await page.request.get('/api/agents')).json();
    const online = agents.filter(a => a.status === 'online').length;

    await page.goto('/agents');
    await expect(page.getByText(`${online}/${agents.length} online`)).toBeVisible({ timeout: 15_000 });
  });

  test('each agent card shows the same hostname/IP/status as the live API', async ({ page }) => {
    const agents: Array<{ hostname: string; ip_address: string; status: string }> =
      await (await page.request.get('/api/agents')).json();
    expect(agents.length).toBeGreaterThan(0);

    await page.goto('/agents');
    for (const a of agents) {
      const card = agentCard(page, a.hostname);
      await expect(card).toBeVisible({ timeout: 15_000 });
      await expect(card).toContainText(a.ip_address, { timeout: 15_000 });
      await expect(card.locator(a.status === 'online' ? '.s-online' : '.s-offline')).toHaveText(a.status, { timeout: 15_000 });
    }
  });
});

test.describe('Agents — isolation status reflects real task dispatch', () => {
  test('dispatching isolate_host shows the Isolated badge; de_isolate clears it', async ({ page }) => {
    // This test does 3 sequential dispatch+reload+assert cycles — under full
    // parallel-suite load that cumulative time can exceed Playwright's
    // default 30s *test* timeout even though no single assertion is close to
    // its own 20s sub-timeout. Give the whole test more room rather than
    // chasing it as "flaky" (confirmed via error-context.md: the DOM was
    // already in the correct state when the test was killed — it just ran
    // out of overall time, not a wrong-state race).
    test.setTimeout(60_000);

    const agents: Array<{ id: number; hostname: string }> = await (await page.request.get('/api/agents')).json();
    const target = agents[agents.length - 1];

    // Clean slate: de-isolate first in case a prior run left this agent isolated.
    await page.request.post('/api/tasks', { data: { agent_id: target.id, task_type: 'de_isolate', payload: {} } });
    await page.goto('/agents');
    await expect(agentCard(page, target.hostname)).toBeVisible({ timeout: 20_000 });
    await expect(agentCard(page, target.hostname)).not.toContainText('Isolated', { timeout: 20_000 });

    await page.request.post('/api/tasks', { data: { agent_id: target.id, task_type: 'isolate_host', payload: {} } });
    await page.reload();
    await expect(agentCard(page, target.hostname)).toBeVisible({ timeout: 20_000 });
    await expect(agentCard(page, target.hostname)).toContainText('Isolated', { timeout: 20_000 });

    // Clean up so this test is repeatable.
    await page.request.post('/api/tasks', { data: { agent_id: target.id, task_type: 'de_isolate', payload: {} } });
    await page.reload();
    await expect(agentCard(page, target.hostname)).toBeVisible({ timeout: 20_000 });
    await expect(agentCard(page, target.hostname)).not.toContainText('Isolated', { timeout: 20_000 });
  });
});

test.describe('Agents — enrollment', () => {
  // The Agents page used to have its own embedded 3-step "Enroll Agent"
  // onboarding modal, entirely separate from (and less complete than) the
  // dedicated /agents/onwards wizard reachable from the sidebar's "Deploy
  // Agent" link — same real backend call (integrationsAPI.createInstallToken)
  // implemented twice. The onwards page is the one that matches the agent
  // binary's actual preferred install path (.env file, checked by
  // agent/register.go before falling back to an interactive stdin prompt),
  // has server-URL configuration, and a systemd unit — so the duplicate
  // in-page modal was removed and this button now points there instead.
  test('"Enroll Agent" navigates to the real onboarding wizard at /agents/onwards', async ({ page }) => {
    await page.goto('/agents');
    await page.waitForLoadState('networkidle', { timeout: 15_000 });
    const enrollLink = page.getByRole('link', { name: /Enroll Agent/i });
    await expect(enrollLink).toBeVisible({ timeout: 15_000 });
    await enrollLink.click();
    // /agents/onwards is a separate Next.js route the dev server compiles
    // on first visit — under 4-worker parallel-suite load that on-demand
    // compile can take longer than the usual 10s assertion timeout even
    // though the click and navigation are both working correctly (confirmed
    // reliable standalone); give it more room instead of chasing it as flaky.
    await expect(page).toHaveURL(/\/agents\/onwards/, { timeout: 25_000 });
    await expect(page.getByText('Agent Onboarding')).toBeVisible({ timeout: 25_000 });
  });
});

test.describe('Agents — task dispatch', () => {
  test('dispatching a collection task from the Tasks modal succeeds against the live backend', async ({ page }) => {
    const agents: Array<{ hostname: string }> = await (await page.request.get('/api/agents')).json();
    const target = agents[0];

    await page.goto('/agents');
    const card = agentCard(page, target.hostname);
    await expect(card).toBeVisible({ timeout: 15_000 });

    await card.getByRole('button', { name: /tasks/i }).click();
    await expect(page.locator('.g-modal')).toBeVisible({ timeout: 15_000 });

    await page.locator('.g-modal button', { hasText: /dispatch 1 task/i }).click();

    await expect(page.getByText(/1 task dispatched/i)).toBeVisible({ timeout: 10_000 });
  });
});
