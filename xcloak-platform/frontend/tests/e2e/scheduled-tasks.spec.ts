import { test, expect } from '@playwright/test';
import { execSync } from 'child_process';
import { SHARED_STORAGE_STATE } from './global-setup';

// Live scheduler checks against the seeded test tenant. The standalone read
// spec covers direct navigation and failed reads without a backend.
test.use({ storageState: SHARED_STORAGE_STATE });

const ALL_TABS = [
  'Dashboard', 'Task Library', 'Upcoming', 'Exec History', 'Approvals',
  'Notifications', 'Analytics', 'Audit Trail', 'Reports',
];

const PSQL = (sql: string) =>
  execSync(`docker exec xcloak-postgres psql -U xcloak -d ngfw -t -A -c "${sql.replace(/"/g, '\\"')}"`, { encoding: 'utf8' }).trim();

test.describe('Scheduled Tasks — route health', () => {
  test('every /api/** call the page makes succeeds, and no console errors fire', async ({ page }) => {
    const failedRequests: string[] = [];
    const consoleErrors: string[] = [];
    page.on('response', res => {
      if (res.url().includes('/api/') && res.status() >= 400) {
        failedRequests.push(`${res.status()} ${res.request().method()} ${res.url()}`);
      }
    });
    page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });

    await page.goto('/scheduled-tasks');
    await page.waitForLoadState('networkidle', { timeout: 20_000 });
    for (const label of ALL_TABS) {
      await page.getByRole('button', { name: new RegExp(`^${label}\\b`) }).click();
      await page.waitForTimeout(300);
    }

    expect(failedRequests, `Failed API calls:\n${failedRequests.join('\n')}`).toEqual([]);
    expect(consoleErrors, `Console errors:\n${consoleErrors.join('\n')}`).toEqual([]);
  });

  test('page renders no NaN / undefined / [object Object] artifacts', async ({ page }) => {
    await page.goto('/scheduled-tasks');
    await page.waitForLoadState('networkidle', { timeout: 20_000 });
    for (const label of ALL_TABS) {
      await page.getByRole('button', { name: new RegExp(`^${label}\\b`) }).click();
      await page.waitForTimeout(300);
      const bodyText = await page.locator('body').innerText();
      expect(bodyText, `tab "${label}"`).not.toMatch(/\bNaN\b|\bundefined\b|\[object Object\]/);
    }
  });
});

test.describe('Scheduled Tasks — regression guard: seed data exists and is not duplicated', () => {
  test('task library shows exactly the seeded 18 tasks, not an accumulated duplicate pile', async ({ page }) => {
    const tasks = await page.request.get('/api/ste/tasks').then(r => r.json());
    const realCount = Number(PSQL(`SELECT count(*) FROM ste_tasks WHERE tenant_id='9999';`));
    expect(realCount).toBe(18);
    expect(tasks.length).toBe(realCount);

    const dash = await page.request.get('/api/ste/dashboard').then(r => r.json());
    expect(dash.total_tasks).toBe(realCount);
  });
});

test.describe('Scheduled Tasks — supported schedule types and next run time', () => {
  test('a daily task (no cron_expr) gets a real next_run_at, not NULL', async ({ page }) => {
    const create = await page.request.post('/api/ste/tasks', {
      data: { name: 'e2e-daily-nextrun', task_type: 'vulnerability_scan', schedule_type: 'daily', enabled: true },
    });
    expect(create.ok()).toBeTruthy();
    const created = await create.json();

    const withinWindow = PSQL(`SELECT (next_run_at BETWEEN NOW() + INTERVAL '23 hours' AND NOW() + INTERVAL '25 hours') FROM ste_tasks WHERE id=${created.id};`);
    expect(withinWindow).toBe('t');

    PSQL(`DELETE FROM ste_audit WHERE tenant_id='9999' AND task_id='${created.task_id}'; DELETE FROM ste_tasks WHERE id=${created.id};`);
  });

  test('event-based creation returns a validation error', async ({ page }) => {
    const response = await page.request.post('/api/ste/tasks', {
      data: { name: 'e2e-event', task_type: 'collect_services', schedule_type: 'event_based', enabled: true },
    });
    expect(response.status()).toBe(422);
    expect((await response.json()).error).toContain('unsupported schedule type');
  });
});

test.describe('Scheduled Tasks — regression guard: dispatch is honest about task_type support', () => {
  test('a task_type with no real agent executor case fails honestly instead of faking a dispatch', async ({ page }) => {
    const id = Number(PSQL(`SELECT id FROM ste_tasks WHERE tenant_id='9999' AND task_id='ST-001015';`));
    const res = await page.request.post(`/api/ste/tasks/${id}/run`);
    expect(res.ok()).toBeTruthy();
    const body = await res.json();
    expect(body.status).toBe('failed');

    const errMsg = PSQL(`SELECT error_message FROM ste_executions WHERE execution_id='${body.execution_id}';`);
    expect(errMsg).toContain('task type is unavailable');
    PSQL(`DELETE FROM ste_executions WHERE tenant_id='9999' AND execution_id='${body.execution_id}';`);
  });
});

test('the requester cannot approve their own manual run', async ({ page }) => {
  const create = await page.request.post('/api/ste/tasks', {
    data: { name: 'e2e-approval', task_type: 'collect_services', schedule_type: 'one_time', enabled: false, requires_approval: true },
  });
  expect(create.ok()).toBeTruthy();
  const created = await create.json();
  try {
    const run = await page.request.post(`/api/ste/tasks/${created.id}/run`);
    expect(run.status()).toBe(202);
    const { approval_id } = await run.json();
    const response = await page.request.post(`/api/ste/approvals/${approval_id}/decide`, {
      data: { decision: 'approved' },
    });
    expect(response.status()).toBe(409);
    const count = PSQL(`SELECT count(*) FROM ste_executions WHERE tenant_id='9999' AND task_id='${created.task_id}';`);
    expect(count).toBe('0');
  } finally {
    PSQL(`DELETE FROM ste_audit WHERE tenant_id='9999' AND task_id='${created.task_id}'; DELETE FROM ste_notifications WHERE tenant_id='9999' AND task_id='${created.task_id}'; DELETE FROM ste_approvals WHERE tenant_id='9999' AND task_id='${created.task_id}'; DELETE FROM ste_tasks WHERE id=${created.id};`);
  }
});

test.describe('Scheduled Tasks — regression guard: running executions actually resolve', () => {
  test('a completed agent task is reflected on GetSTEExecutions read, not stuck at running forever', async ({ page }) => {
    // Deliberately a fresh task with requires_approval left false — ST-001003
    // (the seeded vulnerability_scan task) requires approval, which would
    // make /run correctly return pending_approval instead of dispatching.
    const create = await page.request.post('/api/ste/tasks', {
      data: { name: 'e2e-sync-check', task_type: 'vulnerability_scan', schedule_type: 'one_time', enabled: true, requires_approval: false },
    });
    const created = await create.json();

    const run = await page.request.post(`/api/ste/tasks/${created.id}/run`);
    const runBody = await run.json();
    expect(runBody.status).toBe('running');

    const execRowID = Number(PSQL(`SELECT id FROM ste_executions WHERE execution_id='${runBody.execution_id}';`));
    const taskIDs = PSQL(`SELECT agent_task_ids FROM ste_executions WHERE id=${execRowID};`);
    const ids: number[] = JSON.parse(taskIDs);
    expect(ids.length).toBeGreaterThan(0);
    PSQL(`UPDATE agent_tasks SET status='completed', result='ok', completed_at=NOW() WHERE id = ANY(ARRAY[${ids.join(',')}]);`);

    const list = await page.request.get(`/api/ste/executions?task_id=${created.task_id}`).then(r => r.json());
    const synced = list.find((e: any) => e.execution_id === runBody.execution_id);
    expect(synced.status).toBe('completed');

    PSQL(`DELETE FROM ste_audit WHERE tenant_id='9999' AND task_id='${created.task_id}'; DELETE FROM ste_notifications WHERE tenant_id='9999' AND task_id='${created.task_id}'; DELETE FROM ste_executions WHERE tenant_id='9999' AND task_id='${created.task_id}'; DELETE FROM ste_tasks WHERE id=${created.id};`);
  });
});

test.describe('Scheduled Tasks — regression guard: analytics by_category is populated, not always empty', () => {
  test('GetSTEAnalytics returns real per-category stats instead of an undefined-column empty array', async ({ page }) => {
    const analytics = await page.request.get('/api/ste/analytics').then(r => r.json());
    expect(analytics.by_category.length).toBeGreaterThan(0);
    const secOps = analytics.by_category.find((c: any) => c.category === 'security_operations');
    expect(secOps).toBeTruthy();
    expect(secOps.total).toBeGreaterThan(0);
  });
});

test.describe('Scheduled Tasks — regression guard: report has real numbers, not a canned stub', () => {
  test('PostSTEReport returns real key_metrics, not the old zero-data placeholder', async ({ page }) => {
    const res = await page.request.post('/api/ste/report', { data: { report_type: 'scheduled_task' } });
    expect(res.ok()).toBeTruthy();
    const report = await res.json();

    const realTotal = Number(PSQL(`SELECT count(*) FROM ste_tasks WHERE tenant_id='9999';`));
    expect(report.key_metrics).toBeTruthy();
    expect(report.key_metrics.total_tasks).toBe(realTotal);
    expect(report.period_start).toBeNull();
    expect(report.rows).toHaveLength(realTotal);
  });
});
