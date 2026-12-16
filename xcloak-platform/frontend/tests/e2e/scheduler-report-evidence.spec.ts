import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';

test.use({ storageState: { cookies: [], origins: [] } });

test('scheduler report previews, empty reports, and downloads match the selected evidence', async ({ page, context, baseURL }) => {
  await context.addCookies([{ name: 'logged_in', value: '1', url: baseURL! }]);
  let fail = false;
  const requested: { report_type: string; days: number }[] = [];
  await context.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/profile') return route.fulfill({ json: { id: 1, username: 'fixture', role: 'viewer', tenant_name: 'Demo tenant' } });
    if (path === '/api/ste/options') return route.fulfill({ json: { can_manage: false, can_export_audit: false, collectors: [] } });
    if (path === '/api/ste/dashboard') return route.fulfill({ json: {
      total_tasks: 0, active_tasks: 0, paused_tasks: 0, running_tasks: 0, completed_executions: 0,
      failed_executions: 0, total_executions: 0, upcoming_executions: [], recent_failures: [],
    } });
    if (path === '/api/ste/report') {
      const selection = route.request().postDataJSON();
      requested.push(selection);
      if (fail) return route.fulfill({ status: 500, json: { error: 'could not load scheduler report' } });
      const execution = selection.report_type === 'execution';
      return route.fulfill({ json: {
        ok: true, title: execution ? 'Execution Report' : 'Failure Report', report_type: selection.report_type,
        generated_at: '2026-12-16T10:00:00Z', period_start: '2026-12-09T10:00:00Z',
        generated_by: 'fixture', classification: 'CONFIDENTIAL', truncated: false,
        executive_summary: execution ? 'Executions started in the selected period.' : 'No records match this report’s scope.',
        key_metrics: execution ? { total_executions: 1, success_rate: null } : { failed_executions: 0 },
        columns: ['execution_id', 'task', 'started_at'],
        rows: execution ? [['EX-FIXTURE', 'Pilot inventory', '2026-12-12T15:00:00Z']] : [],
      } });
    }
    return route.fulfill({ json: [] });
  });

  await page.goto('/scheduled-tasks');
  await expect(page.getByText('Total Tasks', { exact: true })).toBeVisible({ timeout: 25000 });
  await page.getByRole('main').getByRole('button', { name: 'Reports', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Generate Scheduler Audit Report' })).toHaveCount(0);
  await page.getByLabel('Report period').selectOption('7');
  await page.getByRole('button', { name: 'Generate Execution Report' }).click();
  const report = page.getByRole('region', { name: 'Generated scheduler report' });
  await expect(report.getByRole('heading', { name: 'Execution Report' })).toBeVisible();
  await expect(report.getByRole('table', { name: 'Execution Report records' }).getByText('Pilot inventory')).toBeVisible();
  expect(requested).toEqual([{ report_type: 'execution', days: 7 }]);

  const downloadEvent = page.waitForEvent('download');
  await report.getByRole('button', { name: 'Download JSON' }).click();
  const download = await downloadEvent;
  expect(download.suggestedFilename()).toBe('scheduler-execution-2026-12-16.json');
  const file = await download.path();
  expect(file).not.toBeNull();
  const payload = JSON.parse(await readFile(file!, 'utf8'));
  expect(payload.rows[0]).toEqual(['EX-FIXTURE', 'Pilot inventory', '2026-12-12T15:00:00Z']);
  expect(payload.key_metrics.success_rate).toBeNull();

  fail = true;
  await page.getByRole('button', { name: 'Generate Failure Report' }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'Showing the last generated report.' })).toBeVisible();
  await expect(report.getByRole('heading', { name: 'Execution Report' })).toBeVisible();

  fail = false;
  await page.getByRole('button', { name: 'Generate Failure Report' }).click();
  await expect(report.getByRole('heading', { name: 'Failure Report' })).toBeVisible();
  await expect(report.getByText('No records match this report’s scope.')).toBeVisible();
  await expect(report.getByRole('table')).toHaveCount(0);
  expect(requested.slice(1)).toEqual([{ report_type: 'failure', days: 7 }, { report_type: 'failure', days: 7 }]);
});
