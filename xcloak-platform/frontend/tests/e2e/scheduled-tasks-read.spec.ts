import { expect, test } from '@playwright/test';

test.use({ storageState: { cookies: [], origins: [] } });

const overview = {
  total_tasks: 1, active_tasks: 1, paused_tasks: 0, failed_tasks: 0, running_tasks: 0,
  completed_executions: 0, failed_executions: 0, total_executions: 0,
  avg_execution_time: 0, pending_approvals: 0, unread_notifications: 1,
  upcoming_executions: [{ name: 'Pilot upcoming', next_run_at: '2030-01-02T12:00:00Z' }], recent_failures: [],
};

test('direct navigation loads only the selected section and retries failed reads independently', async ({ page, context, baseURL }) => {
  await context.addCookies([{ name: 'logged_in', value: '1', url: baseURL! }]);
  const requests: string[] = [];
  const errors: Error[] = [];
  page.on('pageerror', error => errors.push(error));
  let optionsStatus = 503;
  let tasksStatus = 503;
  await context.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname;
    if (path.startsWith('/api/ste/')) requests.push(path);
    switch (path) {
      case '/api/auth/profile':
        // Simulate a syntactically valid JSON response with an invalid profile shape.
        return route.fulfill({ json: [] });
      case '/api/ste/options':
        return route.fulfill({ status: optionsStatus, json: optionsStatus === 200
          ? { can_manage: true, collectors: ['collect_services'] } : { error: 'Permissions unavailable' } });
      case '/api/ste/dashboard':
        return route.fulfill({ json: overview });
      case '/api/ste/tasks':
        return route.fulfill({ status: tasksStatus, json: tasksStatus === 200
          ? [{ id: 87, task_id: 'ST-PILOT', name: 'Pilot schedule', task_type: 'collect_services', enabled: true }]
          : { error: 'Task read unavailable' } });
      default:
        return route.fulfill({ json: [] });
    }
  });

  await page.goto('/scheduled-tasks');
  await expect(page.getByText('Total Tasks', { exact: true })).toBeVisible({ timeout: 30000 });
  await expect(page.getByText('Could not load scheduler permissions.')).toBeVisible();
  await expect(page.getByText('Pilot upcoming')).toBeVisible();
  await expect(page.getByText(/-\d+s ago/)).toHaveCount(0);
  expect([...new Set(requests)].sort()).toEqual(['/api/ste/dashboard', '/api/ste/options']);
  await expect(page.getByRole('button', { name: 'New Task', exact: true })).toHaveCount(0);

  optionsStatus = 200;
  await page.getByRole('button', { name: 'Retry permissions' }).click();
  await expect(page.getByRole('button', { name: 'New Task', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Task Library' }).click();
  await expect(page.getByText('Could not load task library.')).toBeVisible();
  await expect(page.getByText('No tasks found')).toHaveCount(0);

  tasksStatus = 200;
  await page.getByRole('button', { name: 'Retry task library' }).click();
  await expect(page.getByRole('row', { name: /Pilot schedule/ })).toBeVisible();

  tasksStatus = 503;
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(page.getByText('Showing the last successful response.', { exact: false })).toBeVisible();
  await expect(page.getByRole('row', { name: /Pilot schedule/ })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Run', exact: true })).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('notification read failures stay visible and viewers have no team-wide write control', async ({ page, context, baseURL }) => {
  await context.addCookies([{ name: 'logged_in', value: '1', url: baseURL! }]);
  let canManage = true;
  const profile = { id: 1, username: 'portal-test', role: 'admin', tenant_name: 'Fixture' };
  const notice = { id: 5, message: 'Pilot alert', read: false, severity: 'warning', created_at: new Date().toISOString() };
  await context.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/profile') return route.fulfill({ json: profile });
    if (path === '/api/ste/options') return route.fulfill({ json: { can_manage: canManage, collectors: ['collect_services'] } });
    if (path === '/api/ste/dashboard') return route.fulfill({ json: overview });
    if (path === '/api/ste/notifications') return route.fulfill({ json: [notice] });
    if (path === '/api/ste/notifications/read') return route.fulfill({ status: 500, json: { error: 'Could not save notifications' } });
    return route.fulfill({ json: [] });
  });

  await page.goto('/scheduled-tasks');
  await page.getByRole('main').getByRole('button', { name: /^Notifications/ }).click();
  await expect(page.getByText('Pilot alert')).toBeVisible();
  await page.getByRole('button', { name: 'Mark all read' }).click();
  await expect(page.getByText('Could not save notifications')).toBeVisible();
  await expect(page.getByText('1 unread', { exact: true })).toBeVisible();

  canManage = false;
  const permissions = page.waitForResponse(response => new URL(response.url()).pathname === '/api/ste/options');
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await permissions;
  await expect(page.getByRole('button', { name: 'Mark all read' })).toHaveCount(0);
  await expect(page.getByText('Pilot alert')).toBeVisible();
});
