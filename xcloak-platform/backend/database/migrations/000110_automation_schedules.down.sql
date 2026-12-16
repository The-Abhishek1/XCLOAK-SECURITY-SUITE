-- Preserve schedules and execution history created before or after the upgrade.
DROP POLICY IF EXISTS ste_tenant_scope ON ste_tasks;
ALTER TABLE ste_tasks DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ste_tenant_scope ON ste_executions;
ALTER TABLE ste_executions DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ste_tenant_scope ON ste_approvals;
ALTER TABLE ste_approvals DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ste_tenant_scope ON ste_notifications;
ALTER TABLE ste_notifications DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ste_tenant_scope ON ste_audit;
ALTER TABLE ste_audit DISABLE ROW LEVEL SECURITY;
DROP INDEX IF EXISTS ste_due_tenant, ste_running_tenant, ste_approvals_pending_task;
