CREATE INDEX IF NOT EXISTS ste_execution_report_range ON ste_executions (tenant_id, start_time DESC, id DESC);
CREATE INDEX IF NOT EXISTS ste_audit_report_range ON ste_audit (tenant_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ste_approval_report_range ON ste_approvals (tenant_id, created_at DESC, id DESC);

-- Scheduler report ranges compare these timestamp columns in UTC.
ALTER TABLE ste_executions
    ALTER COLUMN start_time SET DEFAULT (now() AT TIME ZONE 'UTC'),
    ALTER COLUMN created_at SET DEFAULT (now() AT TIME ZONE 'UTC');
ALTER TABLE ste_approvals ALTER COLUMN created_at SET DEFAULT (now() AT TIME ZONE 'UTC');
ALTER TABLE ste_audit ALTER COLUMN created_at SET DEFAULT (now() AT TIME ZONE 'UTC');
