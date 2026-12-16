DROP INDEX IF EXISTS ste_execution_report_range, ste_audit_report_range, ste_approval_report_range;

ALTER TABLE ste_executions
    ALTER COLUMN start_time SET DEFAULT now(),
    ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE ste_approvals ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE ste_audit ALTER COLUMN created_at SET DEFAULT now();
