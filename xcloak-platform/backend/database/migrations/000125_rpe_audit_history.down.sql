DROP INDEX IF EXISTS rpe_audit_tenant_history;
ALTER TABLE rpe_audit ALTER COLUMN created_at SET DEFAULT now();
