ALTER TABLE rpe_audit ALTER COLUMN created_at SET DEFAULT (now() AT TIME ZONE 'UTC');
CREATE INDEX rpe_audit_tenant_history ON rpe_audit (tenant_id, created_at DESC NULLS LAST, id DESC);
