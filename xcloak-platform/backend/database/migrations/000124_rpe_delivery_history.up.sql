ALTER TABLE rpe_deliveries ADD COLUMN report_name TEXT;
CREATE INDEX rpe_deliveries_tenant_history ON rpe_deliveries (tenant_id, id DESC);
