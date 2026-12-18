BEGIN;

ALTER TABLE fce_remediations ADD COLUMN IF NOT EXISTS revision BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS fce_remediations_tenant_framework ON fce_remediations (tenant_id, framework_id);
CREATE INDEX IF NOT EXISTS fce_remediations_tenant_status ON fce_remediations (tenant_id, status, due_date);

ALTER TABLE fce_remediations ENABLE ROW LEVEL SECURITY;
ALTER TABLE fce_remediations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fce_remediations_tenant_scope ON fce_remediations;
CREATE POLICY fce_remediations_tenant_scope ON fce_remediations
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

COMMIT;
