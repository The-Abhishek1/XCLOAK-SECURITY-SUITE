BEGIN;

-- Previous releases also aggregate these records from legacy dashboards.
DROP POLICY IF EXISTS fce_remediations_tenant_scope ON fce_remediations;
ALTER TABLE fce_remediations NO FORCE ROW LEVEL SECURITY;
ALTER TABLE fce_remediations DISABLE ROW LEVEL SECURITY;
DROP INDEX IF EXISTS fce_remediations_tenant_status;
DROP INDEX IF EXISTS fce_remediations_tenant_framework;

-- Keep revision and recorded review data across a downgrade.
COMMIT;
