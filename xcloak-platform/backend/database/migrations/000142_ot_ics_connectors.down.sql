DROP INDEX IF EXISTS idx_ot_sensors_ingest_token_hash;
DROP INDEX IF EXISTS idx_ot_sensors_tenant_id;
DROP TABLE IF EXISTS ot_sensors;
ALTER TABLE ot_assets
    DROP COLUMN IF EXISTS sensor_id,
    DROP COLUMN IF EXISTS internet_exposed;
