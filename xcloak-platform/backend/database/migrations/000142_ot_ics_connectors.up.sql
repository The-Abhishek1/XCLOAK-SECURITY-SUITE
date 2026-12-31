-- Migration 000142: Add ot_sensors connector table (with RLS + push-ingest token)
-- and extend ot_assets with real internet_exposed and sensor_id tracking.
CREATE TABLE IF NOT EXISTS ot_sensors (
    id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL DEFAULT '',
    zone TEXT NOT NULL DEFAULT '',
    sensor_type TEXT NOT NULL DEFAULT 'passive_span',
    connection_mode TEXT NOT NULL DEFAULT 'push',
    target_host TEXT NOT NULL DEFAULT '',
    target_port INTEGER NOT NULL DEFAULT 502,
    ot_cidr TEXT NOT NULL DEFAULT '',
    purdue_level INTEGER NOT NULL DEFAULT 1,
    credentials_enc TEXT NOT NULL DEFAULT '',
    ingest_token_hash TEXT NOT NULL DEFAULT '',
    ingest_token_prefix TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending_ingest',
    last_sync TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ot_sensors_ingest_token_hash
    ON ot_sensors (ingest_token_hash)
    WHERE ingest_token_hash <> '';

CREATE INDEX IF NOT EXISTS idx_ot_sensors_tenant_id
    ON ot_sensors (tenant_id);

ALTER TABLE ot_assets ADD COLUMN IF NOT EXISTS internet_exposed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE ot_assets ADD COLUMN IF NOT EXISTS sensor_id INTEGER NOT NULL DEFAULT 0;

DO $$
DECLARE
    app_role_exists BOOLEAN;
BEGIN
    SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') INTO app_role_exists;

    ALTER TABLE ot_sensors ENABLE ROW LEVEL SECURITY;
    ALTER TABLE ot_sensors FORCE ROW LEVEL SECURITY;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public' AND tablename = 'ot_sensors' AND policyname = 'tenant_isolation'
    ) THEN
        CREATE POLICY tenant_isolation ON ot_sensors
            USING (tenant_id = COALESCE(NULLIF(current_setting('app.tenant_id', true), '')::int, tenant_id))
            WITH CHECK (tenant_id = COALESCE(NULLIF(current_setting('app.tenant_id', true), '')::int, tenant_id));
    END IF;

    IF app_role_exists THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON ot_sensors, ot_assets, ot_traffic, ot_alerts, ot_vulnerabilities, ot_zones, ot_baselines, ot_incidents, ot_firmware TO xcloak_app;
        GRANT USAGE, SELECT ON SEQUENCE ot_sensors_id_seq, ot_assets_id_seq, ot_traffic_id_seq, ot_alerts_id_seq, ot_vulnerabilities_id_seq, ot_zones_id_seq, ot_baselines_id_seq, ot_incidents_id_seq, ot_firmware_id_seq TO xcloak_app;
    END IF;
END $$;
