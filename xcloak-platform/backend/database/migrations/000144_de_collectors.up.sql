-- Migration 000144: Add de_collectors table (with RLS + X-DE-Token push-ingest)
-- for external Sysmon/WEF, auditd, CrowdStrike/Defender/EDR tamper forwarders.
CREATE TABLE IF NOT EXISTS de_collectors (
    id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    collector_type TEXT NOT NULL DEFAULT 'sysmon_wef',
    hostname TEXT NOT NULL DEFAULT '',
    os_platform TEXT NOT NULL DEFAULT 'windows',
    ingest_token_hash TEXT NOT NULL DEFAULT '',
    ingest_token_prefix TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending_ingest',
    events_ingested INTEGER NOT NULL DEFAULT 0,
    last_sync TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_de_collectors_ingest_token_hash
    ON de_collectors (ingest_token_hash)
    WHERE ingest_token_hash <> '';

CREATE INDEX IF NOT EXISTS idx_de_collectors_tenant_id
    ON de_collectors (tenant_id);

CREATE INDEX IF NOT EXISTS idx_de_controls_tenant_host_name
    ON de_controls (tenant_id, hostname, control_name);

DO $$
DECLARE
    app_role_exists BOOLEAN;
BEGIN
    SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') INTO app_role_exists;

    ALTER TABLE de_collectors ENABLE ROW LEVEL SECURITY;
    ALTER TABLE de_collectors FORCE ROW LEVEL SECURITY;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public' AND tablename = 'de_collectors' AND policyname = 'tenant_isolation'
    ) THEN
        CREATE POLICY tenant_isolation ON de_collectors
            USING (tenant_id = COALESCE(NULLIF(current_setting('app.tenant_id', true), '')::int, tenant_id))
            WITH CHECK (tenant_id = COALESCE(NULLIF(current_setting('app.tenant_id', true), '')::int, tenant_id));
    END IF;

    IF app_role_exists THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON de_collectors, de_events, de_controls, de_tamper, de_correlations TO xcloak_app;
        GRANT USAGE, SELECT ON SEQUENCE de_collectors_id_seq, de_events_id_seq, de_controls_id_seq, de_tamper_id_seq, de_correlations_id_seq TO xcloak_app;
    END IF;
END $$;
