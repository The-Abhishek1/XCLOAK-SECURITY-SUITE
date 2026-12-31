-- Migration 000143: Add pi_collectors table (with RLS + X-PI-Token push-ingest)
-- for Sysmon/ETW, HollowsHunter/PE-sieve/Moneta, and Linux eBPF memory telemetry.
CREATE TABLE IF NOT EXISTS pi_collectors (
    id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    collector_type TEXT NOT NULL DEFAULT 'sysmon_etw',
    hostname TEXT NOT NULL DEFAULT '',
    os_platform TEXT NOT NULL DEFAULT 'windows',
    ingest_token_hash TEXT NOT NULL DEFAULT '',
    ingest_token_prefix TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending_ingest',
    events_ingested INTEGER NOT NULL DEFAULT 0,
    last_sync TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pi_collectors_ingest_token_hash
    ON pi_collectors (ingest_token_hash)
    WHERE ingest_token_hash <> '';

CREATE INDEX IF NOT EXISTS idx_pi_collectors_tenant_id
    ON pi_collectors (tenant_id);

DO $$
DECLARE
    app_role_exists BOOLEAN;
BEGIN
    SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') INTO app_role_exists;

    ALTER TABLE pi_collectors ENABLE ROW LEVEL SECURITY;
    ALTER TABLE pi_collectors FORCE ROW LEVEL SECURITY;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public' AND tablename = 'pi_collectors' AND policyname = 'tenant_isolation'
    ) THEN
        CREATE POLICY tenant_isolation ON pi_collectors
            USING (tenant_id = COALESCE(NULLIF(current_setting('app.tenant_id', true), '')::int, tenant_id))
            WITH CHECK (tenant_id = COALESCE(NULLIF(current_setting('app.tenant_id', true), '')::int, tenant_id));
    END IF;

    IF app_role_exists THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON pi_collectors, pi_processes, pi_injections, pi_memory, pi_api_calls, pi_alerts, pi_modules, pi_handles TO xcloak_app;
        GRANT USAGE, SELECT ON SEQUENCE pi_collectors_id_seq, pi_processes_id_seq, pi_injections_id_seq, pi_memory_id_seq, pi_api_calls_id_seq, pi_alerts_id_seq, pi_modules_id_seq, pi_handles_id_seq TO xcloak_app;
    END IF;
END $$;
