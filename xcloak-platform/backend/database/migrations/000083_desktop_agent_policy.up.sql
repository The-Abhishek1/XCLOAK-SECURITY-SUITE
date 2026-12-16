CREATE TABLE desktop_agent_policies (
    agent_id INTEGER PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL CHECK (revision > 0),
    removable_disk_write TEXT NOT NULL CHECK (removable_disk_write IN ('monitor', 'deny')),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE desktop_agent_observations (
    agent_id INTEGER PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL DEFAULT 0,
    policy_state TEXT NOT NULL,
    reported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    usb_devices JSONB,
    usb_scan_at TIMESTAMPTZ
);

CREATE TABLE desktop_agent_usb_events (
    id BIGSERIAL PRIMARY KEY,
    agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_name TEXT NOT NULL,
    event TEXT NOT NULL CHECK (event IN ('connected', 'disconnected')),
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX desktop_agent_usb_events_endpoint ON desktop_agent_usb_events (tenant_id, agent_id, id DESC);

DO $$
DECLARE table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['desktop_agent_policies', 'desktop_agent_observations', 'desktop_agent_usb_events']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('CREATE POLICY tenant_access ON %I USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::bigint) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::bigint)', table_name);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO xcloak_app', table_name);
    END LOOP;
END $$;

GRANT USAGE, SELECT ON SEQUENCE desktop_agent_usb_events_id_seq TO xcloak_app;
