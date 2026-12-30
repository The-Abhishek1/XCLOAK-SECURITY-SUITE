-- Create ueba_watchlist and insider_threat_policies tables with tenant RLS

CREATE TABLE IF NOT EXISTS ueba_watchlist (
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    username  VARCHAR(255) NOT NULL,
    category  VARCHAR(64) NOT NULL DEFAULT 'general',
    added_by  VARCHAR(255) NOT NULL DEFAULT '',
    added_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, username)
);

CREATE INDEX IF NOT EXISTS idx_ueba_watchlist_tenant ON ueba_watchlist(tenant_id);

ALTER TABLE ueba_watchlist ENABLE ROW LEVEL SECURITY;
ALTER TABLE ueba_watchlist FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS ueba_watchlist_tenant_isolation ON ueba_watchlist;
CREATE POLICY ueba_watchlist_tenant_isolation ON ueba_watchlist
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer);

CREATE TABLE IF NOT EXISTS insider_threat_policies (
    id         SERIAL PRIMARY KEY,
    tenant_id  INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name       VARCHAR(255) NOT NULL,
    event_type VARCHAR(100) NOT NULL DEFAULT '',
    threshold  INTEGER NOT NULL DEFAULT 1,
    severity   VARCHAR(32) NOT NULL DEFAULT 'medium',
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_insider_threat_policies_tenant ON insider_threat_policies(tenant_id);

ALTER TABLE insider_threat_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE insider_threat_policies FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS insider_threat_policies_tenant_isolation ON insider_threat_policies;
CREATE POLICY insider_threat_policies_tenant_isolation ON insider_threat_policies
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::integer);
