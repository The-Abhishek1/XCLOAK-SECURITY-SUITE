CREATE TABLE IF NOT EXISTS mdme_threats (
    id SERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    threat_id TEXT NOT NULL UNIQUE,
    device_id TEXT NOT NULL,
    device_name TEXT,
    threat_type TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    detected_at TIMESTAMP DEFAULT NOW(),
    resolved_at TIMESTAMP,
    resolved_by TEXT
);

CREATE TABLE IF NOT EXISTS mdme_audit (
    id SERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    action TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT,
    object_name TEXT,
    actor TEXT NOT NULL,
    ip_address TEXT,
    details TEXT,
    created_at TIMESTAMP DEFAULT NOW()
);

ALTER TABLE mdm_devices ADD COLUMN root_indicator_active BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX mdme_threats_active_android_root_idx ON mdme_threats (tenant_id, device_id)
    WHERE threat_type = 'android_root_indicator' AND status IN ('open', 'investigating');

ALTER TABLE mdme_threats ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdme_threats FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mdme_threats
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

ALTER TABLE mdme_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdme_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mdme_audit
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

GRANT SELECT, INSERT, UPDATE ON mdme_threats TO xcloak_app;
GRANT SELECT, INSERT ON mdme_audit TO xcloak_app;
GRANT USAGE ON SEQUENCE mdme_threats_id_seq, mdme_audit_id_seq TO xcloak_app;
