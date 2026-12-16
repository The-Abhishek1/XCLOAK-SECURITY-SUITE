ALTER TABLE mdm_device_apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_device_apps FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mdm_device_apps
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::integer)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::integer);
