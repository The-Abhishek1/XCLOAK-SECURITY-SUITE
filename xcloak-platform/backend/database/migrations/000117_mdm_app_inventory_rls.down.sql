DROP POLICY IF EXISTS tenant_isolation ON mdm_device_apps;
ALTER TABLE mdm_device_apps NO FORCE ROW LEVEL SECURITY;
ALTER TABLE mdm_device_apps DISABLE ROW LEVEL SECURITY;
