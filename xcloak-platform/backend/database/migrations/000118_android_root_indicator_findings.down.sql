-- Both history tables predate this migration and can contain operator records.
REVOKE SELECT, INSERT, UPDATE ON mdme_threats FROM xcloak_app;
REVOKE SELECT, INSERT ON mdme_audit FROM xcloak_app;
REVOKE USAGE ON SEQUENCE mdme_threats_id_seq, mdme_audit_id_seq FROM xcloak_app;
DROP POLICY IF EXISTS tenant_isolation ON mdme_audit;
ALTER TABLE mdme_audit NO FORCE ROW LEVEL SECURITY;
ALTER TABLE mdme_audit DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON mdme_threats;
ALTER TABLE mdme_threats NO FORCE ROW LEVEL SECURITY;
ALTER TABLE mdme_threats DISABLE ROW LEVEL SECURITY;
DROP INDEX IF EXISTS mdme_threats_active_android_root_idx;
ALTER TABLE mdm_devices DROP COLUMN IF EXISTS root_indicator_active;
