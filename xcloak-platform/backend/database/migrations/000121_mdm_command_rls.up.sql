ALTER TABLE mdm_commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE mdm_commands FORCE ROW LEVEL SECURITY;

-- PostgreSQL also uses this predicate for inserts and updated rows.
CREATE POLICY tenant_isolation ON mdm_commands
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::integer
        AND EXISTS (
            SELECT 1 FROM mdm_devices d
            WHERE d.id = mdm_commands.device_id AND d.tenant_id = mdm_commands.tenant_id
        )
    );
