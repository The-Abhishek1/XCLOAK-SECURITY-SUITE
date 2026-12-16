ALTER TABLE tenant_smtp_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_smtp_configs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON tenant_smtp_configs;
CREATE POLICY tenant_isolation ON tenant_smtp_configs
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::integer)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::integer);

ALTER TABLE email_alert_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE email_alert_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON email_alert_rules;
CREATE POLICY tenant_isolation ON email_alert_rules
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::integer)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::integer);
