DROP POLICY IF EXISTS tenant_isolation ON email_alert_rules;
ALTER TABLE email_alert_rules NO FORCE ROW LEVEL SECURITY;
ALTER TABLE email_alert_rules DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON tenant_smtp_configs;
ALTER TABLE tenant_smtp_configs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_smtp_configs DISABLE ROW LEVEL SECURITY;
