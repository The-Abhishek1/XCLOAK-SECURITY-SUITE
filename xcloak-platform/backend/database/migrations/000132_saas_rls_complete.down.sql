DO $$
DECLARE
  tbl TEXT;
  target_tables TEXT[] := ARRAY[
    'cases',
    'assets',
    'playbooks',
    'integrations',
    'suppression_rules',
    'firewall_rules',
    'yara_rules',
    'correlation_rules',
    'canary_tokens',
    'audit_logs'
  ];
BEGIN
  FOREACH tbl IN ARRAY target_tables LOOP
    IF to_regclass(format('public.%I', tbl)) IS NULL THEN
      CONTINUE;
    END IF;
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
    EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', tbl);
  END LOOP;
END
$$;
