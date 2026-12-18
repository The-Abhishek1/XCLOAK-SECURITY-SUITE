-- Expand PostgreSQL Row-Level Security (RLS) coverage across core tenant-scoped
-- operational tables for shared Cloud SaaS deployments running under APP_DB_USER=xcloak_app.
-- Uses defensive table/column/policy checks so upgrades succeed cleanly across all versions.

DO $$
DECLARE
  tbl TEXT;
  col_type TEXT;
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
    SELECT data_type INTO col_type
    FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = tbl AND column_name = 'tenant_id';

    IF col_type IS NULL THEN
      CONTINUE;
    END IF;

    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %I TO xcloak_app', tbl);
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);

    IF NOT EXISTS (
      SELECT 1 FROM pg_policies
      WHERE schemaname = 'public' AND tablename = tbl AND policyname = 'tenant_isolation'
    ) THEN
      IF col_type IN ('integer', 'bigint', 'smallint') THEN
        EXECUTE format(
          'CREATE POLICY tenant_isolation ON %I FOR ALL USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', TRUE), '''')::INTEGER) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', TRUE), '''')::INTEGER)',
          tbl
        );
      ELSE
        EXECUTE format(
          'CREATE POLICY tenant_isolation ON %I FOR ALL USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', TRUE), '''')) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', TRUE), ''''))',
          tbl
        );
      END IF;
    END IF;
  END LOOP;
END
$$;
