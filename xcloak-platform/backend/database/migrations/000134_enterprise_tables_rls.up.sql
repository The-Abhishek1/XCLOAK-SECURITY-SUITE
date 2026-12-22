-- Enforce PostgreSQL Row-Level Security (RLS) across all enterprise
-- tenant-scoped tables for Cloud SaaS deployments running under APP_DB_USER=xcloak_app.
-- Uses defensive table/column/role/policy checks so both fresh installs and
-- upgraded databases succeed cleanly.

DO $$
DECLARE
  tbl TEXT;
  col_type TEXT;
  app_role_exists BOOLEAN;
  target_tables TEXT[] := ARRAY[
    'ace_assets', 'ace_audit', 'ace_notifications', 'ace_relationships', 'ace_reports', 'ace_timeline',
    'ad_attacks', 'ad_computers', 'ad_domain_controllers', 'ad_domains', 'ad_events', 'ad_forests', 'ad_gpo', 'ad_users',
    'aia_actions', 'aia_audit', 'aia_messages', 'aia_prompts', 'aia_recommendations', 'aia_reports', 'aia_sessions',
    'aq_audit', 'aq_comments', 'aq_decisions', 'aq_policies', 'aq_requests',
    'cloud_accounts', 'cloud_assets', 'cloud_drift_events', 'cloud_findings', 'cloud_identities', 'cloud_threats',
    'deception_campaigns', 'deception_decoys', 'deception_honeytokens', 'deception_policies', 'deception_triggers', 'deception_watchlists',
    'de_controls', 'de_correlations', 'de_events', 'de_tamper',
    'dfir_collection_tasks', 'dfir_custody', 'dfir_evidence', 'dfir_investigations', 'dfir_notebook_entries', 'dfir_timeline_events',
    'email_attachments', 'email_campaigns', 'email_messages', 'email_policies', 'email_reported', 'email_urls', 'email_user_risk',
    'exe_audit', 'exe_forecasts', 'exe_integrations', 'exe_notifications', 'exe_reports', 'exe_snapshots',
    'fwe_approvals', 'fwe_audit', 'fwe_blocked', 'fwe_connections', 'fwe_nat', 'fwe_notifications', 'fwe_policies', 'fwe_threats', 'fwe_zones',
    'hunt_notebook', 'hunt_queries', 'hunt_runs', 'ja3_watchlist',
    'k8s_admission_violations', 'k8s_clusters', 'k8s_images', 'k8s_network_policies', 'k8s_nodes', 'k8s_pods', 'k8s_rbac_findings', 'k8s_runtime_alerts',
    'mdme_apps', 'mdme_devices', 'mdme_notifications', 'mdme_policies', 'mdme_remote_actions', 'mdme_reports', 'mdme_timeline',
    'ot_alerts', 'ot_assets', 'ot_baselines', 'ot_firmware', 'ot_incidents', 'ot_traffic', 'ot_vulnerabilities', 'ot_zones',
    'pb_approvals', 'pb_executions', 'pb_playbooks', 'pb_playbook_versions', 'pb_schedules',
    'pi_alerts', 'pi_api_calls', 'pi_injections', 'pi_memory', 'pi_processes',
    'qe_audit', 'qe_evidence', 'qe_items',
    'sc_artifacts', 'sc_build_pipelines', 'sc_dependencies', 'sc_policies', 'sc_repositories', 'sc_sboms', 'sc_secrets', 'sc_vulnerabilities',
    'sme_analyst_perf', 'sme_audit', 'sme_detection_rules', 'sme_notifications', 'sme_playbook_stats', 'sme_reports', 'sme_snapshots',
    'sr_approvals', 'sr_audit', 'sr_executions', 'sr_schedules', 'sr_scripts',
    'stte_agents_config', 'stte_ai_config', 'stte_ai_guardrails', 'stte_audit', 'stte_backup_config', 'stte_backups', 'stte_license', 'stte_org', 'stte_updates',
    'sup_audit', 'sup_rules',
    'threat_hunt_comments', 'threat_hunt_findings', 'threat_hunts',
    'vm_assets', 'vm_exceptions', 'vm_findings', 'vm_patches', 'vm_scans',
    'vq_dependencies', 'vq_exceptions', 'vq_items'
  ];
BEGIN
  SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') INTO app_role_exists;

  FOREACH tbl IN ARRAY target_tables LOOP
    SELECT data_type INTO col_type
    FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = tbl AND column_name = 'tenant_id';

    IF col_type IS NULL THEN
      CONTINUE;
    END IF;

    IF app_role_exists THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %I TO xcloak_app', tbl);
    END IF;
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
