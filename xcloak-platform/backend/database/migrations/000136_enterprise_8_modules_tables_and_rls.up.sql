-- Create all enterprise tables for Cloud, Email, Containers/K8s, AD, Supply Chain, OT/ICS, Process Injection, and Defense Evasion + tenant RLS

CREATE TABLE IF NOT EXISTS cloud_accounts (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		provider TEXT NOT NULL,
		account_id TEXT,
		region TEXT DEFAULT 'us-east-1',
		status TEXT DEFAULT 'connected',
		asset_count INTEGER DEFAULT 0,
		finding_count INTEGER DEFAULT 0,
		risk_score INTEGER DEFAULT 0,
		last_scan TIMESTAMPTZ,
		created_at TIMESTAMPTZ DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS cloud_assets (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		account_id INTEGER REFERENCES cloud_accounts(id) ON DELETE SET NULL,
		name TEXT NOT NULL,
		resource_type TEXT NOT NULL,
		provider TEXT NOT NULL,
		region TEXT,
		owner TEXT,
		tags TEXT,
		risk_score INTEGER DEFAULT 0,
		internet_exposed BOOLEAN DEFAULT false,
		status TEXT DEFAULT 'active',
		last_activity TIMESTAMPTZ,
		created_at TIMESTAMPTZ DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS cloud_findings (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		asset_id INTEGER,
		category TEXT NOT NULL,
		title TEXT NOT NULL,
		description TEXT,
		severity TEXT DEFAULT 'medium',
		provider TEXT,
		region TEXT,
		resource_type TEXT,
		resource_id TEXT,
		remediation TEXT,
		status TEXT DEFAULT 'open',
		framework TEXT,
		control_id TEXT,
		created_at TIMESTAMPTZ DEFAULT NOW(),
		resolved_at TIMESTAMPTZ
	);

CREATE TABLE IF NOT EXISTS cloud_threats (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		threat_type TEXT NOT NULL,
		provider TEXT,
		region TEXT,
		source_ip TEXT,
		source_user TEXT,
		resource_id TEXT,
		resource_type TEXT,
		severity TEXT DEFAULT 'high',
		details JSONB DEFAULT '{}',
		status TEXT DEFAULT 'open',
		mitre_technique TEXT,
		created_at TIMESTAMPTZ DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS cloud_drift_events (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		resource_id TEXT,
		resource_type TEXT,
		change_type TEXT NOT NULL,
		previous_state TEXT,
		new_state TEXT,
		changed_by TEXT,
		provider TEXT,
		region TEXT,
		severity TEXT DEFAULT 'medium',
		acknowledged BOOLEAN DEFAULT false,
		created_at TIMESTAMPTZ DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS cloud_identities (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		identity_type TEXT NOT NULL,
		provider TEXT NOT NULL,
		account_id TEXT,
		permissions TEXT,
		last_used TIMESTAMPTZ,
		is_dormant BOOLEAN DEFAULT false,
		mfa_enabled BOOLEAN DEFAULT false,
		access_key_age_days INTEGER DEFAULT 0,
		risk_level TEXT DEFAULT 'low',
		created_at TIMESTAMPTZ DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS email_messages (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			message_id TEXT DEFAULT '', sender TEXT DEFAULT '', recipient TEXT DEFAULT '',
			subject TEXT DEFAULT '', timestamp TIMESTAMPTZ DEFAULT NOW(),
			status TEXT DEFAULT 'delivered', has_attachment BOOLEAN DEFAULT false,
			attachment_count INTEGER DEFAULT 0, url_count INTEGER DEFAULT 0,
			threat_score INTEGER DEFAULT 0, delivery_status TEXT DEFAULT 'delivered',
			threat_type TEXT DEFAULT '', direction TEXT DEFAULT 'inbound',
			size_bytes INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW(),
			spf_result TEXT DEFAULT 'none', dkim_result TEXT DEFAULT 'none',
			dmarc_result TEXT DEFAULT 'none', dmarc_policy TEXT DEFAULT 'none'
		);

CREATE TABLE IF NOT EXISTS email_attachments (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			message_id INTEGER DEFAULT 0, filename TEXT DEFAULT '',
			file_type TEXT DEFAULT '', file_size INTEGER DEFAULT 0,
			sha256 TEXT DEFAULT '', md5 TEXT DEFAULT '',
			verdict TEXT DEFAULT 'clean', has_macros BOOLEAN DEFAULT false,
			has_embedded BOOLEAN DEFAULT false, has_signature BOOLEAN DEFAULT false,
			sandbox_result TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS email_urls (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			message_id INTEGER DEFAULT 0, url TEXT DEFAULT '',
			domain TEXT DEFAULT '', reputation TEXT DEFAULT 'neutral',
			redirect_count INTEGER DEFAULT 0, is_shortened BOOLEAN DEFAULT false,
			is_newly_registered BOOLEAN DEFAULT false, has_login_form BOOLEAN DEFAULT false,
			is_typosquatting BOOLEAN DEFAULT false, verdict TEXT DEFAULT 'clean',
			click_count INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS email_campaigns (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', campaign_type TEXT DEFAULT 'phishing',
			threat_actor TEXT DEFAULT '', email_count INTEGER DEFAULT 0,
			victim_count INTEGER DEFAULT 0, first_seen TIMESTAMPTZ DEFAULT NOW(),
			last_seen TIMESTAMPTZ DEFAULT NOW(), status TEXT DEFAULT 'active',
			common_subject TEXT DEFAULT '', common_sender TEXT DEFAULT '',
			common_domain TEXT DEFAULT '', malware_family TEXT DEFAULT '',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS email_user_risk (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			email TEXT DEFAULT '', display_name TEXT DEFAULT '',
			department TEXT DEFAULT '', click_count INTEGER DEFAULT 0,
			phishing_failures INTEGER DEFAULT 0, is_repeated_victim BOOLEAN DEFAULT false,
			training_status TEXT DEFAULT 'pending', risk_score INTEGER DEFAULT 0,
			last_click_at TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS email_reported (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			reporter_email TEXT DEFAULT '', message_id TEXT DEFAULT '',
			subject TEXT DEFAULT '', original_sender TEXT DEFAULT '',
			reported_at TIMESTAMPTZ DEFAULT NOW(), triage_status TEXT DEFAULT 'pending',
			analyst_notes TEXT DEFAULT '', campaign_id INTEGER DEFAULT 0,
			auto_verdict TEXT DEFAULT ''
		);

CREATE TABLE IF NOT EXISTS email_policies (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', policy_type TEXT DEFAULT 'attachment',
			action TEXT DEFAULT 'quarantine', criteria TEXT DEFAULT '',
			enabled BOOLEAN DEFAULT true, priority INTEGER DEFAULT 100,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS k8s_clusters (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', provider TEXT DEFAULT 'kubernetes',
			k8s_version TEXT DEFAULT '', node_count INTEGER DEFAULT 0,
			status TEXT DEFAULT 'healthy', region TEXT DEFAULT '',
			risk_score INTEGER DEFAULT 0, compliance_score INTEGER DEFAULT 0,
			last_scan TIMESTAMPTZ DEFAULT NOW(), created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS k8s_nodes (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			cluster_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			os TEXT DEFAULT '', kernel TEXT DEFAULT '',
			cpu_cores INTEGER DEFAULT 0, memory_gb INTEGER DEFAULT 0,
			pod_count INTEGER DEFAULT 0, runtime TEXT DEFAULT 'containerd',
			risk_score INTEGER DEFAULT 0, vuln_count INTEGER DEFAULT 0,
			status TEXT DEFAULT 'ready', last_heartbeat TIMESTAMPTZ DEFAULT NOW(),
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS k8s_pods (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			cluster_id INTEGER DEFAULT 0, namespace TEXT DEFAULT '',
			name TEXT DEFAULT '', image TEXT DEFAULT '',
			status TEXT DEFAULT 'running', is_privileged BOOLEAN DEFAULT false,
			host_network BOOLEAN DEFAULT false, host_pid BOOLEAN DEFAULT false,
			host_ipc BOOLEAN DEFAULT false, run_as_root BOOLEAN DEFAULT false,
			read_only_fs BOOLEAN DEFAULT true, has_resource_limits BOOLEAN DEFAULT true,
			capabilities TEXT DEFAULT '', volumes TEXT DEFAULT '',
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS k8s_images (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			image TEXT DEFAULT '', registry TEXT DEFAULT '',
			tag TEXT DEFAULT '', base_image TEXT DEFAULT '',
			os TEXT DEFAULT '', size_mb INTEGER DEFAULT 0,
			cve_critical INTEGER DEFAULT 0, cve_high INTEGER DEFAULT 0,
			cve_medium INTEGER DEFAULT 0, cve_low INTEGER DEFAULT 0,
			has_secrets BOOLEAN DEFAULT false, malware_found BOOLEAN DEFAULT false,
			signature_valid BOOLEAN DEFAULT false, sbom_available BOOLEAN DEFAULT false,
			age_days INTEGER DEFAULT 0, risk_score INTEGER DEFAULT 0,
			last_scanned TIMESTAMPTZ DEFAULT NOW(), created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS k8s_runtime_alerts (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			cluster_id INTEGER DEFAULT 0, namespace TEXT DEFAULT '',
			pod_name TEXT DEFAULT '', container_name TEXT DEFAULT '',
			alert_type TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
			description TEXT DEFAULT '', process TEXT DEFAULT '',
			command TEXT DEFAULT '', source_ip TEXT DEFAULT '',
			mitre_technique TEXT DEFAULT '', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS k8s_rbac_findings (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			cluster_id INTEGER DEFAULT 0, kind TEXT DEFAULT '',
			name TEXT DEFAULT '', namespace TEXT DEFAULT '',
			subject TEXT DEFAULT '', permissions TEXT DEFAULT '',
			finding_type TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
			description TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS k8s_network_policies (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			cluster_id INTEGER DEFAULT 0, namespace TEXT DEFAULT '',
			name TEXT DEFAULT '', policy_type TEXT DEFAULT 'ingress',
			direction TEXT DEFAULT 'ingress', status TEXT DEFAULT 'active',
			pod_selector TEXT DEFAULT '', peer TEXT DEFAULT '',
			port TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS k8s_admission_violations (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			cluster_id INTEGER DEFAULT 0, namespace TEXT DEFAULT '',
			workload TEXT DEFAULT '', kind TEXT DEFAULT '',
			violation_type TEXT DEFAULT '', severity TEXT DEFAULT 'high',
			description TEXT DEFAULT '', action TEXT DEFAULT 'denied',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ad_forests (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', functional_level TEXT DEFAULT '',
			domain_count INTEGER DEFAULT 0, dc_count INTEGER DEFAULT 0,
			trust_count INTEGER DEFAULT 0, risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ad_domains (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			forest_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			netbios TEXT DEFAULT '', functional_level TEXT DEFAULT '',
			dc_count INTEGER DEFAULT 0, user_count INTEGER DEFAULT 0,
			group_count INTEGER DEFAULT 0, computer_count INTEGER DEFAULT 0,
			gpo_count INTEGER DEFAULT 0, trust_count INTEGER DEFAULT 0,
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ad_domain_controllers (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			domain_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			ip TEXT DEFAULT '', os TEXT DEFAULT '',
			roles TEXT DEFAULT '', is_global_catalog BOOLEAN DEFAULT false,
			is_rodc BOOLEAN DEFAULT false, site TEXT DEFAULT '',
			risk_score INTEGER DEFAULT 0, last_seen TIMESTAMPTZ DEFAULT NOW(),
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ad_users (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			domain_id INTEGER DEFAULT 0, sam_account TEXT DEFAULT '',
			display_name TEXT DEFAULT '', email TEXT DEFAULT '',
			department TEXT DEFAULT '', groups TEXT DEFAULT '',
			is_admin BOOLEAN DEFAULT false, is_service_account BOOLEAN DEFAULT false,
			is_enabled BOOLEAN DEFAULT true, password_never_expires BOOLEAN DEFAULT false,
			last_logon TIMESTAMPTZ DEFAULT NOW(),
			last_password_change TIMESTAMPTZ DEFAULT NOW(),
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ad_computers (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			domain_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			os TEXT DEFAULT '', last_logon TIMESTAMPTZ DEFAULT NOW(),
			is_enabled BOOLEAN DEFAULT true, is_stale BOOLEAN DEFAULT false,
			has_unconstrained_delegation BOOLEAN DEFAULT false,
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ad_gpo (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			domain_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			status TEXT DEFAULT 'enabled', linked_ous TEXT DEFAULT '',
			last_modified TIMESTAMPTZ DEFAULT NOW(), created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ad_events (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			event_type TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
			source_user TEXT DEFAULT '', source_computer TEXT DEFAULT '',
			source_ip TEXT DEFAULT '', target TEXT DEFAULT '',
			auth_type TEXT DEFAULT '', description TEXT DEFAULT '',
			event_id INTEGER DEFAULT 0, status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ad_attacks (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			attack_type TEXT DEFAULT '', severity TEXT DEFAULT 'high',
			source_user TEXT DEFAULT '', source_computer TEXT DEFAULT '',
			source_ip TEXT DEFAULT '', target TEXT DEFAULT '',
			technique TEXT DEFAULT '', description TEXT DEFAULT '',
			mitre_technique TEXT DEFAULT '', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS sc_repositories (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', owner TEXT DEFAULT '',
			platform TEXT DEFAULT 'github', language TEXT DEFAULT '',
			default_branch TEXT DEFAULT 'main', last_commit TIMESTAMPTZ DEFAULT NOW(),
			contributor_count INTEGER DEFAULT 0, is_private BOOLEAN DEFAULT true,
			dep_count INTEGER DEFAULT 0, risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS sc_dependencies (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			repo_id INTEGER DEFAULT 0, package_name TEXT DEFAULT '',
			version TEXT DEFAULT '', latest_version TEXT DEFAULT '',
			ecosystem TEXT DEFAULT 'npm', license TEXT DEFAULT '',
			cve_count INTEGER DEFAULT 0, is_direct BOOLEAN DEFAULT true,
			is_outdated BOOLEAN DEFAULT false, risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS sc_vulnerabilities (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			dep_id INTEGER DEFAULT 0, cve_id TEXT DEFAULT '',
			cvss NUMERIC(4,1) DEFAULT 0, epss NUMERIC(6,4) DEFAULT 0,
			is_kev BOOLEAN DEFAULT false, fix_version TEXT DEFAULT '',
			has_exploit BOOLEAN DEFAULT false, severity TEXT DEFAULT 'medium',
			description TEXT DEFAULT '', affected_projects TEXT DEFAULT '',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS sc_sboms (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			repo_id INTEGER DEFAULT 0, artifact_name TEXT DEFAULT '',
			format TEXT DEFAULT 'cyclonedx', component_count INTEGER DEFAULT 0,
			license_count INTEGER DEFAULT 0, supplier_count INTEGER DEFAULT 0,
			has_vulnerabilities BOOLEAN DEFAULT false,
			generated_at TIMESTAMPTZ DEFAULT NOW(), created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS sc_build_pipelines (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			repo_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			platform TEXT DEFAULT 'github_actions', status TEXT DEFAULT 'passing',
			last_run TIMESTAMPTZ DEFAULT NOW(), has_secrets BOOLEAN DEFAULT false,
			has_untrusted_actions BOOLEAN DEFAULT false,
			has_pinned_versions BOOLEAN DEFAULT true, risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS sc_artifacts (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			pipeline_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			artifact_type TEXT DEFAULT 'container', version TEXT DEFAULT '',
			is_signed BOOLEAN DEFAULT false, has_sbom BOOLEAN DEFAULT false,
			artifact_hash TEXT DEFAULT '', provenance_available BOOLEAN DEFAULT false,
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS sc_secrets (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			repo_id INTEGER DEFAULT 0, secret_type TEXT DEFAULT '',
			file_path TEXT DEFAULT '', commit_hash TEXT DEFAULT '',
			severity TEXT DEFAULT 'high', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS sc_policies (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', rule_type TEXT DEFAULT '',
			action TEXT DEFAULT 'block', is_enabled BOOLEAN DEFAULT true,
			description TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ot_assets (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', asset_type TEXT DEFAULT 'plc',
			vendor TEXT DEFAULT '', model TEXT DEFAULT '',
			firmware TEXT DEFAULT '', ip TEXT DEFAULT '',
			mac TEXT DEFAULT '', zone TEXT DEFAULT '',
			site TEXT DEFAULT '', purdue_level INTEGER DEFAULT 2,
			criticality TEXT DEFAULT 'medium', risk_score INTEGER DEFAULT 0,
			is_online BOOLEAN DEFAULT true, uptime_hours INTEGER DEFAULT 0,
			last_seen TIMESTAMPTZ DEFAULT NOW(), created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ot_traffic (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			src_ip TEXT DEFAULT '', dst_ip TEXT DEFAULT '',
			protocol TEXT DEFAULT '', function_code TEXT DEFAULT '',
			operation TEXT DEFAULT '', register_addr TEXT DEFAULT '',
			value TEXT DEFAULT '', is_authorized BOOLEAN DEFAULT true,
			severity TEXT DEFAULT 'info', created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ot_alerts (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			asset_id INTEGER DEFAULT 0, alert_type TEXT DEFAULT '',
			title TEXT DEFAULT '', description TEXT DEFAULT '',
			severity TEXT DEFAULT 'medium', protocol TEXT DEFAULT '',
			src_ip TEXT DEFAULT '', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ot_vulnerabilities (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			asset_id INTEGER DEFAULT 0, cve_id TEXT DEFAULT '',
			cvss NUMERIC(4,1) DEFAULT 0, severity TEXT DEFAULT 'medium',
			title TEXT DEFAULT '', vendor_advisory TEXT DEFAULT '',
			patch_available BOOLEAN DEFAULT false, requires_maintenance_window BOOLEAN DEFAULT true,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ot_zones (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', purdue_level INTEGER DEFAULT 2,
			asset_count INTEGER DEFAULT 0, allowed_protocols TEXT DEFAULT '',
			firewall_policy TEXT DEFAULT '', risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ot_baselines (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			baseline_type TEXT DEFAULT '', description TEXT DEFAULT '',
			learned_at TIMESTAMPTZ DEFAULT NOW(), is_active BOOLEAN DEFAULT true,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ot_incidents (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			title TEXT DEFAULT '', description TEXT DEFAULT '',
			severity TEXT DEFAULT 'medium', status TEXT DEFAULT 'open',
			affected_assets TEXT DEFAULT '', response_mode TEXT DEFAULT 'alert_only',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ot_firmware (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			asset_id INTEGER DEFAULT 0, firmware_version TEXT DEFAULT '',
			previous_version TEXT DEFAULT '', changed_at TIMESTAMPTZ DEFAULT NOW(),
			changed_by TEXT DEFAULT '', is_authorized BOOLEAN DEFAULT false,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS pi_processes (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			agent_id TEXT DEFAULT '', hostname TEXT DEFAULT '',
			name TEXT DEFAULT '', pid INTEGER DEFAULT 0,
			ppid INTEGER DEFAULT 0, username TEXT DEFAULT '',
			cmdline TEXT DEFAULT '', path TEXT DEFAULT '',
			signature TEXT DEFAULT '', sha256 TEXT DEFAULT '',
			integrity_level TEXT DEFAULT '', start_time TIMESTAMPTZ DEFAULT NOW(),
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS pi_injections (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			src_pid INTEGER DEFAULT 0, src_name TEXT DEFAULT '',
			dst_pid INTEGER DEFAULT 0, dst_name TEXT DEFAULT '',
			technique TEXT DEFAULT '', api_call TEXT DEFAULT '',
			hostname TEXT DEFAULT '', sha256 TEXT DEFAULT '',
			severity TEXT DEFAULT 'high', status TEXT DEFAULT 'open',
			mitre_technique TEXT DEFAULT 'T1055', created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS pi_memory (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			pid INTEGER DEFAULT 0, process_name TEXT DEFAULT '',
			hostname TEXT DEFAULT '', region_type TEXT DEFAULT '',
			base_addr TEXT DEFAULT '', size_bytes BIGINT DEFAULT 0,
			protection TEXT DEFAULT 'RWX', is_executable BOOLEAN DEFAULT false,
			is_suspicious BOOLEAN DEFAULT false, entropy NUMERIC(5,2) DEFAULT 0,
			contains_shellcode BOOLEAN DEFAULT false, is_backed BOOLEAN DEFAULT true,
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS pi_api_calls (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			pid INTEGER DEFAULT 0, process_name TEXT DEFAULT '',
			target_pid INTEGER DEFAULT 0, api_name TEXT DEFAULT '',
			parameters TEXT DEFAULT '', hostname TEXT DEFAULT '',
			is_suspicious BOOLEAN DEFAULT false, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS pi_alerts (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			injection_id INTEGER DEFAULT 0, title TEXT DEFAULT '',
			description TEXT DEFAULT '', technique TEXT DEFAULT '',
			severity TEXT DEFAULT 'high', mitre_technique TEXT DEFAULT '',
			hostname TEXT DEFAULT '', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS de_events (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			hostname TEXT DEFAULT '', category TEXT DEFAULT '',
			technique TEXT DEFAULT '', mitre_id TEXT DEFAULT '',
			severity TEXT DEFAULT 'high', status TEXT DEFAULT 'open',
			description TEXT DEFAULT '', process_name TEXT DEFAULT '',
			cmdline TEXT DEFAULT '', user_name TEXT DEFAULT '',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS de_controls (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			hostname TEXT DEFAULT '', control_name TEXT DEFAULT '',
			control_type TEXT DEFAULT '', status TEXT DEFAULT 'active',
			last_check TIMESTAMPTZ DEFAULT NOW(), version TEXT DEFAULT '',
			tampered BOOLEAN DEFAULT false, created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS de_tamper (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			hostname TEXT DEFAULT '', target TEXT DEFAULT '',
			action TEXT DEFAULT '', actor_pid INTEGER DEFAULT 0,
			actor_name TEXT DEFAULT '', severity TEXT DEFAULT 'critical',
			mitre_id TEXT DEFAULT 'T1562', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS de_correlations (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			incident_id TEXT DEFAULT '', title TEXT DEFAULT '',
			techniques TEXT DEFAULT '', event_ids TEXT DEFAULT '',
			severity TEXT DEFAULT 'critical', status TEXT DEFAULT 'open',
			hostname TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS pi_modules (
	id SERIAL PRIMARY KEY,
	tenant_id INT NOT NULL DEFAULT 1,
	agent_id INT DEFAULT 0,
	hostname VARCHAR(255) DEFAULT '',
	pid INT DEFAULT 0,
	process_name VARCHAR(255) DEFAULT '',
	module_name VARCHAR(255) NOT NULL,
	module_path TEXT DEFAULT '',
	base_address VARCHAR(64) DEFAULT '',
	is_signed BOOLEAN DEFAULT TRUE,
	is_suspicious BOOLEAN DEFAULT FALSE,
	sha256 VARCHAR(128) DEFAULT '',
	created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS pi_handles (
	id SERIAL PRIMARY KEY,
	tenant_id INT NOT NULL DEFAULT 1,
	agent_id INT DEFAULT 0,
	hostname VARCHAR(255) DEFAULT '',
	source_pid INT DEFAULT 0,
	source_process VARCHAR(255) DEFAULT '',
	target_pid INT DEFAULT 0,
	target_process VARCHAR(255) DEFAULT '',
	handle_type VARCHAR(64) DEFAULT 'Process',
	access_mask VARCHAR(64) DEFAULT '',
	is_suspicious BOOLEAN DEFAULT FALSE,
	created_at TIMESTAMP DEFAULT NOW()
);

-- Extra columns for real build provenance and artifact quarantine
ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS builder VARCHAR(128) DEFAULT '';
ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS source_commit VARCHAR(128) DEFAULT '';
ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS slsa_level INT DEFAULT 0;
ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS attestation TEXT DEFAULT '';
ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS quarantined BOOLEAN DEFAULT FALSE;
ALTER TABLE k8s_images ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN DEFAULT FALSE;
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ou_count INT DEFAULT 0;
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS site_count INT DEFAULT 0;
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS trust_count INT DEFAULT 0;
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS group_count INT DEFAULT 0;

-- Enforce PostgreSQL Row-Level Security (RLS) across all 56 tables for tenant isolation
DO $$
DECLARE
  tbl TEXT;
  app_role_exists BOOLEAN;
  target_tables TEXT[] := ARRAY[
    'cloud_accounts',
    'cloud_assets',
    'cloud_findings',
    'cloud_threats',
    'cloud_drift_events',
    'cloud_identities',
    'email_messages',
    'email_attachments',
    'email_urls',
    'email_campaigns',
    'email_user_risk',
    'email_reported',
    'email_policies',
    'k8s_clusters',
    'k8s_nodes',
    'k8s_pods',
    'k8s_images',
    'k8s_runtime_alerts',
    'k8s_rbac_findings',
    'k8s_network_policies',
    'k8s_admission_violations',
    'ad_forests',
    'ad_domains',
    'ad_domain_controllers',
    'ad_users',
    'ad_computers',
    'ad_gpo',
    'ad_events',
    'ad_attacks',
    'sc_repositories',
    'sc_dependencies',
    'sc_vulnerabilities',
    'sc_sboms',
    'sc_build_pipelines',
    'sc_artifacts',
    'sc_secrets',
    'sc_policies',
    'ot_assets',
    'ot_traffic',
    'ot_alerts',
    'ot_vulnerabilities',
    'ot_zones',
    'ot_baselines',
    'ot_incidents',
    'ot_firmware',
    'pi_processes',
    'pi_injections',
    'pi_memory',
    'pi_api_calls',
    'pi_alerts',
    'de_events',
    'de_controls',
    'de_tamper',
    'de_correlations',
    'pi_modules',
    'pi_handles'
  ];
BEGIN
  SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') INTO app_role_exists;

  FOREACH tbl IN ARRAY target_tables LOOP
    IF app_role_exists THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %I TO xcloak_app', tbl);
    END IF;
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);

    IF NOT EXISTS (
      SELECT 1 FROM pg_policies
      WHERE schemaname = 'public' AND tablename = tbl AND policyname = 'tenant_isolation'
    ) THEN
      EXECUTE format(
        'CREATE POLICY tenant_isolation ON %I USING (tenant_id = COALESCE(NULLIF(current_setting(''app.tenant_id'', true), '''')::int, tenant_id)) WITH CHECK (tenant_id = COALESCE(NULLIF(current_setting(''app.tenant_id'', true), '''')::int, tenant_id))',
        tbl
      );
    END IF;
  END LOOP;

  IF app_role_exists THEN
    EXECUTE 'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO xcloak_app';
  END IF;
END $$;
