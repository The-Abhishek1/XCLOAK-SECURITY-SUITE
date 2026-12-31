-- Migration 000141: Extend sc_repositories and sc_build_pipelines with GitHub/GitLab API connector,
-- push-ingest token, real code integrity metrics, and CI/CD plugin tracking.
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS connection_mode TEXT NOT NULL DEFAULT 'push';
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS api_base_url TEXT NOT NULL DEFAULT '';
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS credentials_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS ingest_token_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS ingest_token_prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending_ingest';
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS last_sync TIMESTAMPTZ;
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS branch_protected BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS signed_commits_rate INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS signed_tags_rate INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS integrity_checked BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE sc_build_pipelines ADD COLUMN IF NOT EXISTS untrusted_actions TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_sc_repositories_ingest_token_hash
    ON sc_repositories (ingest_token_hash)
    WHERE ingest_token_hash <> '';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON sc_repositories, sc_dependencies, sc_vulnerabilities, sc_sboms, sc_build_pipelines, sc_artifacts, sc_secrets, sc_policies TO xcloak_app;
        GRANT USAGE, SELECT ON SEQUENCE sc_repositories_id_seq, sc_dependencies_id_seq, sc_vulnerabilities_id_seq, sc_sboms_id_seq, sc_build_pipelines_id_seq, sc_artifacts_id_seq, sc_secrets_id_seq, sc_policies_id_seq TO xcloak_app;
    END IF;
END $$;
