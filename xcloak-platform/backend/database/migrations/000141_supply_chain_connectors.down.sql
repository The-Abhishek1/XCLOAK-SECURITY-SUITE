DROP INDEX IF EXISTS idx_sc_repositories_ingest_token_hash;
ALTER TABLE sc_build_pipelines DROP COLUMN IF EXISTS untrusted_actions;
ALTER TABLE sc_repositories
    DROP COLUMN IF EXISTS integrity_checked,
    DROP COLUMN IF EXISTS signed_tags_rate,
    DROP COLUMN IF EXISTS signed_commits_rate,
    DROP COLUMN IF EXISTS branch_protected,
    DROP COLUMN IF EXISTS last_error,
    DROP COLUMN IF EXISTS last_sync,
    DROP COLUMN IF EXISTS status,
    DROP COLUMN IF EXISTS ingest_token_prefix,
    DROP COLUMN IF EXISTS ingest_token_hash,
    DROP COLUMN IF EXISTS credentials_enc,
    DROP COLUMN IF EXISTS api_base_url,
    DROP COLUMN IF EXISTS connection_mode;
