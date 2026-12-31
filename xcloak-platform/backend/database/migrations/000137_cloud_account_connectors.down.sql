DROP INDEX IF EXISTS idx_cloud_accounts_ingest_token_hash;

ALTER TABLE cloud_accounts
    ALTER COLUMN status SET DEFAULT 'connected';

ALTER TABLE cloud_accounts
    DROP COLUMN IF EXISTS sync_interval_min,
    DROP COLUMN IF EXISTS last_error,
    DROP COLUMN IF EXISTS ingest_token_prefix,
    DROP COLUMN IF EXISTS ingest_token_hash,
    DROP COLUMN IF EXISTS credentials_enc,
    DROP COLUMN IF EXISTS connection_mode;
