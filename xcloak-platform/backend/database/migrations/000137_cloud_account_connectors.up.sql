-- Cloud Security: real read-only API connector credentials (encrypted at rest)
-- and per-account push-ingest tokens (SHA-256 hashed at rest).

ALTER TABLE cloud_accounts
    ADD COLUMN IF NOT EXISTS connection_mode VARCHAR(32) NOT NULL DEFAULT 'push',
    ADD COLUMN IF NOT EXISTS credentials_enc TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ingest_token_hash VARCHAR(128) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ingest_token_prefix VARCHAR(32) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS sync_interval_min INTEGER NOT NULL DEFAULT 60;

ALTER TABLE cloud_accounts
    ALTER COLUMN status SET DEFAULT 'pending_ingest';

CREATE INDEX IF NOT EXISTS idx_cloud_accounts_ingest_token_hash
    ON cloud_accounts (ingest_token_hash)
    WHERE ingest_token_hash <> '';
