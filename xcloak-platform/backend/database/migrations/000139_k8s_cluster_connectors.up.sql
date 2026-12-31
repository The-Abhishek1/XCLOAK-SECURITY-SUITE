-- Migration 000139: Extend k8s_clusters with read-only K8s API connector & push-ingest token columns
ALTER TABLE k8s_clusters ADD COLUMN IF NOT EXISTS connection_mode TEXT NOT NULL DEFAULT 'push';
ALTER TABLE k8s_clusters ADD COLUMN IF NOT EXISTS api_server_url TEXT NOT NULL DEFAULT '';
ALTER TABLE k8s_clusters ADD COLUMN IF NOT EXISTS credentials_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE k8s_clusters ADD COLUMN IF NOT EXISTS ingest_token_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE k8s_clusters ADD COLUMN IF NOT EXISTS ingest_token_prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE k8s_clusters ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_k8s_clusters_ingest_token_hash
    ON k8s_clusters (ingest_token_hash)
    WHERE ingest_token_hash <> '';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON k8s_clusters TO xcloak_app;
        GRANT USAGE, SELECT ON SEQUENCE k8s_clusters_id_seq TO xcloak_app;
    END IF;
END $$;
