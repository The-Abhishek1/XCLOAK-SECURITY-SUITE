DROP INDEX IF EXISTS idx_k8s_clusters_ingest_token_hash;
ALTER TABLE k8s_clusters DROP COLUMN IF EXISTS last_error;
ALTER TABLE k8s_clusters DROP COLUMN IF EXISTS ingest_token_prefix;
ALTER TABLE k8s_clusters DROP COLUMN IF EXISTS ingest_token_hash;
ALTER TABLE k8s_clusters DROP COLUMN IF EXISTS credentials_enc;
ALTER TABLE k8s_clusters DROP COLUMN IF EXISTS api_server_url;
ALTER TABLE k8s_clusters DROP COLUMN IF EXISTS connection_mode;
