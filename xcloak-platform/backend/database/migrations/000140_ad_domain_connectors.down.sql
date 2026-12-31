DROP INDEX IF EXISTS idx_ad_domains_ingest_token_hash;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS last_error;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS last_sync;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS status;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS ingest_token_prefix;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS ingest_token_hash;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS credentials_enc;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS base_dn;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS ldap_url;
ALTER TABLE ad_domains DROP COLUMN IF EXISTS connection_mode;

