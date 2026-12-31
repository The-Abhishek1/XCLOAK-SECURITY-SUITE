-- Migration 000140: Extend ad_domains with read-only LDAP/LDAPS connector & push-ingest token columns
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ou_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS site_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS connection_mode TEXT NOT NULL DEFAULT 'push';
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ldap_url TEXT NOT NULL DEFAULT '';
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS base_dn TEXT NOT NULL DEFAULT '';
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS credentials_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ingest_token_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ingest_token_prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending_ingest';
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS last_sync TIMESTAMPTZ;
ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_ad_domains_ingest_token_hash
    ON ad_domains (ingest_token_hash)
    WHERE ingest_token_hash <> '';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON ad_forests, ad_domains, ad_domain_controllers, ad_users, ad_computers, ad_gpo, ad_events, ad_attacks TO xcloak_app;
        GRANT USAGE, SELECT ON SEQUENCE ad_forests_id_seq, ad_domains_id_seq, ad_domain_controllers_id_seq, ad_users_id_seq, ad_computers_id_seq, ad_gpo_id_seq, ad_events_id_seq, ad_attacks_id_seq TO xcloak_app;
    END IF;
END $$;

