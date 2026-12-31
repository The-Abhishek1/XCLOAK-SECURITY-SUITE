-- Email Security: real read-only mailbox connectors (M365 Graph, Google Workspace Gmail, IMAP-TLS)
-- and per-gateway push-ingest tokens (SHA-256 hashed at rest), plus string message_ref support
-- on email_attachments and email_urls so RFC-5322 Message-IDs never fail INTEGER inserts.

CREATE TABLE IF NOT EXISTS email_connectors (
    id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    provider VARCHAR(32) NOT NULL,           -- m365 | google_workspace | imap | proofpoint | mimecast | smtp_relay
    connection_mode VARCHAR(16) NOT NULL DEFAULT 'push', -- api | push
    mailbox_or_domain TEXT NOT NULL DEFAULT '',
    status VARCHAR(32) NOT NULL DEFAULT 'pending_ingest',
    credentials_enc TEXT NOT NULL DEFAULT '',
    ingest_token_hash VARCHAR(128) NOT NULL DEFAULT '',
    ingest_token_prefix VARCHAR(32) NOT NULL DEFAULT '',
    messages_synced INTEGER NOT NULL DEFAULT 0,
    threats_found INTEGER NOT NULL DEFAULT 0,
    last_sync TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_email_connectors_tenant ON email_connectors (tenant_id);
CREATE INDEX IF NOT EXISTS idx_email_connectors_token_hash
    ON email_connectors (ingest_token_hash)
    WHERE ingest_token_hash <> '';

ALTER TABLE email_attachments ADD COLUMN IF NOT EXISTS message_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE email_urls ADD COLUMN IF NOT EXISTS message_ref TEXT NOT NULL DEFAULT '';

-- Enforce PostgreSQL Row-Level Security on email_connectors
DO $$
DECLARE
  app_role_exists BOOLEAN;
BEGIN
  SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xcloak_app') INTO app_role_exists;
  IF app_role_exists THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE email_connectors TO xcloak_app';
    EXECUTE 'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO xcloak_app';
  END IF;
  EXECUTE 'ALTER TABLE email_connectors ENABLE ROW LEVEL SECURITY';
  EXECUTE 'ALTER TABLE email_connectors FORCE ROW LEVEL SECURITY';
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'email_connectors' AND policyname = 'tenant_isolation'
  ) THEN
    EXECUTE 'CREATE POLICY tenant_isolation ON email_connectors USING (tenant_id = COALESCE(NULLIF(current_setting(''app.tenant_id'', true), '''')::int, tenant_id)) WITH CHECK (tenant_id = COALESCE(NULLIF(current_setting(''app.tenant_id'', true), '''')::int, tenant_id))';
  END IF;
END $$;
