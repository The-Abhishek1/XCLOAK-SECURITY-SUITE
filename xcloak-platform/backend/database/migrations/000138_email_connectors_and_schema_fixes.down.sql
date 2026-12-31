DROP INDEX IF EXISTS idx_email_connectors_token_hash;
DROP INDEX IF EXISTS idx_email_connectors_tenant;
DROP TABLE IF EXISTS email_connectors;
ALTER TABLE email_attachments DROP COLUMN IF EXISTS message_ref;
ALTER TABLE email_urls DROP COLUMN IF EXISTS message_ref;
