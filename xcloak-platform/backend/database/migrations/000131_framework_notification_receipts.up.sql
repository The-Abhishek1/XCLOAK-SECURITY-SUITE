BEGIN;

CREATE TABLE IF NOT EXISTS fce_notification_receipts (
    tenant_id TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    notification_id INTEGER NOT NULL REFERENCES fce_notifications(id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, user_id, notification_id)
);

CREATE INDEX IF NOT EXISTS fce_notification_receipts_notification ON fce_notification_receipts (notification_id);
CREATE INDEX IF NOT EXISTS fce_notification_receipts_user ON fce_notification_receipts (user_id);
CREATE INDEX IF NOT EXISTS fce_notifications_tenant_history ON fce_notifications (tenant_id, created_at DESC NULLS LAST, id DESC);
ALTER TABLE fce_notifications ALTER COLUMN created_at SET DEFAULT (now() AT TIME ZONE 'UTC');

ALTER TABLE fce_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE fce_notifications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fce_notification_tenant_scope ON fce_notifications;
CREATE POLICY fce_notification_tenant_scope ON fce_notifications
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

ALTER TABLE fce_notification_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE fce_notification_receipts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fce_notification_receipt_scope ON fce_notification_receipts;
CREATE POLICY fce_notification_receipt_scope ON fce_notification_receipts
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND user_id = NULLIF(current_setting('app.fce_notification_user_id', true), '')::integer
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND user_id = NULLIF(current_setting('app.fce_notification_user_id', true), '')::integer
        AND EXISTS (
            SELECT 1 FROM fce_notifications n
            WHERE n.id = fce_notification_receipts.notification_id AND n.tenant_id = fce_notification_receipts.tenant_id
        )
        AND EXISTS (
            SELECT 1 FROM users u
            WHERE u.id = fce_notification_receipts.user_id AND u.tenant_id::text = fce_notification_receipts.tenant_id
        )
    );

-- Preserve the old shared read flag as historical data. New reads only write receipts.
REVOKE UPDATE ON fce_notifications FROM xcloak_app;
GRANT SELECT, INSERT ON fce_notification_receipts TO xcloak_app;
REVOKE UPDATE, DELETE ON fce_notification_receipts FROM xcloak_app;

COMMIT;
