CREATE TABLE rpe_notification_receipts (
    tenant_id TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    notification_id INTEGER NOT NULL REFERENCES rpe_notifications(id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, user_id, notification_id)
);

CREATE INDEX rpe_notification_receipts_notification ON rpe_notification_receipts (notification_id);
CREATE INDEX rpe_notification_receipts_user ON rpe_notification_receipts (user_id);
CREATE INDEX rpe_notifications_tenant_latest ON rpe_notifications (tenant_id, created_at DESC NULLS LAST, id DESC);
ALTER TABLE rpe_notifications ALTER COLUMN created_at SET DEFAULT (now() AT TIME ZONE 'UTC');

ALTER TABLE rpe_notification_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE rpe_notification_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY rpe_notification_receipt_scope ON rpe_notification_receipts
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND user_id = NULLIF(current_setting('app.rpe_notification_user_id', true), '')::integer
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND user_id = NULLIF(current_setting('app.rpe_notification_user_id', true), '')::integer
        AND EXISTS (
            SELECT 1 FROM rpe_notifications n
            WHERE n.id = rpe_notification_receipts.notification_id AND n.tenant_id = rpe_notification_receipts.tenant_id
        )
        AND EXISTS (
            SELECT 1 FROM users u
            WHERE u.id = rpe_notification_receipts.user_id AND u.tenant_id::text = rpe_notification_receipts.tenant_id
        )
    );
GRANT SELECT, INSERT ON rpe_notification_receipts TO xcloak_app;
REVOKE UPDATE, DELETE ON rpe_notification_receipts FROM xcloak_app;
