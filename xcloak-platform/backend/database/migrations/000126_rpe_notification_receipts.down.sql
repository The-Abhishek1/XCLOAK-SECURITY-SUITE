ALTER TABLE rpe_notifications ALTER COLUMN created_at SET DEFAULT now();
DROP INDEX IF EXISTS rpe_notifications_tenant_latest;
DROP TABLE IF EXISTS rpe_notification_receipts;
