BEGIN;

-- The previous application uses the shared read flag inside tenant transactions.
GRANT UPDATE ON fce_notifications TO xcloak_app;
ALTER TABLE fce_notifications ALTER COLUMN created_at SET DEFAULT now();
DROP INDEX IF EXISTS fce_notifications_tenant_history;

-- Keep per-user receipts and their policies for the next upgrade.
COMMIT;
