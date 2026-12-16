DROP INDEX IF EXISTS rpe_notifications_delivery_attempt;
ALTER TABLE rpe_notifications DROP COLUMN IF EXISTS delivery_attempt_id;
