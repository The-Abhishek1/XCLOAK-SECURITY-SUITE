ALTER TABLE rpe_notifications
    ADD COLUMN delivery_attempt_id BIGINT REFERENCES rpe_deliveries(id) ON DELETE SET NULL;
CREATE UNIQUE INDEX rpe_notifications_delivery_attempt ON rpe_notifications (tenant_id, delivery_attempt_id);
