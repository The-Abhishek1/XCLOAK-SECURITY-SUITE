-- Record the method at claim time. The schedule can be edited or deleted
-- before the worker reconciles an interrupted attempt.
ALTER TABLE rpe_deliveries ADD COLUMN delivery_method TEXT;
