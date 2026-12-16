ALTER TABLE mdm_devices
    ALTER COLUMN is_jailbroken DROP NOT NULL,
    ALTER COLUMN is_jailbroken DROP DEFAULT,
    ALTER COLUMN developer_mode_on DROP NOT NULL,
    ALTER COLUMN developer_mode_on DROP DEFAULT;

-- Older builds returned false when a signal could not be collected.
UPDATE mdm_devices
SET is_jailbroken = CASE WHEN is_jailbroken THEN true END,
    developer_mode_on = CASE WHEN developer_mode_on THEN true END
WHERE platform = 'android';
