UPDATE mdm_devices SET is_jailbroken = false WHERE is_jailbroken IS NULL;
UPDATE mdm_devices SET developer_mode_on = false WHERE developer_mode_on IS NULL;
ALTER TABLE mdm_devices
    ALTER COLUMN is_jailbroken SET DEFAULT false,
    ALTER COLUMN is_jailbroken SET NOT NULL,
    ALTER COLUMN developer_mode_on SET DEFAULT false,
    ALTER COLUMN developer_mode_on SET NOT NULL;
