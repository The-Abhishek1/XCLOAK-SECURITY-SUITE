CREATE INDEX mdm_device_apps_snapshot_lookup
    ON mdm_device_apps (device_id, tenant_id, captured_at DESC);
