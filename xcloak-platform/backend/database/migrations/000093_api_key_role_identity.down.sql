-- Preserve rejected keys when rolling back to name-based authorization.
UPDATE api_keys AS k SET revoked_at = now()
WHERE k.role NOT IN ('admin', 'analyst', 'viewer') AND k.revoked_at IS NULL
    AND NOT EXISTS (SELECT 1 FROM custom_roles AS r
        WHERE r.id = k.custom_role_id AND r.tenant_id = k.tenant_id AND r.name = k.role);

ALTER TABLE api_keys DROP COLUMN custom_role_id;
