ALTER TABLE api_keys
    ADD COLUMN custom_role_id BIGINT REFERENCES custom_roles(id) ON DELETE SET NULL;

UPDATE api_keys AS k
SET custom_role_id = r.id
FROM custom_roles AS r
WHERE r.tenant_id = k.tenant_id AND r.name = k.role
    AND k.role NOT IN ('admin', 'analyst', 'viewer');

CREATE INDEX idx_api_keys_custom_role ON api_keys(custom_role_id) WHERE custom_role_id IS NOT NULL;
