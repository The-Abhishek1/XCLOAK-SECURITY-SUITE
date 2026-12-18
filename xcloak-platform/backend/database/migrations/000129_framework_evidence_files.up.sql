BEGIN;

ALTER TABLE fce_evidence ADD COLUMN IF NOT EXISTS file_content BYTEA;
ALTER TABLE fce_evidence DROP CONSTRAINT IF EXISTS fce_evidence_file_size;
ALTER TABLE fce_evidence ADD CONSTRAINT fce_evidence_file_size CHECK (
    file_content IS NULL OR (
        octet_length(file_content) BETWEEN 1 AND 8388608
        AND file_size_bytes IS NOT NULL
        AND file_size_bytes = octet_length(file_content)
        AND file_name IS NOT NULL
        AND file_hash IS NOT NULL
    )
);

CREATE INDEX IF NOT EXISTS fce_evidence_tenant_recent ON fce_evidence (tenant_id, id DESC);
CREATE INDEX IF NOT EXISTS fce_evidence_control_links ON fce_evidence (tenant_id, framework_id, control_id);

ALTER TABLE fce_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE fce_evidence FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fce_evidence_tenant_scope ON fce_evidence;
CREATE POLICY fce_evidence_tenant_scope ON fce_evidence
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

COMMIT;
