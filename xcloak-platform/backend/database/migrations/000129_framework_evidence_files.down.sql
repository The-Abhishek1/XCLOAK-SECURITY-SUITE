-- Retain uploaded bytes, their size constraint, and tenant protection on rollback.
-- Earlier application releases ignore the file column and still scope evidence queries.
DROP INDEX IF EXISTS fce_evidence_control_links;
DROP INDEX IF EXISTS fce_evidence_tenant_recent;
