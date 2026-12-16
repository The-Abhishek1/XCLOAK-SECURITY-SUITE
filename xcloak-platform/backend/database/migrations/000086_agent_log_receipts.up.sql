CREATE TABLE public.agent_log_receipts (
    tenant_id bigint NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    agent_id integer NOT NULL REFERENCES public.agents(id) ON DELETE CASCADE,
    receipt_key bytea NOT NULL CHECK (octet_length(receipt_key) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agent_id, receipt_key)
);

CREATE INDEX agent_log_receipts_tenant_retention_idx
    ON public.agent_log_receipts (tenant_id, created_at);

ALTER TABLE public.agent_log_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_log_receipts FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON public.agent_log_receipts
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint);

GRANT SELECT, INSERT, DELETE ON public.agent_log_receipts TO xcloak_app;
