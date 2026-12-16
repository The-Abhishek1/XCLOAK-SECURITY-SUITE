-- Existing endpoints keep their credentials. The server stores only their
-- SHA-256 digests and stops accepting credentials for synthetic endpoints.
DO $migration$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'agents' AND column_name = 'token'
    ) THEN
        ALTER TABLE public.agents RENAME COLUMN token TO token_digest;
        ALTER TABLE public.agents ALTER COLUMN token_digest DROP DEFAULT;
        ALTER TABLE public.agents ALTER COLUMN token_digest DROP NOT NULL;
        ALTER TABLE public.agents ALTER COLUMN token_digest TYPE bytea
            USING CASE
                WHEN token_digest = '' OR machine_id LIKE 'logsource-%'
                     OR (tenant_id = 9999 AND token_digest = 'demo-tok-' || machine_id) THEN NULL
                ELSE pg_catalog.sha256(pg_catalog.convert_to(token_digest, 'UTF8'))
            END;
        ALTER TABLE public.agents ADD CONSTRAINT agent_token_digest_is_sha256
            CHECK (octet_length(token_digest) = 32);
        ALTER INDEX public.idx_agent_token RENAME TO idx_agent_token_digest;
    END IF;
END
$migration$;

DROP FUNCTION IF EXISTS public.auth_find_agent_by_token(text);

CREATE OR REPLACE FUNCTION public.auth_find_agent_by_digest(credential_digest bytea)
RETURNS TABLE (
    id integer, machine_id text, hostname text, os text, ip_address text,
    status text, last_seen timestamp, created_at timestamp, tenant_id bigint
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT a.id, a.machine_id, COALESCE(a.hostname, '')::text,
           COALESCE(a.os, '')::text, COALESCE(a.ip_address, '')::text,
           COALESCE(a.status, '')::text, COALESCE(a.last_seen, a.created_at),
           a.created_at, a.tenant_id
    FROM public.agents AS a
    JOIN public.tenants AS t ON t.id = a.tenant_id AND t.is_active
    WHERE a.token_digest = credential_digest
    LIMIT 1
$function$;

REVOKE ALL ON FUNCTION public.auth_find_agent_by_digest(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.auth_find_agent_by_digest(bytea) TO xcloak_app;
