DROP FUNCTION public.auth_find_agent_by_digest(bytea);

CREATE FUNCTION public.auth_find_agent_by_digest(credential_digest bytea)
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

DROP INDEX public.idx_mdm_devices_tenant_agent;

-- Credential revocation is irreversible. Keep cancelled work terminal.
UPDATE public.mdm_commands SET status = 'timed_out' WHERE status = 'cancelled';
ALTER TABLE public.mdm_commands DROP CONSTRAINT mdm_commands_status_check;
ALTER TABLE public.mdm_commands ADD CONSTRAINT mdm_commands_status_check
    CHECK (status IN ('pending','sent','acknowledged','failed','timed_out'));
