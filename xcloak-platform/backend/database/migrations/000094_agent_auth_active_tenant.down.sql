CREATE OR REPLACE FUNCTION public.auth_find_agent_by_token(agent_token text)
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
    WHERE agent_token <> '' AND a.token = agent_token
    LIMIT 1
$function$;

ALTER TABLE public.agents DROP COLUMN IF EXISTS credential_rotated_at;
