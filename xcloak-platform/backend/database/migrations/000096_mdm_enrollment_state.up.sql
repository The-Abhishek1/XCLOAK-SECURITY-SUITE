ALTER TABLE public.mdm_commands DROP CONSTRAINT mdm_commands_status_check;
ALTER TABLE public.mdm_commands ADD CONSTRAINT mdm_commands_status_check
    CHECK (status IN ('pending','sent','acknowledged','failed','timed_out','cancelled'));

CREATE INDEX idx_mdm_devices_tenant_agent
    ON public.mdm_devices (tenant_id, agent_id) WHERE agent_id IS NOT NULL;

UPDATE public.agents AS a
SET token_digest = NULL,
    status = 'offline'
FROM public.mdm_devices AS d
WHERE d.agent_id = a.id AND d.tenant_id = a.tenant_id
  AND d.status = 'unenrolled';

UPDATE public.agents AS a SET status = 'offline'
WHERE EXISTS (
    SELECT 1 FROM public.mdm_devices AS d
    WHERE d.agent_id = a.id AND d.tenant_id = a.tenant_id AND d.status = 'blocked'
);

UPDATE public.mdm_devices SET push_token = '' WHERE status = 'unenrolled';

UPDATE public.mdm_commands AS c
SET status = 'cancelled', error_msg = 'Device enrollment is ' || d.status
FROM public.mdm_devices AS d
WHERE c.device_id = d.id AND c.tenant_id = d.tenant_id
  AND c.status IN ('pending','sent') AND d.status IN ('blocked','unenrolled');

DROP FUNCTION public.auth_find_agent_by_digest(bytea);

CREATE FUNCTION public.auth_find_agent_by_digest(credential_digest bytea)
RETURNS TABLE (
    id integer, machine_id text, hostname text, os text, ip_address text,
    status text, last_seen timestamp, created_at timestamp, tenant_id bigint, device_blocked boolean
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT a.id, a.machine_id, COALESCE(a.hostname, '')::text,
           COALESCE(a.os, '')::text, COALESCE(a.ip_address, '')::text,
           COALESCE(a.status, '')::text, COALESCE(a.last_seen, a.created_at),
           a.created_at, a.tenant_id,
           EXISTS (
               SELECT 1 FROM public.mdm_devices AS d
               WHERE d.tenant_id = a.tenant_id AND d.agent_id = a.id AND d.status = 'blocked'
           )
    FROM public.agents AS a
    JOIN public.tenants AS t ON t.id = a.tenant_id AND t.is_active
    WHERE a.token_digest = credential_digest
      AND NOT EXISTS (
          SELECT 1 FROM public.mdm_devices AS d
          WHERE d.tenant_id = a.tenant_id AND d.agent_id = a.id AND d.status = 'unenrolled'
      )
    LIMIT 1
$function$;

REVOKE ALL ON FUNCTION public.auth_find_agent_by_digest(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.auth_find_agent_by_digest(bytea) TO xcloak_app;
