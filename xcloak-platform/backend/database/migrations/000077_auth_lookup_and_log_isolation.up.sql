-- Login has no tenant context until it finds the account. Keep pre-tenant
-- credential lookups narrow and restrict execution to the backend role.
CREATE FUNCTION public.auth_find_user(identifier text)
RETURNS TABLE (
    id integer, username text, email text, password_hash text, role text,
    tenant_id bigint, is_platform_admin boolean, is_active boolean,
    totp_enabled boolean, password_changed_at timestamptz
)
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT u.id, u.username::text, u.email::text, u.password_hash::text,
           u.role::text, u.tenant_id, u.is_platform_admin, u.is_active,
           COALESCE(u.totp_enabled, false), u.password_changed_at
    FROM public.users AS u
    WHERE identifier <> '' AND (u.username = identifier OR u.email = identifier)
    ORDER BY (u.username = identifier) DESC, u.id
    LIMIT 1
$function$;

CREATE FUNCTION public.auth_find_agent_by_token(agent_token text)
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

CREATE FUNCTION public.resolve_agent_tenant(agent integer) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT a.tenant_id FROM public.agents AS a WHERE a.id = agent
$function$;

CREATE FUNCTION public.resolve_ioc_tenant(ioc integer) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT i.tenant_id FROM public.iocs AS i WHERE i.id = ioc
$function$;

CREATE FUNCTION public.resolve_case_tenant(case_id integer) RETURNS integer
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT c.tenant_id FROM public.cases AS c WHERE c.id = case_id
$function$;

REVOKE ALL ON FUNCTION public.auth_find_user(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.auth_find_agent_by_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.auth_find_user(text) TO xcloak_app;
GRANT EXECUTE ON FUNCTION public.auth_find_agent_by_token(text) TO xcloak_app;
REVOKE ALL ON FUNCTION public.resolve_agent_tenant(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.resolve_ioc_tenant(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.resolve_case_tenant(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_agent_tenant(integer) TO xcloak_app;
GRANT EXECUTE ON FUNCTION public.resolve_ioc_tenant(integer) TO xcloak_app;
GRANT EXECUTE ON FUNCTION public.resolve_case_tenant(integer) TO xcloak_app;

-- Migration 055 replaced the table with a partitioned parent. Its policies
-- must live on the parent used by the log repositories.
ALTER TABLE public.endpoint_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.endpoint_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON public.endpoint_logs;
CREATE POLICY tenant_isolation ON public.endpoint_logs
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint);

-- The application accesses logs through the parent. Direct access to a leaf
-- would otherwise bypass the parent's policy and inherits default grants.
DO $block$
DECLARE
    child regclass;
BEGIN
    FOR child IN SELECT relid FROM pg_partition_tree('public.endpoint_logs') WHERE isleaf LOOP
        EXECUTE format('REVOKE SELECT, INSERT, UPDATE, DELETE ON %s FROM xcloak_app', child);
    END LOOP;
END
$block$;
