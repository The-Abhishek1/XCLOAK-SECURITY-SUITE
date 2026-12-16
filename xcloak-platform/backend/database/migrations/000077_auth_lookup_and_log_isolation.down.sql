DROP FUNCTION IF EXISTS public.auth_find_agent_by_token(text);
DROP FUNCTION IF EXISTS public.auth_find_user(text);
DROP FUNCTION IF EXISTS public.resolve_agent_tenant(integer);
DROP FUNCTION IF EXISTS public.resolve_ioc_tenant(integer);
DROP FUNCTION IF EXISTS public.resolve_case_tenant(integer);
DROP POLICY IF EXISTS tenant_isolation ON public.endpoint_logs;
ALTER TABLE public.endpoint_logs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.endpoint_logs DISABLE ROW LEVEL SECURITY;

DO $block$
DECLARE
    child regclass;
BEGIN
    FOR child IN SELECT relid FROM pg_partition_tree('public.endpoint_logs') WHERE isleaf LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO xcloak_app', child);
    END LOOP;
END
$block$;
