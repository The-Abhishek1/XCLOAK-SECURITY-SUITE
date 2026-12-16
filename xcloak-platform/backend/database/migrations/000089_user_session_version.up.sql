ALTER TABLE public.users ADD COLUMN IF NOT EXISTS session_version bigint NOT NULL DEFAULT 0;
ALTER TABLE public.sessions ADD COLUMN IF NOT EXISTS account_version bigint NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION public.advance_user_session_version()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF ROW(NEW.username, NEW.email, NEW.role, NEW.is_active, NEW.is_platform_admin, NEW.tenant_id, NEW.password_hash)
       IS DISTINCT FROM
       ROW(OLD.username, OLD.email, OLD.role, OLD.is_active, OLD.is_platform_admin, OLD.tenant_id, OLD.password_hash) THEN
        NEW.session_version := OLD.session_version + 1;
    END IF;
    RETURN NEW;
END
$function$;

DROP TRIGGER IF EXISTS advance_user_session_version ON public.users;
CREATE TRIGGER advance_user_session_version
BEFORE UPDATE OF username, email, role, is_active, is_platform_admin, tenant_id, password_hash ON public.users
FOR EACH ROW EXECUTE FUNCTION public.advance_user_session_version();

CREATE OR REPLACE FUNCTION public.invalidate_suspended_tenant_sessions()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    UPDATE public.users SET session_version = session_version + 1 WHERE tenant_id = NEW.id;
    RETURN NULL;
END
$function$;

DROP TRIGGER IF EXISTS invalidate_suspended_tenant_sessions ON public.tenants;
CREATE TRIGGER invalidate_suspended_tenant_sessions
AFTER UPDATE OF is_active ON public.tenants
FOR EACH ROW WHEN (OLD.is_active IS DISTINCT FROM NEW.is_active)
EXECUTE FUNCTION public.invalidate_suspended_tenant_sessions();
