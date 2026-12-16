DROP TRIGGER IF EXISTS invalidate_suspended_tenant_sessions ON public.tenants;
DROP FUNCTION IF EXISTS public.invalidate_suspended_tenant_sessions();
DROP TRIGGER IF EXISTS advance_user_session_version ON public.users;
DROP FUNCTION IF EXISTS public.advance_user_session_version();
ALTER TABLE public.users DROP COLUMN IF EXISTS session_version;
ALTER TABLE public.sessions DROP COLUMN IF EXISTS account_version;
