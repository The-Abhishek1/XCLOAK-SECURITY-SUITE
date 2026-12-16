ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS totp_setup_expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS totp_last_used_step bigint NOT NULL DEFAULT -1,
    ADD COLUMN IF NOT EXISTS totp_failed_attempts integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS totp_failure_expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS totp_locked_until timestamptz;

CREATE OR REPLACE FUNCTION public.invalidate_sessions_on_totp_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    NEW.session_version := OLD.session_version + 1;
    RETURN NEW;
END
$function$;

DROP TRIGGER IF EXISTS invalidate_sessions_on_totp_change ON public.users;
CREATE TRIGGER invalidate_sessions_on_totp_change
BEFORE UPDATE OF totp_enabled ON public.users
FOR EACH ROW WHEN (COALESCE(OLD.totp_enabled, FALSE) IS DISTINCT FROM COALESCE(NEW.totp_enabled, FALSE))
EXECUTE FUNCTION public.invalidate_sessions_on_totp_change();
