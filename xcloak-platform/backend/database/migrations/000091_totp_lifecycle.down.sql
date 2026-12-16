DROP TRIGGER IF EXISTS invalidate_sessions_on_totp_change ON public.users;
DROP FUNCTION IF EXISTS public.invalidate_sessions_on_totp_change();

ALTER TABLE public.users
    DROP COLUMN IF EXISTS totp_last_used_step,
    DROP COLUMN IF EXISTS totp_setup_expires_at,
    DROP COLUMN IF EXISTS totp_failed_attempts,
    DROP COLUMN IF EXISTS totp_failure_expires_at,
    DROP COLUMN IF EXISTS totp_locked_until;
