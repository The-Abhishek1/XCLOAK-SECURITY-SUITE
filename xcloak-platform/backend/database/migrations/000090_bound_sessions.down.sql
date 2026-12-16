DROP INDEX IF EXISTS public.sessions_session_key_idx;

ALTER TABLE public.sessions
    DROP COLUMN IF EXISTS refresh_token_hash,
    DROP COLUMN IF EXISTS session_key;
