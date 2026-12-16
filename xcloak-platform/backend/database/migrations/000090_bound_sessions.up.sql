ALTER TABLE public.sessions
    ADD COLUMN IF NOT EXISTS session_key text,
    ADD COLUMN IF NOT EXISTS refresh_token_hash text;

CREATE UNIQUE INDEX IF NOT EXISTS sessions_session_key_idx ON public.sessions (session_key)
    WHERE session_key IS NOT NULL;
