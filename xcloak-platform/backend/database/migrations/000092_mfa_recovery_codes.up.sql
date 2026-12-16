ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS totp_recovery_hashes text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS totp_replacement_token_hash text,
    ADD COLUMN IF NOT EXISTS totp_replacement_secret text;
