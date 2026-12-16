ALTER TABLE public.users
    DROP COLUMN IF EXISTS totp_recovery_hashes,
    DROP COLUMN IF EXISTS totp_replacement_token_hash,
    DROP COLUMN IF EXISTS totp_replacement_secret;
