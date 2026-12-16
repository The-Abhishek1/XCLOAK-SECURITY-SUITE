ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS invitation_pending boolean NOT NULL DEFAULT false;
