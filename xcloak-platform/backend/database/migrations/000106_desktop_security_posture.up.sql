ALTER TABLE public.agents
    ADD COLUMN desktop_posture jsonb,
    ADD COLUMN desktop_posture_at timestamptz;
