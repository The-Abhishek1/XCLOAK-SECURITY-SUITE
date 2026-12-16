ALTER TABLE public.agents
    ADD COLUMN cis_assessment jsonb,
    ADD COLUMN cis_assessment_at timestamptz;
