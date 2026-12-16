ALTER TABLE public.agents ADD COLUMN fim_scan_receipt jsonb;

ALTER TABLE public.fim_alerts
    ADD COLUMN review_state text NOT NULL DEFAULT 'historical',
    ADD COLUMN old_gid bigint NOT NULL DEFAULT 0,
    ADD COLUMN new_gid bigint NOT NULL DEFAULT 0,
    ADD COLUMN new_file_size bigint NOT NULL DEFAULT 0,
    ADD COLUMN new_mod_time timestamptz,
    ADD CONSTRAINT fim_alert_review_state_check
        CHECK (review_state IN ('historical', 'pending', 'accepted', 'superseded', 'resolved', 'unverified'));

-- Linux uses unsigned 32-bit user and group IDs.
ALTER TABLE public.fim_baselines
    ALTER COLUMN file_uid TYPE bigint,
    ALTER COLUMN file_gid TYPE bigint;
ALTER TABLE public.fim_alerts
    ALTER COLUMN old_uid TYPE bigint,
    ALTER COLUMN new_uid TYPE bigint;

CREATE UNIQUE INDEX fim_alert_one_pending_per_path
    ON public.fim_alerts(agent_id, file_path) WHERE review_state = 'pending';
