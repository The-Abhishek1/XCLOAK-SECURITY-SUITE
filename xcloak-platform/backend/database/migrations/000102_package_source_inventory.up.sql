ALTER TABLE public.endpoint_packages
    ADD COLUMN source varchar(32) NOT NULL DEFAULT '',
    ADD COLUMN architecture varchar(64) NOT NULL DEFAULT '';
ALTER TABLE public.agents
    ADD COLUMN package_snapshot_at timestamptz,
    ADD COLUMN package_source_health jsonb;
