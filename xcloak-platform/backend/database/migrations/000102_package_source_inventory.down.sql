ALTER TABLE public.agents
    DROP COLUMN package_source_health,
    DROP COLUMN package_snapshot_at;
ALTER TABLE public.endpoint_packages
    DROP COLUMN architecture,
    DROP COLUMN source;
