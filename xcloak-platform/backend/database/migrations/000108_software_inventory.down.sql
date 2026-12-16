DROP TABLE public.endpoint_startup, public.endpoint_drivers;
ALTER TABLE public.endpoint_services DROP COLUMN display_name, DROP COLUMN start_mode;
ALTER TABLE public.agents DROP COLUMN service_snapshot_at, DROP COLUMN driver_snapshot_at,
    DROP COLUMN startup_snapshot_at, DROP COLUMN startup_source_health;
