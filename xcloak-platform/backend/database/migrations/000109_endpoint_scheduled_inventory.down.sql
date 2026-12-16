DROP TABLE public.endpoint_scheduled_tasks;

ALTER TABLE public.agents
    DROP COLUMN scheduled_task_snapshot_at,
    DROP COLUMN scheduled_task_source_health;
