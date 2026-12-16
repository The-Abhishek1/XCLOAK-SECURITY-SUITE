-- Keep schedules and delivery evidence. Legacy schedules stay disabled.
UPDATE rpe_schedules SET status = 'paused', next_run_at = NULL
WHERE executive_schedule_id IS NOT NULL;
