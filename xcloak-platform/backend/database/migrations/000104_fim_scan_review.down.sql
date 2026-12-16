DROP INDEX public.fim_alert_one_pending_per_path;
ALTER TABLE public.fim_alerts
    DROP COLUMN review_state,
    DROP COLUMN old_gid,
    DROP COLUMN new_gid,
    DROP COLUMN new_file_size,
    DROP COLUMN new_mod_time;
ALTER TABLE public.agents DROP COLUMN fim_scan_receipt;
-- Retain widened UID/GID columns so existing Linux IDs survive rollback.
