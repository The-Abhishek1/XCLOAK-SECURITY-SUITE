DROP INDEX IF EXISTS idx_alert_clusters_merge_target;
ALTER TABLE alert_clusters DROP COLUMN IF EXISTS merged_into_id;
