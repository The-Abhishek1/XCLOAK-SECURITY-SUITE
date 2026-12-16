ALTER TABLE alert_clusters
  ADD COLUMN merged_into_id INTEGER REFERENCES alert_clusters(id) ON DELETE SET NULL;
CREATE INDEX idx_alert_clusters_merge_target ON alert_clusters (tenant_id, merged_into_id)
  WHERE merged_into_id IS NOT NULL;
