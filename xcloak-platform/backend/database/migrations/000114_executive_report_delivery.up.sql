ALTER TABLE rpe_schedules
    ADD COLUMN IF NOT EXISTS executive_schedule_id INTEGER,
    ADD COLUMN IF NOT EXISTS executive_created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS executive_last_sent_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS rpe_executive_schedule_identity
    ON rpe_schedules (executive_schedule_id) WHERE executive_schedule_id IS NOT NULL;

-- Preserve the legacy API IDs, schedules, and last accepted sends. The old
-- worker ignored the cron minute and used server-wide SMTP, so review each
-- migrated schedule before enabling it under the shared worker.
INSERT INTO rpe_schedules
    (tenant_id, schedule_id, report_id, report_name, frequency, cron_expr,
     delivery_method, recipients, export_format, status, created_by, created_at,
     executive_schedule_id, executive_created_by, executive_last_sent_at)
SELECT s.tenant_id::text, 'EXEC-SCH-' || s.id, 'builtin-executive-report', s.name,
       'cron', s.schedule, 'email', to_json(s.recipients)::text, 'pdf', 'paused',
       COALESCE(u.username, 'system'), s.created_at AT TIME ZONE 'UTC', s.id,
       u.id, s.last_sent_at
FROM scheduled_reports s
LEFT JOIN users u ON u.id = s.created_by AND u.tenant_id = s.tenant_id
ON CONFLICT (tenant_id, schedule_id) DO NOTHING;

-- Fence off legacy workers after the data has been copied.
UPDATE scheduled_reports SET enabled = false WHERE enabled;

GRANT USAGE ON SEQUENCE scheduled_reports_id_seq TO xcloak_app;
