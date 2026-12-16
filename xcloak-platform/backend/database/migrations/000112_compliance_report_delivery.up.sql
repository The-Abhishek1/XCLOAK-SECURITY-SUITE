CREATE TABLE IF NOT EXISTS rpe_reports (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            report_id TEXT NOT NULL, name TEXT NOT NULL, description TEXT,
            category TEXT NOT NULL DEFAULT 'security',
            report_type TEXT NOT NULL DEFAULT 'custom',
            template_id TEXT, data_sources TEXT DEFAULT '[]',
            filters TEXT DEFAULT '{}', sections TEXT DEFAULT '[]',
            owner TEXT NOT NULL DEFAULT 'system',
            status TEXT NOT NULL DEFAULT 'active',
            tags TEXT DEFAULT '[]',
            last_generated_at TIMESTAMP, last_generated_by TEXT,
            generation_count INTEGER DEFAULT 0,
            schedule_id TEXT,
            created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW(),
            UNIQUE(tenant_id, report_id)
        );

CREATE TABLE IF NOT EXISTS rpe_templates (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            template_id TEXT NOT NULL, name TEXT NOT NULL,
            description TEXT, category TEXT NOT NULL DEFAULT 'security',
            is_builtin BOOLEAN DEFAULT FALSE,
            sections TEXT DEFAULT '[]',
            default_data_sources TEXT DEFAULT '[]',
            default_filters TEXT DEFAULT '{}',
            thumbnail TEXT, owner TEXT,
            use_count INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW(),
            UNIQUE(tenant_id, template_id)
        );

CREATE TABLE IF NOT EXISTS rpe_schedules (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            schedule_id TEXT NOT NULL, report_id TEXT NOT NULL,
            report_name TEXT NOT NULL,
            frequency TEXT NOT NULL DEFAULT 'weekly',
            cron_expr TEXT,
            delivery_method TEXT NOT NULL DEFAULT 'email',
            recipients TEXT DEFAULT '[]',
            webhook_url TEXT, cloud_bucket TEXT,
            export_format TEXT NOT NULL DEFAULT 'pdf',
            status TEXT NOT NULL DEFAULT 'active',
            last_run_at TIMESTAMP, next_run_at TIMESTAMP,
            run_count INTEGER DEFAULT 0,
            success_count INTEGER DEFAULT 0, failure_count INTEGER DEFAULT 0,
            created_by TEXT NOT NULL DEFAULT 'system',
            created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW(),
            UNIQUE(tenant_id, schedule_id)
        );

CREATE TABLE IF NOT EXISTS rpe_executions (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            execution_id TEXT NOT NULL,
            report_id TEXT NOT NULL, report_name TEXT NOT NULL,
            schedule_id TEXT,
            started_at TIMESTAMP DEFAULT NOW(), completed_at TIMESTAMP,
            duration_ms INTEGER,
            status TEXT NOT NULL DEFAULT 'running',
            export_format TEXT DEFAULT 'pdf',
            triggered_by TEXT NOT NULL DEFAULT 'manual',
            executed_by TEXT NOT NULL DEFAULT 'system',
            file_size_bytes BIGINT DEFAULT 0,
            error_message TEXT,
            download_url TEXT,
            created_at TIMESTAMP DEFAULT NOW()
        );

CREATE TABLE IF NOT EXISTS rpe_exports (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            export_id TEXT NOT NULL,
            report_id TEXT NOT NULL, report_name TEXT NOT NULL,
            execution_id TEXT,
            format TEXT NOT NULL DEFAULT 'pdf',
            file_size_bytes BIGINT DEFAULT 0,
            exported_by TEXT NOT NULL,
            download_url TEXT,
            expires_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT NOW()
        );

CREATE TABLE IF NOT EXISTS rpe_versions (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            report_id TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
            author TEXT NOT NULL, changes TEXT,
            snapshot TEXT DEFAULT '{}',
            generated_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT NOW()
        );

CREATE TABLE IF NOT EXISTS rpe_shared (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            share_id TEXT NOT NULL UNIQUE,
            report_id TEXT NOT NULL, report_name TEXT NOT NULL,
            execution_id TEXT,
            shared_by TEXT NOT NULL,
            share_type TEXT NOT NULL DEFAULT 'internal',
            password_hash TEXT,
            allowed_roles TEXT DEFAULT '[]',
            view_count INTEGER DEFAULT 0,
            expires_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT NOW()
        );

CREATE TABLE IF NOT EXISTS rpe_notifications (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            title TEXT NOT NULL, message TEXT NOT NULL,
            report_id TEXT, report_name TEXT,
            severity TEXT NOT NULL DEFAULT 'info',
            read BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT NOW()
        );

CREATE TABLE IF NOT EXISTS rpe_audit (
            id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
            action TEXT NOT NULL,
            object_type TEXT NOT NULL,
            object_id TEXT, object_name TEXT,
            actor TEXT NOT NULL,
            details TEXT,
            created_at TIMESTAMP DEFAULT NOW()
        );

ALTER TABLE rpe_exports ADD COLUMN IF NOT EXISTS content TEXT;

-- The old worker never transmitted email. Require an operator to review and
-- explicitly resume these schedules before the new worker can deliver them.
UPDATE rpe_schedules SET status='paused'
WHERE status='active' AND (
    delivery_method <> 'download_portal' OR export_format NOT IN ('pdf','csv','json','txt')
) AND NOT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'rpe_deliveries'
);

CREATE TABLE IF NOT EXISTS rpe_deliveries (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    schedule_id TEXT NOT NULL,
    due_at TIMESTAMP WITH TIME ZONE NOT NULL,
    started_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    finished_at TIMESTAMP WITH TIME ZONE,
    status TEXT NOT NULL DEFAULT 'running',
    execution_id TEXT,
    error_message TEXT,
    UNIQUE(tenant_id,schedule_id,due_at)
);

CREATE INDEX IF NOT EXISTS rpe_schedule_due ON rpe_schedules (tenant_id,next_run_at,id)
    WHERE status='active' AND next_run_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS rpe_deliveries_running ON rpe_deliveries (tenant_id,started_at) WHERE status='running';

CREATE INDEX IF NOT EXISTS rpe_exports_execution ON rpe_exports (tenant_id,execution_id);

ALTER TABLE rpe_reports ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_reports;
CREATE POLICY rpe_tenant_scope ON rpe_reports
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_reports TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_reports_id_seq TO xcloak_app;

ALTER TABLE rpe_templates ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_templates;
CREATE POLICY rpe_tenant_scope ON rpe_templates
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_templates TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_templates_id_seq TO xcloak_app;

ALTER TABLE rpe_schedules ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_schedules;
CREATE POLICY rpe_tenant_scope ON rpe_schedules
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_schedules TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_schedules_id_seq TO xcloak_app;

ALTER TABLE rpe_executions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_executions;
CREATE POLICY rpe_tenant_scope ON rpe_executions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_executions TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_executions_id_seq TO xcloak_app;

ALTER TABLE rpe_exports ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_exports;
CREATE POLICY rpe_tenant_scope ON rpe_exports
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_exports TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_exports_id_seq TO xcloak_app;

ALTER TABLE rpe_versions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_versions;
CREATE POLICY rpe_tenant_scope ON rpe_versions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_versions TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_versions_id_seq TO xcloak_app;

ALTER TABLE rpe_shared ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_shared;
CREATE POLICY rpe_tenant_scope ON rpe_shared
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_shared TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_shared_id_seq TO xcloak_app;

ALTER TABLE rpe_notifications ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_notifications;
CREATE POLICY rpe_tenant_scope ON rpe_notifications
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_notifications TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_notifications_id_seq TO xcloak_app;

ALTER TABLE rpe_audit ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_audit;
CREATE POLICY rpe_tenant_scope ON rpe_audit
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_audit TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_audit_id_seq TO xcloak_app;

ALTER TABLE rpe_deliveries ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rpe_tenant_scope ON rpe_deliveries;
CREATE POLICY rpe_tenant_scope ON rpe_deliveries
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

GRANT SELECT, INSERT, UPDATE, DELETE ON rpe_deliveries TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE rpe_deliveries_id_seq TO xcloak_app;

ALTER TABLE rpe_exports ADD COLUMN IF NOT EXISTS binary_content BYTEA;
GRANT SELECT ON tenant_smtp_configs TO xcloak_app;
