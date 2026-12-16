CREATE TABLE IF NOT EXISTS ste_tasks (
		id                  SERIAL PRIMARY KEY,
		tenant_id           TEXT NOT NULL,
		task_id             TEXT NOT NULL,
		name                TEXT NOT NULL,
		description         TEXT,
		category            TEXT NOT NULL DEFAULT 'security_operations',
		task_type           TEXT NOT NULL DEFAULT 'script_execution',
		script_language     TEXT,
		status              TEXT NOT NULL DEFAULT 'active',
		owner               TEXT,
		priority            TEXT NOT NULL DEFAULT 'medium',
		schedule_type       TEXT NOT NULL DEFAULT 'cron',
		cron_expr           TEXT,
		schedule_config     TEXT DEFAULT '{}',
		target_type         TEXT NOT NULL DEFAULT 'all',
		target_ids          TEXT DEFAULT '[]',
		trigger_conditions  TEXT DEFAULT '[]',
		max_runtime         INTEGER DEFAULT 3600,
		retry_attempts      INTEGER DEFAULT 3,
		retry_delay         INTEGER DEFAULT 60,
		timeout             INTEGER DEFAULT 300,
		parallel            BOOLEAN DEFAULT FALSE,
		concurrency_limit   INTEGER DEFAULT 5,
		dependencies        TEXT DEFAULT '[]',
		requires_approval   BOOLEAN DEFAULT FALSE,
		approval_policy     TEXT,
		tags                TEXT DEFAULT '[]',
		enabled             BOOLEAN DEFAULT TRUE,
		last_run_at         TIMESTAMP,
		next_run_at         TIMESTAMP,
		run_count           INTEGER DEFAULT 0,
		success_count       INTEGER DEFAULT 0,
		failure_count       INTEGER DEFAULT 0,
		avg_duration        INTEGER DEFAULT 0,
		created_by          TEXT NOT NULL DEFAULT 'system',
		created_at          TIMESTAMP DEFAULT NOW(),
		updated_at          TIMESTAMP DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS ste_executions (
		id              SERIAL PRIMARY KEY,
		tenant_id       TEXT NOT NULL,
		execution_id    TEXT NOT NULL,
		task_id         TEXT NOT NULL,
		task_name       TEXT NOT NULL,
		start_time      TIMESTAMP DEFAULT NOW(),
		end_time        TIMESTAMP,
		duration        INTEGER,
		status          TEXT NOT NULL DEFAULT 'running',
		trigger         TEXT NOT NULL DEFAULT 'scheduled',
		executed_by     TEXT NOT NULL DEFAULT 'system',
		target_count    INTEGER DEFAULT 0,
		success_count   INTEGER DEFAULT 0,
		failure_count   INTEGER DEFAULT 0,
		output_logs     TEXT,
		error_message   TEXT,
		exit_code       INTEGER,
		created_at      TIMESTAMP DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS ste_approvals (
		id              SERIAL PRIMARY KEY,
		tenant_id       TEXT NOT NULL,
		task_id         TEXT NOT NULL,
		task_name       TEXT NOT NULL,
		execution_id    TEXT,
		requester       TEXT NOT NULL,
		approver        TEXT,
		status          TEXT NOT NULL DEFAULT 'pending',
		reason          TEXT,
		decision_note   TEXT,
		policy          TEXT NOT NULL DEFAULT 'manual',
		decided_at      TIMESTAMP,
		expires_at      TIMESTAMP,
		created_at      TIMESTAMP DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS ste_notifications (
		id           SERIAL PRIMARY KEY,
		tenant_id    TEXT NOT NULL,
		task_id      TEXT,
		task_name    TEXT,
		event_type   TEXT NOT NULL,
		message      TEXT NOT NULL,
		severity     TEXT NOT NULL DEFAULT 'info',
		read         BOOLEAN DEFAULT FALSE,
		created_at   TIMESTAMP DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS ste_audit (
		id          SERIAL PRIMARY KEY,
		tenant_id   TEXT NOT NULL,
		task_id     TEXT,
		task_name   TEXT,
		action      TEXT NOT NULL,
		actor       TEXT NOT NULL,
		details     TEXT,
		created_at  TIMESTAMP DEFAULT NOW()
	);

ALTER TABLE ste_executions ADD COLUMN IF NOT EXISTS agent_task_ids TEXT DEFAULT '[]';

ALTER TABLE ste_approvals ADD COLUMN IF NOT EXISTS trigger text NOT NULL DEFAULT 'manual';

CREATE INDEX IF NOT EXISTS ste_due_tenant ON ste_tasks (tenant_id, next_run_at, id) WHERE enabled IS TRUE AND next_run_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS ste_running_tenant ON ste_executions (tenant_id, id) WHERE status='running';

CREATE INDEX IF NOT EXISTS ste_approvals_pending_task ON ste_approvals (tenant_id, task_id) WHERE status='pending';

ALTER TABLE ste_tasks ENABLE ROW LEVEL SECURITY;

CREATE POLICY ste_tenant_scope ON ste_tasks
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

GRANT SELECT, INSERT, UPDATE, DELETE ON ste_tasks TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE ste_tasks_id_seq TO xcloak_app;

ALTER TABLE ste_executions ENABLE ROW LEVEL SECURITY;

CREATE POLICY ste_tenant_scope ON ste_executions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

GRANT SELECT, INSERT, UPDATE, DELETE ON ste_executions TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE ste_executions_id_seq TO xcloak_app;

ALTER TABLE ste_approvals ENABLE ROW LEVEL SECURITY;

CREATE POLICY ste_tenant_scope ON ste_approvals
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

GRANT SELECT, INSERT, UPDATE, DELETE ON ste_approvals TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE ste_approvals_id_seq TO xcloak_app;

ALTER TABLE ste_notifications ENABLE ROW LEVEL SECURITY;

CREATE POLICY ste_tenant_scope ON ste_notifications
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

GRANT SELECT, INSERT, UPDATE, DELETE ON ste_notifications TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE ste_notifications_id_seq TO xcloak_app;

ALTER TABLE ste_audit ENABLE ROW LEVEL SECURITY;

CREATE POLICY ste_tenant_scope ON ste_audit
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

GRANT SELECT, INSERT, UPDATE, DELETE ON ste_audit TO xcloak_app;

GRANT USAGE, SELECT ON SEQUENCE ste_audit_id_seq TO xcloak_app;
