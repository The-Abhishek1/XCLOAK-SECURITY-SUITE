-- Adopt existing deployments without replacing their framework records.
CREATE TABLE IF NOT EXISTS fce_frameworks (
	id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
	framework_id TEXT NOT NULL, name TEXT NOT NULL,
	version TEXT DEFAULT '1.0',
	category TEXT NOT NULL DEFAULT 'security',
	description TEXT,
	total_controls INTEGER DEFAULT 0,
	passed_controls INTEGER DEFAULT 0,
	failed_controls INTEGER DEFAULT 0,
	not_applicable INTEGER DEFAULT 0,
	not_assessed INTEGER DEFAULT 0,
	overall_score INTEGER DEFAULT 0,
	compliance_status TEXT DEFAULT 'not_assessed',
	last_assessment_at TIMESTAMP,
	next_assessment_at TIMESTAMP,
	owner TEXT,
	is_active BOOLEAN DEFAULT TRUE,
	is_builtin BOOLEAN DEFAULT FALSE,
	tags TEXT DEFAULT '[]',
	created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW(),
	UNIQUE(tenant_id, framework_id)
);

CREATE TABLE IF NOT EXISTS fce_controls (
	id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
	framework_id TEXT NOT NULL, control_id TEXT NOT NULL,
	name TEXT NOT NULL, description TEXT,
	category TEXT NOT NULL DEFAULT 'general',
	priority TEXT NOT NULL DEFAULT 'medium',
	requirement TEXT,
	assessment_status TEXT NOT NULL DEFAULT 'not_assessed',
	risk_level TEXT NOT NULL DEFAULT 'medium',
	owner TEXT,
	evidence_count INTEGER DEFAULT 0,
	notes TEXT,
	last_reviewed_at TIMESTAMP,
	reviewed_by TEXT,
	score INTEGER DEFAULT 0,
	created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fce_evidence (
	id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
	evidence_id TEXT NOT NULL UNIQUE,
	framework_id TEXT NOT NULL, control_id TEXT,
	name TEXT NOT NULL, description TEXT,
	evidence_type TEXT NOT NULL DEFAULT 'document',
	file_name TEXT, file_size_bytes BIGINT DEFAULT 0,
	file_hash TEXT,
	source TEXT,
	uploaded_by TEXT NOT NULL,
	verified BOOLEAN DEFAULT FALSE,
	verified_by TEXT, verified_at TIMESTAMP,
	expires_at TIMESTAMP,
	tags TEXT DEFAULT '[]',
	created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fce_assessments (
	id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
	assessment_id TEXT NOT NULL UNIQUE,
	framework_id TEXT NOT NULL, framework_name TEXT NOT NULL,
	assessment_type TEXT NOT NULL DEFAULT 'manual',
	status TEXT NOT NULL DEFAULT 'in_progress',
	started_at TIMESTAMP DEFAULT NOW(), completed_at TIMESTAMP,
	started_by TEXT NOT NULL,
	total_controls INTEGER DEFAULT 0,
	passed INTEGER DEFAULT 0, failed INTEGER DEFAULT 0,
	not_applicable INTEGER DEFAULT 0, not_assessed INTEGER DEFAULT 0,
	score INTEGER DEFAULT 0,
	findings TEXT,
	notes TEXT,
	created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fce_remediations (
	id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
	remediation_id TEXT NOT NULL UNIQUE,
	framework_id TEXT NOT NULL, control_id TEXT NOT NULL,
	control_name TEXT NOT NULL,
	title TEXT NOT NULL, description TEXT,
	priority TEXT NOT NULL DEFAULT 'medium',
	status TEXT NOT NULL DEFAULT 'open',
	assigned_to TEXT, assigned_team TEXT,
	due_date DATE,
	linked_vulns TEXT DEFAULT '[]',
	linked_cases TEXT DEFAULT '[]',
	linked_playbooks TEXT DEFAULT '[]',
	verification_status TEXT DEFAULT 'unverified',
	verified_by TEXT, verified_at TIMESTAMP,
	closed_at TIMESTAMP,
	notes TEXT,
	created_by TEXT NOT NULL,
	created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fce_notifications (
	id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
	event_type TEXT NOT NULL,
	title TEXT NOT NULL, message TEXT NOT NULL,
	framework_id TEXT, control_id TEXT,
	severity TEXT NOT NULL DEFAULT 'info',
	read BOOLEAN DEFAULT FALSE,
	created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fce_audit (
	id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
	action TEXT NOT NULL,
	object_type TEXT NOT NULL,
	object_id TEXT, object_name TEXT,
	actor TEXT NOT NULL,
	details TEXT,
	created_at TIMESTAMP DEFAULT NOW()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON fce_frameworks, fce_controls, fce_evidence, fce_assessments, fce_remediations, fce_notifications, fce_audit TO xcloak_app;
GRANT USAGE, SELECT ON SEQUENCE fce_frameworks_id_seq, fce_controls_id_seq, fce_evidence_id_seq, fce_assessments_id_seq, fce_remediations_id_seq, fce_notifications_id_seq, fce_audit_id_seq TO xcloak_app;
CREATE INDEX IF NOT EXISTS fce_controls_framework_idx ON fce_controls (tenant_id, framework_id, control_id);
