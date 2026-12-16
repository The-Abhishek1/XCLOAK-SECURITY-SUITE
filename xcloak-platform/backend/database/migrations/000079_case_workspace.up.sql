-- The API previously initialized this schema on demand. Keep any existing case history.
CREATE TABLE IF NOT EXISTS case_tasks (
    id SERIAL PRIMARY KEY, case_id INTEGER NOT NULL,
    tenant_id INTEGER NOT NULL, title TEXT DEFAULT '',
    status TEXT DEFAULT 'pending', priority TEXT DEFAULT 'medium',
    assignee TEXT DEFAULT '', due_date TIMESTAMPTZ,
    checklist TEXT DEFAULT '', notes TEXT DEFAULT '',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS case_notes (
    id SERIAL PRIMARY KEY, case_id INTEGER NOT NULL,
    tenant_id INTEGER NOT NULL, content TEXT DEFAULT '',
    author TEXT DEFAULT '', note_type TEXT DEFAULT 'markdown',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS case_timeline (
    id SERIAL PRIMARY KEY, case_id INTEGER NOT NULL,
    tenant_id INTEGER NOT NULL, event TEXT DEFAULT '',
    actor TEXT DEFAULT '', event_type TEXT DEFAULT '',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE cases ADD COLUMN IF NOT EXISTS tags TEXT DEFAULT '';

ALTER TABLE cases ADD COLUMN IF NOT EXISTS template TEXT DEFAULT '';

ALTER TABLE case_evidence ADD COLUMN IF NOT EXISTS file_hash TEXT DEFAULT '';

ALTER TABLE case_evidence ADD COLUMN IF NOT EXISTS collector TEXT DEFAULT '';

ALTER TABLE case_evidence ADD COLUMN IF NOT EXISTS current_owner TEXT DEFAULT '';

ALTER TABLE case_evidence ADD COLUMN IF NOT EXISTS verified BOOLEAN DEFAULT false;

ALTER TABLE case_evidence ADD COLUMN IF NOT EXISTS custody_chain TEXT DEFAULT '[]';

GRANT SELECT, INSERT, UPDATE, DELETE ON case_tasks, case_notes, case_timeline TO xcloak_app;
GRANT USAGE, SELECT ON SEQUENCE case_tasks_id_seq, case_notes_id_seq, case_timeline_id_seq TO xcloak_app;
