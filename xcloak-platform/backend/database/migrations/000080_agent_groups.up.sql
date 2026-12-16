CREATE UNIQUE INDEX agents_id_tenant_for_groups_idx ON agents (id, tenant_id);

CREATE TABLE agent_groups (
    id SERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name),
    UNIQUE (id, tenant_id)
);

CREATE TABLE agent_group_members (
    tenant_id BIGINT NOT NULL,
    group_id INTEGER NOT NULL,
    agent_id INTEGER NOT NULL,
    PRIMARY KEY (group_id, agent_id),
    FOREIGN KEY (group_id, tenant_id) REFERENCES agent_groups(id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (agent_id, tenant_id) REFERENCES agents(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX agent_group_members_agent_idx ON agent_group_members (agent_id, tenant_id);

ALTER TABLE agent_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_groups FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_group_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_group_members FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON agent_groups
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint);
CREATE POLICY tenant_isolation ON agent_group_members
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_groups, agent_group_members TO xcloak_app;
GRANT USAGE, SELECT ON SEQUENCE agent_groups_id_seq TO xcloak_app;
