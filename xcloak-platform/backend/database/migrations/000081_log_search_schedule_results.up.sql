ALTER TABLE scheduled_log_searches
    ADD COLUMN agent_id integer NOT NULL DEFAULT 0,
    ADD COLUMN log_source text NOT NULL DEFAULT '',
    ADD COLUMN last_total bigint,
    ADD COLUMN last_error text NOT NULL DEFAULT '';
