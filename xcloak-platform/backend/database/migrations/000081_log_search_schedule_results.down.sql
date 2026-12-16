ALTER TABLE scheduled_log_searches
    DROP COLUMN last_error,
    DROP COLUMN last_total,
    DROP COLUMN log_source,
    DROP COLUMN agent_id;
