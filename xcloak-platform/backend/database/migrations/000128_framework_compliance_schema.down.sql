-- Older releases create and use these tables at startup. Preserve existing records on rollback.
DROP INDEX IF EXISTS fce_controls_framework_idx;
