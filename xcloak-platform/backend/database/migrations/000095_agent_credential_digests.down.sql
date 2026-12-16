DO $migration$
BEGIN
    RAISE EXCEPTION 'Agent credential digests cannot be reversed. Restore the pre-upgrade database backup and matching backend release.';
END
$migration$;
