DO $migration$
BEGIN
    RAISE EXCEPTION 'Mobile enrollment grant digests cannot be reversed. Restore the pre-upgrade database backup and matching backend release.';
END
$migration$;
