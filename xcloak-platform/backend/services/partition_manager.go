package services

import (
	"fmt"
	"log/slog"
	"time"

	"xcloak-platform/database"
)

const (
	partitionTable       = "endpoint_logs"
	partitionMonthsAhead = 3 // keep current + 3 future months pre-created
)

// EnsureEndpointLogPartitions idempotently creates monthly range partitions for
// endpoint_logs for the current month through partitionMonthsAhead months into
// the future.
//
// If a partition already exists (CREATE TABLE IF NOT EXISTS), the statement is
// a no-op so this is safe to call on every startup and on every daily tick.
//
// Why daily and not monthly: the partition for month M must exist BEFORE the
// first row of month M is inserted.  If we only ran on the 1st of each month
// and the job failed (DB hiccup, restart), rows would land in the DEFAULT
// partition (endpoint_logs_legacy) and defeat partition pruning for that month.
// Running daily gives 30+ retries before the deadline and keeps the window
// small enough to be invisible in Prometheus.
func EnsureEndpointLogPartitions() {
	now := time.Now().UTC()
	failed := 0

	for i := 0; i <= partitionMonthsAhead; i++ {
		t := now.AddDate(0, i, 0)

		// First instant of the month, last instant is the first of the next.
		monthStart := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
		monthEnd := monthStart.AddDate(0, 1, 0)

		// Naming convention matches migration 055: endpoint_logs_YYYY_MM
		partName := fmt.Sprintf("%s_%04d_%02d", partitionTable, t.Year(), int(t.Month()))

		// Partition name contains only digits and underscores — safe to embed.
		// IF NOT EXISTS makes this idempotent (PostgreSQL 14+, we target PG 16).
		sql := fmt.Sprintf( // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
			`CREATE TABLE IF NOT EXISTS %s PARTITION OF %s
			 FOR VALUES FROM ('%s') TO ('%s')`,
			partName,
			partitionTable,
			monthStart.Format("2006-01-02"),
			monthEnd.Format("2006-01-02"),
		)

		tx, err := database.MigrationDB.Begin()
		if err == nil {
			// Serialize partition DDL + REVOKE across concurrent startup routines
			// and HA backend replicas so PostgreSQL never hits XX000
			// "tuple concurrently updated" on pg_class.
			_, err = tx.Exec(`SELECT pg_advisory_xact_lock(73492101)`)
			if err == nil {
				var exists bool
				if scanErr := tx.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, partName).Scan(&exists); scanErr != nil {
					err = scanErr
				} else if !exists {
					_, err = tx.Exec(sql)
					if err == nil {
						_, err = tx.Exec("REVOKE SELECT, INSERT, UPDATE, DELETE ON " + partName + " FROM xcloak_app") // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
					}
				}
			}
			if err == nil {
				err = tx.Commit()
			} else {
				_ = tx.Rollback() // #nosec G104 -- error is intentionally ignored at this call site
			}
		}
		if err != nil {
			slog.Error("partition-manager: failed to ensure partition", "partition", partName, "err", err)
			failed++
		} else {
			slog.Debug("partition-manager: ensured partition", "partition", partName,
				"from", monthStart.Format("2006-01"), "to", monthEnd.Format("2006-01"))
		}
	}

	if failed > 0 {
		slog.Warn("partition-manager: some partitions could not be created — rows may land in DEFAULT partition", "failed", failed)
	}
}

// DropOldEndpointLogPartitions drops monthly partitions older than retainMonths.
// The dropped partition and all its rows are permanently deleted — call only
// after verifying that the data has been archived elsewhere if required.
//
// Not called by StartPartitionManager by default; invoke explicitly when you
// have a tested archival pipeline in place.
func DropOldEndpointLogPartitions(retainMonths int) {
	cutoff := time.Now().UTC().AddDate(0, -retainMonths, 0)
	cutoff = time.Date(cutoff.Year(), cutoff.Month(), 1, 0, 0, 0, 0, time.UTC)

	rows, err := database.DB.Query(`
		SELECT c.relname
		FROM   pg_inherits i
		JOIN   pg_class    p ON p.oid = i.inhparent
		JOIN   pg_class    c ON c.oid = i.inhrelid
		WHERE  p.relname = $1
		  AND  c.relname ~ $2
		  AND  c.relname <> $3
	`, partitionTable,
		fmt.Sprintf(`^%s_\d{4}_\d{2}$`, partitionTable),
		partitionTable+"_legacy",
	)
	if err != nil {
		slog.Error("partition-manager: drop scan failed", "err", err)
		return
	}
	defer rows.Close()

	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			continue
		}

		// Parse YYYY_MM suffix.
		var year, month int
		if _, err := fmt.Sscanf(name, partitionTable+"_%04d_%02d", &year, &month); err != nil {
			continue
		}
		partStart := time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC)
		if partStart.Before(cutoff) {
			if _, err := database.DB.Exec(fmt.Sprintf("DROP TABLE IF EXISTS %s", name)); err != nil {
				slog.Error("partition-manager: failed to drop partition", "partition", name, "err", err)
			} else {
				slog.Info("partition-manager: dropped old partition", "partition", name, "cutoff", cutoff.Format("2006-01"))
			}
		}
	}
}

// hasTimescaleDB reports whether the TimescaleDB extension is loaded in the
// connected PostgreSQL instance. Used only for startup logging.
func hasTimescaleDB() bool {
	var exists bool
	_ = database.DB.QueryRow( // #nosec G104 -- error is intentionally ignored at this call site
		`SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'timescaledb')`,
	).Scan(&exists)
	return exists
}

// StartPartitionManager launches the background partition pre-creation job.
// It runs once at startup (so missing partitions are fixed immediately after a
// deployment) and then daily thereafter.  The singleton advisory lock ensures
// only one replica runs the DDL at a time in a multi-replica deployment.
//
// endpoint_logs uses native PARTITION BY RANGE and is managed here regardless
// of whether TimescaleDB is present. The TimescaleDB migration converts
// endpoint_connections and endpoint_processes to hypertables independently.
func StartPartitionManager() {
	if hasTimescaleDB() {
		slog.Info("partition-manager: TimescaleDB detected — endpoint_connections and endpoint_processes are managed as hypertables")
	} else {
		slog.Info("partition-manager: TimescaleDB not available — only native partitioning active")
	}

	go func() {
		WithSingletonLock("partition_manager", EnsureEndpointLogPartitions)

		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			WithSingletonLock("partition_manager", EnsureEndpointLogPartitions)
		}
	}()
	slog.Info("partition-manager: started (pre-creating endpoint_logs partitions)")
}
