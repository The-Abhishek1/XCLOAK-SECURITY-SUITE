package services

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

type LogSearchParams struct {
	Query      string    // KQL-lite free-text + field filters
	AgentID    int       // 0 = all agents
	From       time.Time // zero = unset
	To         time.Time // zero = unset
	Severity   string    // filter on parsed_fields->>'severity'
	LogSource  string    // filter on log_source
	Limit      int       // default 200, max 1000
	Page       int       // 0-based
	SnapshotID *int64    // optional upper receipt ID from the first page
	TenantID   int
	CountOnly  bool
	Viewer     bool
	Context    context.Context
}

type LogSearchResult struct {
	Logs         []models.Log `json:"logs"`
	Total        int          `json:"total"`
	Page         int          `json:"page"`
	HasMore      bool         `json:"has_more"`
	From         time.Time    `json:"from"`
	To           time.Time    `json:"to"`
	SnapshotID   int64        `json:"snapshot_id,string"`
	MetadataOnly bool         `json:"metadata_only"`
}

// SearchLogs executes the operator query against the authoritative receipt store.
func SearchLogs(p LogSearchParams) (*LogSearchResult, error) {
	if p.Limit <= 0 {
		p.Limit = 200
	}
	if p.Limit > 1000 {
		p.Limit = 1000
	}
	if p.Page < 0 {
		p.Page = 0
	}

	// Build WHERE clause.
	whereParts := []string{}
	var args []interface{}

	args = append(args, p.TenantID)
	whereParts = append(whereParts, "l.tenant_id = $1")
	// Legacy rows can carry a tenant default that disagrees with their
	// enrolled agent. Require both identities to agree for assigned rows.
	whereParts = append(whereParts, `(l.agent_id IS NULL OR EXISTS (
		SELECT 1 FROM agents a WHERE a.id = l.agent_id AND a.tenant_id = l.tenant_id))`)

	if p.SnapshotID != nil {
		args = append(args, *p.SnapshotID)
		whereParts = append(whereParts, fmt.Sprintf("l.id <= $%d", len(args)))
	}

	if p.AgentID > 0 {
		args = append(args, p.AgentID)
		whereParts = append(whereParts, fmt.Sprintf("l.agent_id = $%d", len(args)))
	}

	if !p.From.IsZero() {
		args = append(args, p.From)
		whereParts = append(whereParts, fmt.Sprintf("l.collected_at >= ($%d::timestamptz AT TIME ZONE 'UTC')", len(args)))
	}
	if !p.To.IsZero() {
		args = append(args, p.To)
		whereParts = append(whereParts, fmt.Sprintf("l.collected_at < ($%d::timestamptz AT TIME ZONE 'UTC')", len(args)))
	}

	if p.Severity != "" {
		args = append(args, p.Severity)
		expr := "(l.parsed_fields->>'severity')"
		if p.Viewer {
			expr = viewerFieldExpression("'severity'")
		}
		whereParts = append(whereParts, fmt.Sprintf("lower(%s) = lower($%d)", expr, len(args)))
	}
	if p.LogSource != "" {
		args = append(args, literalLogSearchPattern(p.LogSource))
		whereParts = append(whereParts, fmt.Sprintf("l.log_source ILIKE $%d ESCAPE chr(92)", len(args)))
	}

	predicate, args, err := compileLogQueryForRole(p.Query, args, p.Viewer)
	if err != nil {
		return nil, err
	}
	if predicate != "" {
		whereParts = append(whereParts, predicate)
	}
	baseQuery := "FROM endpoint_logs l WHERE " + strings.Join(whereParts, " AND ")

	// Count (for pagination).
	var total int
	var snapshotID int64
	countSQL := "SELECT COUNT(*), COALESCE(MAX(l.id), 0) " + baseQuery // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
	if p.CountOnly {
		countSQL = "SELECT COUNT(*), 0 " + baseQuery
	}

	// Results.
	offset := int64(p.Page) * int64(p.Limit)
	args = append(args, p.Limit, offset)
	// #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
	dataSQL := fmt.Sprintf(`
		SELECT l.id, COALESCE(l.agent_id, 0), COALESCE(l.log_source, ''), COALESCE(l.log_message, ''),
		       COALESCE(l.parsed_fields::text, '{}'), l.collected_at AT TIME ZONE 'UTC'
		%s
		ORDER BY l.collected_at DESC, l.id DESC
		LIMIT $%d OFFSET $%d
	`, baseQuery, len(args)-1, len(args))

	logs := []models.Log{}
	ctx := p.Context
	if ctx == nil {
		ctx = context.Background()
	}
	err = database.WithTenantTx(ctx, p.TenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, countSQL, args[:len(args)-2]...).Scan(&total, &snapshotID); err != nil {
			return err
		}

		if p.CountOnly {
			return nil
		}
		rows, err := tx.QueryContext(ctx, dataSQL, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var l models.Log
			if err := rows.Scan(&l.ID, &l.AgentID, &l.LogSource, &l.LogMessage,
				&l.ParsedFields, &l.CollectedAt); err != nil {
				return err
			}
			if p.Viewer {
				l.LogMessage = RestrictedLogMessage
				l.ParsedFields = ViewerLogFields(l.ParsedFields)
			}
			logs = append(logs, l)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if p.SnapshotID != nil {
		snapshotID = *p.SnapshotID
	}

	return &LogSearchResult{
		Logs:    logs,
		Total:   total,
		Page:    p.Page,
		HasMore: offset+int64(len(logs)) < int64(total),
		From:    p.From, To: p.To, SnapshotID: snapshotID, MetadataOnly: p.Viewer,
	}, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Export
// ─────────────────────────────────────────────────────────────────────────────

func EncodeLogExport(format string, result *LogSearchResult, query string) ([]byte, error) {
	switch format {
	case "json":
		return json.MarshalIndent(result.Logs, "", "  ")
	case "snapshot":
		return json.MarshalIndent(struct {
			Query      string    `json:"query"`
			ExportedAt time.Time `json:"exported_at"`
			*LogSearchResult
		}{query, time.Now().UTC(), result}, "", "  ")
	case "ndjson":
		var output bytes.Buffer
		encoder := json.NewEncoder(&output)
		for _, log := range result.Logs {
			if err := encoder.Encode(log); err != nil {
				return nil, err
			}
		}
		return output.Bytes(), nil
	case "csv":
		return encodeLogCSV(result.Logs)
	}
	return nil, ErrInvalidLogQuery
}

func encodeLogCSV(logs []models.Log) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"id", "agent_id", "log_source", "timestamp", "log_message", "user", "src_ip", "dst_ip", "event_id", "severity"}); err != nil {
		return nil, err
	}
	for _, l := range logs {
		var fields map[string]any
		_ = json.Unmarshal([]byte(l.ParsedFields), &fields) // #nosec G104 -- error is intentionally ignored at this call site
		row := []string{fmt.Sprint(l.ID), fmt.Sprint(l.AgentID), l.LogSource, l.CollectedAt.Format(time.RFC3339Nano), l.LogMessage}
		for _, key := range []string{"user", "src_ip", "dst_ip", "event_id", "severity"} {
			value, _ := fields[key].(string)
			row = append(row, value)
		}
		for i, value := range row {
			trimmed := strings.TrimLeft(value, " \t\r\n")
			if strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") ||
				(len(trimmed) > 0 && strings.ContainsRune("=+-@", rune(trimmed[0]))) {
				row[i] = "'" + value
			}
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// ─────────────────────────────────────────────────────────────────────────────
// Log statistics
// ─────────────────────────────────────────────────────────────────────────────

type LogStats struct {
	TotalLogs     int                      `json:"total_logs"`
	ByAgent       []map[string]interface{} `json:"by_agent"`
	BySource      []map[string]interface{} `json:"by_source"`
	HourlyVolume  []map[string]interface{} `json:"hourly_volume"`
	RetentionDays int                      `json:"retention_days"`
}

func GetLogStats(tenantID int) (*LogStats, error) {
	stats := &LogStats{
		ByAgent:      []map[string]interface{}{},
		BySource:     []map[string]interface{}{},
		HourlyVolume: []map[string]interface{}{},
	}

	if err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		// Total count.
		if err := tx.QueryRow(`
			SELECT COUNT(*) FROM endpoint_logs l
			JOIN agents a ON a.id = l.agent_id WHERE a.tenant_id = $1
		`, tenantID).Scan(&stats.TotalLogs); err != nil {
			return err
		}

		// By agent (top 10).
		if rows, err := tx.Query(`
			SELECT a.hostname, a.id, COUNT(*) AS cnt
			FROM endpoint_logs l
			JOIN agents a ON a.id = l.agent_id
			WHERE a.tenant_id = $1
			AND l.collected_at > NOW() - INTERVAL '24 hours'
			GROUP BY a.id, a.hostname
			ORDER BY cnt DESC LIMIT 10
		`, tenantID); err == nil {
			for rows.Next() {
				var hostname string
				var agentID, cnt int
				if rows.Scan(&hostname, &agentID, &cnt) == nil {
					stats.ByAgent = append(stats.ByAgent, map[string]interface{}{
						"hostname": hostname, "agent_id": agentID, "count": cnt,
					})
				}
			}
			rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// By log source (top 10).
		if rows2, err := tx.Query(`
			SELECT l.log_source, COUNT(*) AS cnt
			FROM endpoint_logs l
			JOIN agents a ON a.id = l.agent_id
			WHERE a.tenant_id = $1 AND l.collected_at > NOW() - INTERVAL '24 hours'
			GROUP BY l.log_source ORDER BY cnt DESC LIMIT 10
		`, tenantID); err == nil {
			defer rows2.Close()
			for rows2.Next() {
				var src string
				var cnt int
				if rows2.Scan(&src, &cnt) == nil {
					stats.BySource = append(stats.BySource, map[string]interface{}{
						"source": src, "count": cnt,
					})
				}
			}
		}

		// Hourly volume (last 24 hours).
		if rows3, err := tx.Query(`
			SELECT date_trunc('hour', l.collected_at) AS hour, COUNT(*) AS cnt
			FROM endpoint_logs l
			JOIN agents a ON a.id = l.agent_id
			WHERE a.tenant_id = $1 AND l.collected_at > NOW() - INTERVAL '24 hours'
			GROUP BY hour ORDER BY hour
		`, tenantID); err == nil {
			defer rows3.Close()
			for rows3.Next() {
				var hour time.Time
				var cnt int
				if rows3.Scan(&hour, &cnt) == nil {
					stats.HourlyVolume = append(stats.HourlyVolume, map[string]interface{}{
						"hour": hour, "count": cnt,
					})
				}
			}
		}

		// Retention policy.
		if err := tx.QueryRow(`
			SELECT COALESCE(retention_days, 90) FROM log_retention_policies WHERE tenant_id = $1
		`, tenantID).Scan(&stats.RetentionDays); err != nil && stats.RetentionDays == 0 {
			stats.RetentionDays = 90
		}
		return nil
	}); err != nil {
		return stats, err
	}
	if stats.RetentionDays == 0 {
		stats.RetentionDays = 90
	}

	return stats, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Saved searches
// ─────────────────────────────────────────────────────────────────────────────

type SavedLogSearch struct {
	ID                int             `json:"id"`
	Name              string          `json:"name"`
	Query             string          `json:"query"`
	Filters           json.RawMessage `json:"filters"`
	TimeRange         string          `json:"time_range"`
	CreatedBy         string          `json:"created_by,omitempty"`
	SharedWithViewers bool            `json:"shared_with_viewers"`
	TenantID          int             `json:"tenant_id"`
	RunCount          int             `json:"run_count"`
	LastRunAt         *time.Time      `json:"last_run_at"`
	CreatedAt         time.Time       `json:"created_at"`
}

func SaveLogSearch(s SavedLogSearch, tenantID int) (*SavedLogSearch, error) {
	filters := s.Filters
	if filters == nil {
		filters = json.RawMessage("{}")
	}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO saved_log_searches (name, query, filters, time_range, created_by, tenant_id, shared_with_viewers)
			VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at
		`, s.Name, s.Query, filters, s.TimeRange, s.CreatedBy, tenantID, s.SharedWithViewers).
			Scan(&s.ID, &s.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	s.TenantID = tenantID
	return &s, nil
}

const savedLogSearchColumns = `id, name, query, filters, time_range, created_by,
	run_count, last_run_at, created_at, shared_with_viewers`

func scanSavedLogSearch(row interface{ Scan(...any) error }, tenantID int) (SavedLogSearch, error) {
	s := SavedLogSearch{TenantID: tenantID}
	err := row.Scan(&s.ID, &s.Name, &s.Query, &s.Filters, &s.TimeRange, &s.CreatedBy,
		&s.RunCount, &s.LastRunAt, &s.CreatedAt, &s.SharedWithViewers)
	return s, err
}

func GetSavedLogSearches(tenantID int, viewer bool) ([]SavedLogSearch, error) {
	searches := []SavedLogSearch{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT `+savedLogSearchColumns+`
			FROM saved_log_searches WHERE tenant_id=$1 AND (NOT $2 OR shared_with_viewers)
			ORDER BY created_at DESC, id DESC
		`, tenantID, viewer)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			s, err := scanSavedLogSearch(rows, tenantID)
			if err != nil {
				return err
			}
			if viewer {
				if ValidateSharedLogQuery(s.Query) != nil {
					continue
				}
				s.CreatedBy = ""
			}
			searches = append(searches, s)
		}
		return rows.Err()
	})
	return searches, err
}

func SetSavedLogSearchVisibility(ctx context.Context, tenantID, id int, share bool) (SavedLogSearch, error) {
	var result SavedLogSearch
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if share {
			var query string
			if err := tx.QueryRowContext(ctx, `SELECT query FROM saved_log_searches WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, id).Scan(&query); err != nil {
				return err
			}
			if err := ValidateSharedLogQuery(query); err != nil {
				return err
			}
		}
		var err error
		result, err = scanSavedLogSearch(tx.QueryRowContext(ctx, `
			UPDATE saved_log_searches SET shared_with_viewers=$3 WHERE tenant_id=$1 AND id=$2
			RETURNING `+savedLogSearchColumns, tenantID, id, share), tenantID)
		return err
	})
	return result, err
}

func DeleteSavedLogSearch(id string, tenantID int) error {
	var affected int64
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tag, err := tx.Exec(`
			DELETE FROM saved_log_searches WHERE id=$1 AND tenant_id=$2
		`, id, tenantID)
		if err != nil {
			return err
		}
		affected, err = tag.RowsAffected()
		return err
	})
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("not found")
	}
	return nil
}

func IncrementSearchRunCount(id, tenantID int) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			UPDATE saved_log_searches SET run_count = run_count+1, last_run_at=NOW() WHERE id=$1 AND tenant_id=$2
		`, id, tenantID)
		return err
	})
}

// GetSavedLogSearchByID fetches a single saved search by ID, scoped to tenantID.
// Replaces the O(N) linear scan in RunSavedLogSearch.
func GetSavedLogSearchByID(id string, tenantID int) (*SavedLogSearch, error) {
	var saved SavedLogSearch
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		var err error
		saved, err = scanSavedLogSearch(tx.QueryRow(`
			SELECT `+savedLogSearchColumns+` FROM saved_log_searches WHERE id=$1 AND tenant_id=$2
		`, id, tenantID), tenantID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Retention policy
// ─────────────────────────────────────────────────────────────────────────────

func GetRetentionDays(tenantID int) int {
	var days int
	if err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT retention_days FROM log_retention_policies WHERE tenant_id=$1
		`, tenantID).Scan(&days)
	}); err != nil {
		return 0
	}
	if days == 0 {
		return 90
	}
	return days
}

func SetRetentionDays(tenantID, days int) error {
	if days < 1 || days > 730 {
		return fmt.Errorf("retention_days must be between 1 and 730")
	}
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO log_retention_policies (tenant_id, retention_days, updated_at)
			VALUES ($1,$2,NOW())
			ON CONFLICT (tenant_id) DO UPDATE SET retention_days=$2, updated_at=NOW()
		`, tenantID, days)
		return err
	})
}

// EnsureNextMonthPartition runs the shared partition maintenance from the
// scheduler. The manager also keeps the next three months ahead of ingestion.
func EnsureNextMonthPartition() {
	EnsureEndpointLogPartitions()
}

// ApplyRetentionPolicies deletes time-series rows older than each tenant's
// configured retention window, then drops any monthly endpoint_logs partitions
// that are now fully empty. Called from StartScheduler nightly.
func ApplyRetentionPolicies() {
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil {
		return
	}
	for _, tenantID := range tenantIDs {
		applyRetentionForTenant(tenantID, GetRetentionDays(tenantID))
	}

	// After all per-tenant DELETEs, reclaim partitions that are now fully empty.
	pruneEmptyEndpointLogsPartitions()
}

// applyRetentionForTenant purges all time-series tables for one tenant.
// Each table is purged in 1 000-row batches to cap lock duration.
func applyRetentionForTenant(tenantID, days int) {
	const batchSize = 1000

	// endpoint_logs — drop whole monthly partitions older than the retention
	// cutoff (O(1) vs batched DELETE). Falls through to DELETE on the
	// legacy/default partition which may not have month boundaries.
	cutoff := time.Now().AddDate(0, 0, -days)
	dropEndpointLogsPartitionsBefore(tenantID, cutoff, batchSize)

	// Tables with a direct tenant_id column.
	type directTable struct {
		name    string
		timeCol string
	}
	tables := []directTable{
		{"agent_log_receipts", "created_at"},
		{"network_connections", "created_at"},
		{"network_anomalies", "detected_at"},
		{"audit_events", "created_at"},
		{"behavioral_findings", "scored_at"},
		{"sigma_matches", "matched_at"},
		{"mdm_commands", "queued_at"},
	}
	for _, t := range tables {
		tbl, col := t.name, t.timeCol
		deleteInBatches(batchSize, func() (int64, error) {
			var affected int64
			err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
				r, err := tx.Exec(
					`DELETE FROM `+tbl+` WHERE ctid IN (`+ // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
						`SELECT ctid FROM `+tbl+
						` WHERE tenant_id = $1`+
						` AND `+col+` < NOW() - ($2 * INTERVAL '1 day')`+
						` LIMIT $3)`,
					tenantID, days, batchSize,
				)
				if err != nil {
					return err
				}
				affected, err = r.RowsAffected()
				return err
			})
			return affected, err
		})
	}
}

// validPartName ensures endpoint_logs partition names from pg_class are safe
// to use in DDL. While relname comes from the system catalog, validating it
// defends against catalog corruption and makes the DDL intent explicit.
var validPartName = regexp.MustCompile(`^endpoint_logs_\d{4}_\d{2}$`)

// dropEndpointLogsPartitionsBefore removes expired rows for tenantID from
// monthly partitions older than cutoff. The actual partition DROP is deferred
// to pruneEmptyEndpointLogsPartitions (called from ApplyRetentionPolicies after
// all tenants have been processed) so we only DROP a partition once it is
// completely empty across every tenant.
func dropEndpointLogsPartitionsBefore(tenantID int, cutoff time.Time, batchSize int) {
	// Per-tenant targeted DELETE from each old partition. The partition-name
	// lookup is schema catalog metadata (pg_inherits/pg_class), not tenant
	// data, so it needs no tenant scoping.
	rows, err := database.DB.Query(`
		SELECT c.relname
		FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		WHERE i.inhparent = 'endpoint_logs'::regclass
		  AND c.relname ~ '^endpoint_logs_\d{4}_\d{2}$'
		  AND to_date(substring(c.relname FROM '\d{4}_\d{2}$'), 'YYYY_MM')
		      + INTERVAL '1 month' <= $1
	`, cutoff)
	var partNames []string
	if err == nil {
		for rows.Next() {
			var partName string
			if rows.Scan(&partName) != nil {
				continue
			}
			if !validPartName.MatchString(partName) {
				continue
			}
			partNames = append(partNames, partName)
		}
		if err := rows.Close(); err != nil {
			return
		}
	}

	if len(partNames) > 0 {
		if err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
			for _, partName := range partNames {
				if _, err := tx.Exec(`DELETE FROM `+partName+` WHERE tenant_id = $1`, tenantID); err != nil { // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
					return err
				}
			}
			return nil
		}); err != nil {
			return
		}
	}

	// Batched DELETE fallback for the legacy/default partition and any rows
	// that slipped through before the partition schema was in place.
	deleteInBatches(batchSize, func() (int64, error) {
		var affected int64
		err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
			r, err := tx.Exec(`
				DELETE FROM endpoint_logs
				WHERE ctid IN (
					SELECT ctid FROM endpoint_logs
					WHERE tenant_id = $1
					  AND collected_at < $2
					LIMIT $3
				)
			`, tenantID, cutoff, batchSize)
			if err != nil {
				return err
			}
			affected, err = r.RowsAffected()
			return err
		})
		return affected, err
	})
}

// deleteInBatches calls del() repeatedly until it deletes fewer than
// batchSize rows, indicating the backlog is clear. Stops on error.
func deleteInBatches(batchSize int, del func() (int64, error)) {
	for {
		n, err := del()
		if err != nil || n < int64(batchSize) {
			return
		}
	}
}

// pruneEmptyEndpointLogsPartitions drops monthly endpoint_logs partitions that
// are fully empty. This runs after ApplyRetentionPolicies has done per-tenant
// DELETEs on all partitions, so a partition that held only expired data across
// every tenant will be caught here and reclaimed at the OS level.
//
// Safety: we verify emptiness with EXISTS just before DROP, and we validate the
// partition name against a regex before using it in DDL — the name comes from
// pg_class but we are defensive against catalog anomalies.
func pruneEmptyEndpointLogsPartitions() {
	// No-op when endpoint_logs is not partitioned.
	var relkind string
	if err := database.DB.QueryRow(
		`SELECT relkind FROM pg_class
		 WHERE relname='endpoint_logs' AND relnamespace='public'::regnamespace`,
	).Scan(&relkind); err != nil || relkind != "p" {
		return
	}

	rows, err := database.DB.Query(`
		SELECT c.relname
		FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		WHERE i.inhparent = 'public.endpoint_logs'::regclass
		  AND c.relname ~ '^endpoint_logs_\d{4}_\d{2}$'
		  AND c.relname < $1
		ORDER BY c.relname
	`, "endpoint_logs_"+time.Now().UTC().Format("2006_01"))
	if err != nil {
		return
	}
	defer rows.Close()

	for rows.Next() {
		var partName string
		if rows.Scan(&partName) != nil {
			continue
		}
		if !validPartName.MatchString(partName) {
			slog.Warn("unexpected partition name — skipping DROP check", "partition", partName)
			continue
		}

		if err := dropEmptyEndpointLogsPartition(partName); err != nil {
			slog.Warn("failed to drop empty partition", "partition", partName, "err", err)
		}
	}
}

// dropEmptyEndpointLogsPartition receives a validated partition name from the
// catalog. Lock the parent through the emptiness check and drop so that a
// concurrent writer cannot land in a partition between those operations.
func dropEmptyEndpointLogsPartition(partName string) error {
	tx, err := database.MigrationDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '1s'; SET LOCAL row_security = off; LOCK TABLE ONLY public.endpoint_logs IN ACCESS EXCLUSIVE MODE`); err != nil {
		return err
	}

	var hasRows bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM public.` + partName + `)`).Scan(&hasRows); err != nil || hasRows { // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
		return err
	}
	if _, err := tx.Exec(`DROP TABLE public.` + partName); err != nil {
		return err
	}
	return tx.Commit()
}
