package repositories

import (
	"context"
	"database/sql"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// GetReplayLogs returns recent tenant logs in a deterministic order. The SQL
// strips oversized messages before returning rows to the application.
func GetReplayLogs(ctx context.Context, tenantID int, since, until time.Time, limit int) ([]models.Log, int, bool, error) {
	logs := make([]models.Log, 0, limit)
	skipped := 0
	limited := false
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT COALESCE(log_source, ''),
			       CASE WHEN octet_length(COALESCE(log_message, '')) <= 16384 THEN COALESCE(log_message, '') END,
			       CASE WHEN octet_length(COALESCE(parsed_fields::text, '{}')) <= 32768 THEN COALESCE(parsed_fields::text, '{}') END
			FROM endpoint_logs
			WHERE tenant_id = $1 AND collected_at BETWEEN ($2::timestamptz AT TIME ZONE 'UTC') AND ($3::timestamptz AT TIME ZONE 'UTC')
			ORDER BY collected_at DESC, id DESC LIMIT $4
		`, tenantID, since, until, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(logs)+skipped == limit {
				limited = true
				break
			}
			var log models.Log
			var message, fields sql.NullString
			if err := rows.Scan(&log.LogSource, &message, &fields); err != nil {
				return err
			}
			if !message.Valid || !fields.Valid {
				skipped++
				continue
			}
			log.LogMessage, log.ParsedFields = message.String, fields.String
			logs = append(logs, log)
		}
		return rows.Err()
	})
	return logs, skipped, limited, err
}

// PostSaveHook is called after a successful SaveLogs commit.
// Injected from main.go to avoid the repositories → services import cycle.
var PostSaveHook func(logs []models.Log)

// SaveLogs inserts log lines with their normalised parsed_fields JSON.
// The parsed_fields column is populated by the normalizer in log_service.go
// before this function is called.
func SaveLogs(ctx context.Context, logs []models.Log) ([]models.Log, error) {
	return saveLogs(ctx, logs, nil)
}

func SaveSourceLogs(ctx context.Context, logs []models.Log, sourceID int) ([]models.Log, error) {
	return saveLogs(ctx, logs, &sourceID)
}

func saveLogs(ctx context.Context, logs []models.Log, sourceID *int) ([]models.Log, error) {
	if len(logs) == 0 {
		return nil, nil
	}

	saved := make([]models.Log, 0, len(logs))
	// A batch is always from one agent/source, so it always belongs to one
	// tenant — every caller (ReceiveLogs, IngestLogs, syslog receiver,
	// mobile ingest) already sets TenantID identically across the whole
	// slice, so the first entry's tenant scopes the whole transaction.
	err := database.WithTenantTx(ctx, logs[0].TenantID, func(tx *sql.Tx) error {
		// Stream cursors advance by log ID. Serialize writes for one endpoint
		// so a later batch cannot commit while an earlier ID is still pending.
		const endpointLogLock = 17241
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1, $2)", endpointLogLock, logs[0].AgentID); err != nil {
			return err
		}
		if sourceID != nil {
			var id int
			err := tx.QueryRowContext(ctx, `
				UPDATE log_sources
				SET event_count = event_count + $4, last_event = clock_timestamp()
				WHERE id = $1 AND tenant_id = $2 AND agent_id = $3 AND enabled
				  AND EXISTS (SELECT 1 FROM agents WHERE id = $3 AND tenant_id = $2 AND machine_id LIKE 'logsource-%')
				  AND (SELECT COUNT(*) FROM log_sources WHERE agent_id = $3 AND tenant_id = $2) = 1
				RETURNING id
			`, *sourceID, logs[0].TenantID, logs[0].AgentID, len(logs)).Scan(&id)
			if err == sql.ErrNoRows {
				return ErrLogSourceUnavailable
			}
			if err != nil {
				return err
			}
		}
		for _, log := range logs {
			pf := log.ParsedFields
			if pf == "" {
				pf = "{}"
			}
			if len(log.ReceiptKey) != 0 {
				// Claim the receipt in the same transaction as its log row.
				receipt, err := tx.ExecContext(ctx, `
					INSERT INTO agent_log_receipts (tenant_id, agent_id, receipt_key)
					VALUES ($1, $2, $3) ON CONFLICT DO NOTHING
				`, log.TenantID, log.AgentID, log.ReceiptKey)
				if err != nil {
					return err
				}
				inserted, err := receipt.RowsAffected()
				if err != nil {
					return err
				}
				if inserted == 0 {
					continue
				}
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO endpoint_logs (agent_id, tenant_id, log_source, log_message, parsed_fields)
				VALUES ($1, $2, $3, $4, $5::jsonb)
			`, log.AgentID, log.TenantID, log.LogSource, log.LogMessage, pf); err != nil {
				return err
			}
			saved = append(saved, log)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Non-blocking ES indexing after the Postgres commit succeeds.
	if PostSaveHook != nil && len(saved) > 0 {
		go PostSaveHook(saved)
	}
	return saved, nil
}

// SearchLogs does a field-level search against parsed_fields JSONB.
// fieldName is a ParsedFields field (e.g. "src_ip", "user", "event_id").
// value supports exact match or contains match depending on the operator.
func SearchLogs(agentID, fieldName, value string, limit int) ([]models.Log, error) {
	if limit <= 0 {
		limit = 200
	}
	// Use Postgres JSONB operator ->> to extract the field, then ILIKE match.
	rows, err := database.DB.Query(`
		SELECT id, agent_id, log_source, log_message,
		       parsed_fields::text, collected_at
		FROM endpoint_logs
		WHERE ($1 = '' OR agent_id = $1::int)
		  AND parsed_fields ->> $2 ILIKE $3
		ORDER BY collected_at DESC
		LIMIT $4
	`, agentID, fieldName, "%"+value+"%", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.Log{}
	for rows.Next() {
		var l models.Log
		if err := rows.Scan(&l.ID, &l.AgentID, &l.LogSource, &l.LogMessage, &l.ParsedFields, &l.CollectedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
