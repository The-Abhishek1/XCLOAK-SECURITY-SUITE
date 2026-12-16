package repositories

import (
	"context"
	"database/sql"
	"time"

	"xcloak-platform/database"
)

const (
	alertEvidenceWindow    = 15 * time.Minute
	alertEvidenceSideLimit = 25
)

type AlertEvidence struct {
	AgentID     int                `json:"agent_id"`
	AlertTime   time.Time          `json:"alert_time"`
	WindowStart time.Time          `json:"window_start"`
	WindowEnd   time.Time          `json:"window_end"`
	Events      []AlertEvidenceLog `json:"events"`
	Truncated   bool               `json:"truncated"`
}

type AlertEvidenceLog struct {
	ID          int       `json:"id"`
	Source      string    `json:"source"`
	Message     string    `json:"message"`
	CollectedAt time.Time `json:"collected_at"`
}

// GetAlertEvidence uses the alert's recorded host and time as its bounds.
// The two samples preserve both sides of the alert on a busy endpoint.
func GetAlertEvidence(ctx context.Context, tenantID, alertID int) (AlertEvidence, error) {
	result := AlertEvidence{Events: []AlertEvidenceLog{}}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(agent_id, 0), COALESCE(created_at AT TIME ZONE 'UTC', TIMESTAMPTZ 'epoch')
			FROM alerts WHERE id = $1 AND tenant_id = $2`, alertID, tenantID).Scan(&result.AgentID, &result.AlertTime); err != nil {
			return err
		}
		result.WindowStart = result.AlertTime.Add(-alertEvidenceWindow)
		result.WindowEnd = result.AlertTime.Add(alertEvidenceWindow)
		if result.AgentID <= 0 {
			return nil
		}

		before, err := readAlertEvidenceSide(ctx, tx, tenantID, result.AgentID, result.WindowStart, result.AlertTime, true)
		if err != nil {
			return err
		}
		after, err := readAlertEvidenceSide(ctx, tx, tenantID, result.AgentID, result.AlertTime, result.WindowEnd, false)
		if err != nil {
			return err
		}
		result.Truncated = len(before) > alertEvidenceSideLimit || len(after) > alertEvidenceSideLimit
		for i := min(len(before), alertEvidenceSideLimit) - 1; i >= 0; i-- {
			result.Events = append(result.Events, before[i])
		}
		result.Events = append(result.Events, after[:min(len(after), alertEvidenceSideLimit)]...)
		return nil
	})
	return result, err
}

func readAlertEvidenceSide(ctx context.Context, tx *sql.Tx, tenantID, agentID int, start, end time.Time, before bool) ([]AlertEvidenceLog, error) {
	query := `SELECT id, COALESCE(log_source, ''), LEFT(COALESCE(log_message, ''), 2048), collected_at AT TIME ZONE 'UTC'
		FROM endpoint_logs WHERE tenant_id = $1 AND agent_id = $2`
	if before {
		query += ` AND collected_at >= ($3::timestamptz AT TIME ZONE 'UTC') AND collected_at <= ($4::timestamptz AT TIME ZONE 'UTC')
			ORDER BY collected_at DESC, id DESC LIMIT $5`
	} else {
		query += ` AND collected_at > ($3::timestamptz AT TIME ZONE 'UTC') AND collected_at <= ($4::timestamptz AT TIME ZONE 'UTC')
			ORDER BY collected_at, id LIMIT $5`
	}
	rows, err := tx.QueryContext(ctx, query, tenantID, agentID, start, end, alertEvidenceSideLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []AlertEvidenceLog
	for rows.Next() {
		var event AlertEvidenceLog
		if err := rows.Scan(&event.ID, &event.Source, &event.Message, &event.CollectedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}
