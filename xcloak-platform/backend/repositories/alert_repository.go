package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// CreateAlert inserts the alert and returns its DB-assigned ID (0 if the
// fingerprint already existed and the insert was skipped) so callers —
// notably the WebSocket broadcast — can reference the real row instead of a
// zero value.
func CreateAlert(
	alert *models.Alert,
) (int, error) {

	// Resolve the owning tenant before opening the RLS transaction. The
	// detection engine only carries agent_id; this internal lookup doesn't
	// need to be RLS-scoped because agents.tenant_id is its own ground truth
	// — routed through the resolve_agent_tenant() SECURITY DEFINER function
	// since agents is itself RLS-protected and app.tenant_id can't be set
	// before this resolves it (same chicken-and-egg as the login lookup).
	var tenantID int
	if err := database.DB.QueryRow(
		`SELECT resolve_agent_tenant($1)`, alert.AgentID,
	).Scan(&tenantID); err != nil {
		return 0, err
	}

	if AlertExists(
		tenantID, alert.Fingerprint,
	) {

		return 0, nil
	}

	// WithTenantTx sets SET LOCAL app.tenant_id so the RLS WITH CHECK
	// policy validates the INSERT, catching any engine bug that mis-routes
	// an alert to the wrong tenant at the DB layer.
	var newID int
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO alerts
			(
				agent_id,
				severity,
				rule_name,
				fingerprint,
				mitre_tactic,
				mitre_technique,
				mitre_name,
				log_message,
				tenant_id
			)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			RETURNING id
		`,
			alert.AgentID,
			alert.Severity,
			alert.RuleName,
			alert.Fingerprint,
			alert.MitreTactic,
			alert.MitreTechnique,
			alert.MitreName,
			alert.LogMessage,
			tenantID,
		).Scan(&newID)
	})
	if err == nil {
		alert.TenantID = tenantID
	}

	return newID, err
}

const alertCols = `
	id, COALESCE(agent_id,0), COALESCE(severity,''), COALESCE(rule_name,''), COALESCE(fingerprint,''),
	COALESCE(mitre_tactic,''), COALESCE(mitre_technique,''), COALESCE(mitre_name,''),
	COALESCE(log_message,''), created_at, tenant_id,
	COALESCE(status,'open'),
	COALESCE(acknowledged_by,''),
	acknowledged_at,
	COALESCE(note,''),
	COALESCE(ai_summary,''),
	COALESCE(ai_action,''),
	ai_triaged_at,
	suppressed_until`

// GetAlerts returns open, non-snoozed alerts belonging to tenantID only.
// Use this from user-facing API paths; use GetAlertsPaginated for filtered queries.
func GetAlerts(tenantID int) ([]models.Alert, error) {
	return queryAlerts(tenantID, `
		SELECT `+alertCols+`
		FROM alerts
		WHERE tenant_id = $1
		  AND status = 'open'
		  AND (suppressed_until IS NULL OR suppressed_until < NOW())
		ORDER BY created_at DESC
	`, tenantID)
}

// GetAllAlerts returns every alert across every tenant. For internal
// background jobs (AI triage, compliance, risk scoring) — not for
// user-facing API responses, which must use GetAlerts(tenantID). Iterates
// tenants explicitly (RLS rejects a genuinely unscoped read as zero rows).
func GetAllAlerts() ([]models.Alert, error) {
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil {
		return nil, err
	}
	var all []models.Alert
	for _, tid := range tenantIDs {
		alerts, err := queryAlerts(tid, `
			SELECT `+alertCols+`
			FROM alerts
			WHERE tenant_id = $1
			ORDER BY created_at DESC
		`, tid)
		if err != nil {
			continue
		}
		all = append(all, alerts...)
	}
	return all, nil
}

// queryAlerts runs inside a tenant-scoped transaction when tenantID > 0 (the
// normal case — every user-facing caller has a real tenant). tenantID == 0
// is reserved for the handful of internal, deliberately cross-tenant
// background jobs (GetAllAlerts) that must see every tenant's rows.
func queryAlerts(tenantID int, query string, args ...interface{}) ([]models.Alert, error) {
	scan := func(rows *sql.Rows) ([]models.Alert, error) {
		alerts := []models.Alert{}
		for rows.Next() {
			var a models.Alert
			if err := rows.Scan(
				&a.ID, &a.AgentID, &a.Severity, &a.RuleName, &a.Fingerprint,
				&a.MitreTactic, &a.MitreTechnique, &a.MitreName,
				&a.LogMessage, &a.CreatedAt, &a.TenantID,
				&a.Status, &a.AcknowledgedBy, &a.AcknowledgedAt,
				&a.Note, &a.AISummary, &a.AIAction, &a.AITriagedAt,
				&a.SuppressedUntil,
			); err != nil {
				continue
			}
			alerts = append(alerts, a)
		}
		return alerts, rows.Err()
	}

	if tenantID <= 0 {
		rows, err := database.DB.Query(query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scan(rows)
	}

	var alerts []models.Alert
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		var scanErr error
		alerts, scanErr = scan(rows)
		return scanErr
	})
	return alerts, err
}

func AlertExists(
	tenantID int,
	fingerprint string,
) bool {

	var count int

	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT COUNT(*)
			FROM alerts
			WHERE
				tenant_id = $1
				AND fingerprint = $2
				AND created_at >
				NOW() - INTERVAL '10 minutes'
		`,
			tenantID, fingerprint,
		).Scan(&count)
	})

	if err != nil {
		return false
	}

	return count > 0
}
