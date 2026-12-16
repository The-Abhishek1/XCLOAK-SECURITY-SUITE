package services

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
)

// UpdateIncidentStatus changes the status of an incident, scoped to
// tenantID — enforced here too (not just the API-layer pre-check in
// api/incident_update.go) so this function is safe to call from anywhere,
// not just call sites that remember to check ownership first.
func UpdateIncidentStatus(id int, status string, tenantID int) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			UPDATE incidents SET status = $1::varchar,
			    resolved_at = CASE WHEN $1::varchar IN ('resolved','closed') THEN COALESCE(resolved_at, NOW()) END,
			    mttr_seconds = CASE WHEN $1::varchar IN ('resolved','closed') THEN
			        GREATEST(0, EXTRACT(EPOCH FROM (COALESCE(resolved_at, NOW()) - (created_at AT TIME ZONE 'UTC'))))::bigint END
			WHERE id = $2 AND tenant_id = $3 RETURNING id
		`, status, id, tenantID).Scan(&id)
	})
}

// AddIncidentEvent appends a timestamped event/note to an incident's
// timeline, scoped to tenantID for the same reason as UpdateIncidentStatus.
func AddIncidentEvent(incidentID int, eventType, details, _ string, tenantID int) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		var eventID int
		return tx.QueryRow(`
			INSERT INTO incident_events (incident_id, event_type, details, tenant_id)
			SELECT id, $2, $3, tenant_id FROM incidents WHERE id = $1 AND tenant_id = $4 RETURNING id
		`, incidentID, eventType, details, tenantID).Scan(&eventID)
	})
}
