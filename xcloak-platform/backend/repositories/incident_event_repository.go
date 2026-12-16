package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

func CreateIncidentEvent(
	event models.IncidentEvent,
) error {

	_, err := database.DB.Exec(`
		INSERT INTO incident_events
		(
			incident_id,
			event_type,
			details
		)
		VALUES ($1,$2,$3)
	`,
		event.IncidentID,
		event.EventType,
		event.Details,
	)

	return err
}

func GetIncidentEvents(incidentID string, tenantID int) ([]models.IncidentEvent, error) {
	events := []models.IncidentEvent{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT e.id, e.incident_id, COALESCE(e.event_type,''), COALESCE(e.details,''), e.created_at AT TIME ZONE 'UTC'
			FROM incident_events e JOIN incidents i ON i.id = e.incident_id
			WHERE i.id = $1 AND i.tenant_id = $2 AND e.tenant_id = $2
			ORDER BY e.created_at, e.id`, incidentID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var event models.IncidentEvent
			if err := rows.Scan(&event.ID, &event.IncidentID, &event.EventType, &event.Details, &event.CreatedAt); err != nil {
				return err
			}
			events = append(events, event)
		}
		return rows.Err()
	})
	return events, err
}
