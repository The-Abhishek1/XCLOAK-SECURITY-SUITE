package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// GetIncidentByID fetches a single incident by its ID, scoped to tenantID —
// a request for another tenant's incident gets the same "not found" as a
// nonexistent one, so existence isn't leaked across tenants (matches
// GetAgentByID's pattern).
func GetIncidentByID(id string, tenantID int) (*models.Incident, error) {

	var i models.Incident

	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT i.id, COALESCE(i.agent_id,0), COALESCE(i.title,''), COALESCE(i.severity,''),
			       COALESCE(i.status,'open'), COALESCE(i.description,''), i.created_at AT TIME ZONE 'UTC',
			       i.tenant_id, COALESCE(a.hostname,'')
			FROM incidents i LEFT JOIN agents a ON a.id = i.agent_id AND a.tenant_id = i.tenant_id
			WHERE i.id = $1 AND i.tenant_id = $2
		`, id, tenantID).Scan(&i.ID, &i.AgentID, &i.Title, &i.Severity, &i.Status, &i.Description, &i.CreatedAt, &i.TenantID, &i.Hostname)
	})

	if err != nil {
		return nil, err
	}

	return &i, nil
}
