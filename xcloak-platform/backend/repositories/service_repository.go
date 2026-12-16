package repositories

import (
	"context"
	"database/sql"
	"encoding/json"

	"xcloak-platform/models"
)

func SaveServices(ctx context.Context, agentID, tenantID int, services []models.Service) error {
	data, err := json.Marshal(services)
	if err != nil {
		return err
	}
	return replaceAgentSnapshot(ctx, "endpoint_services", agentID, tenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			WITH receipt AS (
			    UPDATE agents SET service_snapshot_at=clock_timestamp()
			    WHERE id=$1 AND tenant_id=$2 RETURNING service_snapshot_at
			)
			INSERT INTO endpoint_services
			    (agent_id, tenant_id, service_name, service_state, display_name, start_mode, collected_at)
			SELECT $1,$2,r.service_name,r.service_state,r.display_name,r.start_mode,
			       receipt.service_snapshot_at AT TIME ZONE 'UTC'
			FROM receipt CROSS JOIN jsonb_to_recordset($3::jsonb)
			    AS r(service_name text, service_state text, display_name text, start_mode text)
		`, agentID, tenantID, string(data))
		return err
	})
}
