package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

func GetAgentSummary(agentID string, tenantID int) (*models.AgentSummary, error) {
	var summary models.AgentSummary
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT a.id, COALESCE(a.hostname,''), COALESCE(a.status,''), a.last_seen,
			       (SELECT COUNT(*) FROM endpoint_processes WHERE agent_id=a.id AND tenant_id=a.tenant_id),
			       (SELECT COUNT(*) FROM endpoint_connections WHERE agent_id=a.id AND tenant_id=a.tenant_id),
			       (SELECT COUNT(*) FROM endpoint_services WHERE agent_id=a.id AND tenant_id=a.tenant_id),
			       (SELECT COUNT(*) FROM endpoint_packages WHERE agent_id=a.id AND tenant_id=a.tenant_id),
			       (SELECT COUNT(*) FROM endpoint_users WHERE agent_id=a.id AND tenant_id=a.tenant_id)
			FROM agents a WHERE a.id=$1 AND a.tenant_id=$2`, agentID, tenantID).Scan(
			&summary.AgentID, &summary.Hostname, &summary.Status, &summary.LastSeen,
			&summary.Processes, &summary.Connections, &summary.Services, &summary.Packages, &summary.Users)
	})
	if err != nil {
		return nil, err
	}
	return &summary, nil
}
