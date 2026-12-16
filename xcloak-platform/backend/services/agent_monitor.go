package services

import (
	"context"
	"database/sql"
	"log/slog"

	"xcloak-platform/database"
)

func MarkOfflineAgents() {
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil {
		slog.Warn("could not list tenants for agent status update", "err", err)
		return
	}
	ctx := context.Background()
	for _, tenantID := range tenantIDs {
		if err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE agents SET status = 'offline'
				WHERE tenant_id = $1 AND status IS DISTINCT FROM 'offline'
				  AND (last_seen IS NULL OR last_seen <= (NOW() AT TIME ZONE 'UTC') - ($2 * INTERVAL '1 second'))`,
				tenantID, int(agentOfflineAfter.Seconds()))
			return err
		}); err != nil {
			slog.Warn("agent status update failed", "tenant_id", tenantID, "err", err)
		}
	}
}
