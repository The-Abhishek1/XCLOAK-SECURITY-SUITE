package repositories

import (
	"context"
	"database/sql"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// GetEndpointConnectionsByTenant returns the most recent endpoint_connections
// rows for all agents in a tenant. These are the periodic socket-snapshot
// connections collected by the agent — used as a fallback / supplement when
// eBPF network_connect_events are not available.
func GetEndpointConnectionsByTenant(tenantID int, limit int) ([]models.ConnectEvent, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := database.DB.Query(`
		SELECT ec.agent_id, ec.protocol, ec.local_address, ec.remote_address,
		       ec.state, COALESCE(ec.collected_at AT TIME ZONE 'UTC', NOW()),
		       COALESCE(ec.process_name, '')
		FROM endpoint_connections ec
		WHERE ec.tenant_id = $1
		ORDER BY ec.collected_at DESC
		LIMIT $2
	`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ConnectEvent{}
	for rows.Next() {
		var ev models.ConnectEvent
		if err := rows.Scan(
			&ev.AgentID, &ev.Protocol, &ev.LocalAddress,
			&ev.RemoteAddress, &ev.State, &ev.CreatedAt,
			&ev.Comm,
		); err == nil {
			out = append(out, ev)
		}
	}
	return out, nil
}

// GetEndpointConnectionsUpdatedAt returns the latest collected_at timestamp
// for any endpoint_connection in the tenant (used to decide data freshness).
func GetEndpointConnectionsUpdatedAt(tenantID int) (time.Time, error) {
	var t time.Time
	err := database.DB.QueryRow(
		`SELECT MAX(collected_at) FROM endpoint_connections WHERE tenant_id=$1`, tenantID,
	).Scan(&t)
	return t, err
}

func SaveConnections(ctx context.Context, agentID, tenantID int, connections []models.Connection) error {
	return replaceAgentSnapshot(ctx, "endpoint_connections", agentID, tenantID, func(tx *sql.Tx) error {
		var receivedAt time.Time
		if err := tx.QueryRowContext(ctx, `
			UPDATE agents SET connection_snapshot_at=clock_timestamp()
			WHERE id=$1 AND tenant_id=$2 RETURNING connection_snapshot_at
		`, agentID, tenantID).Scan(&receivedAt); err != nil {
			return err
		}
		for _, c := range connections {
			_, err := tx.ExecContext(ctx, `
			INSERT INTO endpoint_connections
			  (agent_id, protocol, local_address, remote_address, state,
			   pid, process_name, process_path, tenant_id, collected_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::timestamptz AT TIME ZONE 'UTC')
		`,
				agentID, c.Protocol, c.LocalAddress, c.RemoteAddress, c.State,
				c.PID, c.ProcessName, c.ProcessPath,
				tenantID, receivedAt,
			)
			if err != nil {
				return err
			}
		}

		return nil
	})
}

// Search uses literal substrings over immutable socket fields. Asynchronous
// GeoIP enrichment can update display fields between reads.
const connectionSearchCondition = `($3::text = '' OR
	strpos(lower(protocol), lower($3)) > 0 OR strpos(lower(state), lower($3)) > 0 OR
	strpos(lower(local_address), lower($3)) > 0 OR strpos(lower(remote_address), lower($3)) > 0 OR
	strpos(lower(process_name), lower($3)) > 0 OR strpos(lower(process_path), lower($3)) > 0 OR
	strpos(pid::text, $3) > 0)`

func GetAgentConnectionSnapshot(ctx context.Context, agentID, tenantID int, query InventorySnapshotQuery) (models.ConnectionSnapshot, error) {
	page, rows, err := readInventorySnapshot[models.Connection](ctx, agentID, tenantID, query, inventorySnapshotSource{
		table: "endpoint_connections", columns: agentConnectionColumns, search: connectionSearchCondition,
		receipt: "GREATEST(a.connection_snapshot_at, summary.last_row)",
	})
	return models.ConnectionSnapshot{InventorySnapshotPage: page, Connections: rows}, err
}
