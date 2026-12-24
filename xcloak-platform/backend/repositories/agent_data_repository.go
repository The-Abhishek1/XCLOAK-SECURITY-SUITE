package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// GetProcessesByAgent returns the most recent 500 processes for an agent,
// including cmdline, exe_path, username, cpu and mem percentages.
func GetProcessesByAgent(agentID string) ([]models.Process, error) {

	return queryAgentSnapshot(agentID, `
		SELECT id, agent_id, pid,
		       COALESCE(ppid, 0),
		       process_name,
		       COALESCE(cmdline, ''),
		       COALESCE(username, ''),
		       COALESCE(cpu_percent, ''),
		       COALESCE(mem_percent, ''),
		       COALESCE(exe_path, ''),
		       collected_at
		FROM endpoint_processes
		WHERE agent_id = $1 AND tenant_id = $2
		ORDER BY id DESC
		LIMIT 500
	`, func(rows *sql.Rows) (models.Process, error) {
		var p models.Process
		err := rows.Scan(
			&p.ID, &p.AgentID, &p.PID, &p.PPID, &p.ProcessName,
			&p.Cmdline, &p.Username, &p.CPUPercent, &p.MemPercent,
			&p.ExePath, &p.CollectedAt,
		)
		return p, err
	})
}

const agentConnectionColumns = `id, agent_id, protocol, local_address, remote_address, state,
		       collected_at AT TIME ZONE 'UTC' AS collected_at,
		       pid, COALESCE(process_name,'') AS process_name, COALESCE(process_path,'') AS process_path,
		       COALESCE(country,'') AS country, COALESCE(country_code,'') AS country_code,
		       COALESCE(is_proxy,false) AS is_proxy`

// GetConnectionsByAgent returns the most recent 200 connections for an agent,
// including the process that owns each socket when available.
func GetConnectionsByAgent(agentID string) ([]models.Connection, error) {
	return queryAgentSnapshot(agentID, `
		SELECT `+agentConnectionColumns+`
		FROM endpoint_connections
		WHERE agent_id = $1 AND tenant_id = $2
		ORDER BY id DESC
		LIMIT 200
	`, func(rows *sql.Rows) (models.Connection, error) {
		var c models.Connection
		err := rows.Scan(
			&c.ID, &c.AgentID, &c.Protocol, &c.LocalAddress, &c.RemoteAddress, &c.State, &c.CollectedAt,
			&c.PID, &c.ProcessName, &c.ProcessPath,
			&c.Country, &c.CountryCode, &c.IsProxy,
		)
		return c, err
	})
}

// GetConnectionsByTenant returns the most recent connections across every
// agent in tenantID — for tenant-wide aggregate views (e.g. the attack-path
// graph) that need cross-agent reachability, not one agent's connection list.
func GetConnectionsByTenant(tenantID int) ([]models.Connection, error) {
	rows, err := database.DB.Query(`
		SELECT c.id, c.agent_id, c.protocol, c.local_address, c.remote_address, c.state, c.collected_at,
		       c.pid, COALESCE(c.process_name,''), COALESCE(c.process_path,''),
		       COALESCE(c.country,''), COALESCE(c.country_code,''), COALESCE(c.is_proxy,false)
		FROM endpoint_connections c
		JOIN agents a ON a.id = c.agent_id
		WHERE a.tenant_id = $1
		ORDER BY c.id DESC
		LIMIT 5000
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.Connection{}
	for rows.Next() {
		var c models.Connection
		if err := rows.Scan(
			&c.ID, &c.AgentID, &c.Protocol, &c.LocalAddress, &c.RemoteAddress, &c.State, &c.CollectedAt,
			&c.PID, &c.ProcessName, &c.ProcessPath,
			&c.Country, &c.CountryCode, &c.IsProxy,
		); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

// GetUsersByAgent returns all OS users for an agent.
func GetUsersByAgent(agentID string) ([]models.Users, error) {

	return queryAgentSnapshot(agentID, `
		SELECT id, agent_id, username, uid, shell, collected_at
		FROM endpoint_users
		WHERE agent_id = $1 AND tenant_id = $2
		ORDER BY uid ASC
	`, func(rows *sql.Rows) (models.Users, error) {
		var u models.Users
		err := rows.Scan(&u.ID, &u.AgentID, &u.Username, &u.UID, &u.Shell, &u.CollectedAt)
		return u, err
	})
}

// GetAgentPackagesList returns all packages for an agent (paginated to 500).
func GetAgentPackagesList(agentID string) ([]models.Package, error) {

	return queryAgentSnapshot(agentID, `
		SELECT id, agent_id, package_name, version, source, architecture, collected_at AT TIME ZONE 'UTC'
		FROM endpoint_packages
		WHERE agent_id = $1 AND tenant_id = $2
		ORDER BY package_name ASC
		LIMIT 500
	`, func(rows *sql.Rows) (models.Package, error) {
		var p models.Package
		err := rows.Scan(&p.ID, &p.AgentID, &p.PackageName, &p.Version, &p.Source, &p.Architecture, &p.CollectedAt)
		return p, err
	})
}

// replaceAgentSnapshot serializes a periodic and operator-requested collection
// for the same endpoint so readers only see one complete snapshot.
func replaceAgentSnapshot(ctx context.Context, table string, agentID, tenantID int, insert func(*sql.Tx) error) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var endpoint int
		if err := tx.QueryRowContext(ctx, "SELECT id FROM agents WHERE id=$1 AND tenant_id=$2 FOR UPDATE", agentID, tenantID).Scan(&endpoint); err != nil {
			return err
		}
		// The table name is a repository constant, never a request parameter.
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE agent_id=$1 AND tenant_id=$2", agentID, tenantID); err != nil { // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
			return err
		}
		return insert(tx)
	})
}

func queryAgentSnapshot[T any](agentID, query string, scan func(*sql.Rows) (T, error)) ([]T, error) {
	ctx := context.Background()
	result := []T{}
	err := withAgentInventoryTx(ctx, agentID, func(tx *sql.Tx, tenantID int) error {
		rows, err := tx.QueryContext(ctx, query, agentID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			row, err := scan(rows)
			if err != nil {
				return err
			}
			result = append(result, row)
		}
		return rows.Err()
	})
	return result, err
}

func withAgentInventoryTx(ctx context.Context, agentID any, run func(*sql.Tx, int) error) error {
	var tenantID int
	if err := database.DB.QueryRowContext(ctx, "SELECT resolve_agent_tenant($1)", agentID).Scan(&tenantID); err != nil {
		return err
	}
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error { return run(tx, tenantID) })
}
