package repositories

import (
	"context"
	"database/sql"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// SaveProcesses replaces the current process snapshot for an agent.
// The endpoint_processes table is a rolling snapshot (latest state), not a
// history table — so we delete and re-insert every collection cycle.
func SaveProcesses(ctx context.Context, agentID, tenantID int, processes []models.Process) error {
	if len(processes) == 0 {
		return nil
	}
	return replaceAgentSnapshot(ctx, "endpoint_processes", agentID, tenantID, func(tx *sql.Tx) error {
		var collectedAt time.Time
		if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&collectedAt); err != nil {
			return err
		}
		for _, p := range processes {
			_, err := tx.ExecContext(ctx, `
			INSERT INTO endpoint_processes
			  (agent_id, pid, ppid, process_name, cmdline,
			   username, cpu_percent, mem_percent, exe_path, tenant_id, collected_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::timestamptz AT TIME ZONE 'UTC')
		`,
				agentID, p.PID, p.PPID, p.ProcessName, p.Cmdline,
				p.Username, p.CPUPercent, p.MemPercent, p.ExePath,
				tenantID, collectedAt,
			)
			if err != nil {
				return err
			}
		}

		return nil
	})
}

const processSearchCondition = `($3::text = '' OR
	strpos(lower(process_name), lower($3)) > 0 OR strpos(pid::text, $3) > 0 OR strpos(ppid::text, $3) > 0 OR
	(NOT $7::boolean AND (strpos(lower(username), lower($3)) > 0 OR
	 strpos(lower(cmdline), lower($3)) > 0 OR strpos(lower(exe_path), lower($3)) > 0)))`

func GetAgentProcessSnapshot(ctx context.Context, agentID, tenantID int, query InventorySnapshotQuery) (models.ProcessInventorySnapshot, error) {
	columns := `id, agent_id, pid, COALESCE(ppid,0) AS ppid, COALESCE(process_name,'') AS process_name,
		       CASE WHEN $7::boolean THEN '' ELSE COALESCE(cmdline,'') END AS cmdline,
		       CASE WHEN $7::boolean THEN '' ELSE COALESCE(username,'') END AS username,
		       CASE WHEN $7::boolean THEN '' ELSE COALESCE(exe_path,'') END AS exe_path,
		       COALESCE(cpu_percent,'') AS cpu_percent, COALESCE(mem_percent,'') AS mem_percent,
		       collected_at AT TIME ZONE 'UTC' AS collected_at`
	page, rows, err := readInventorySnapshot[models.Process](ctx, agentID, tenantID, query, inventorySnapshotSource{
		table: "endpoint_processes", columns: columns, search: processSearchCondition, receipt: "summary.last_row",
	})
	return models.ProcessInventorySnapshot{InventorySnapshotPage: page, Processes: rows, MetadataOnly: query.MetadataOnly}, err
}

// SaveAuditEvents appends execve events to audit_events and runs threat
// detection on each one. Unlike processes, audit events are append-only —
// they build a forensic history rather than a snapshot.
func SaveAuditEvents(events []models.AuditEvent) error {
	if len(events) == 0 {
		return nil
	}

	tx, err := database.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for i := range events {
		// Tag known-bad patterns before inserting.
		events[i].ThreatTag = classifyCmdline(events[i].Cmdline, events[i].Exe)

		_, err := tx.Exec(`
			INSERT INTO audit_events
			  (agent_id, event_id, ts, pid, ppid, uid, euid,
			   username, comm, exe, cmdline, success, threat_tag, tenant_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, (SELECT tenant_id FROM agents WHERE id = $1))
		`,
			events[i].AgentID, events[i].EventID, events[i].Timestamp,
			events[i].PID, events[i].PPID, events[i].UID, events[i].EUID,
			events[i].Username, events[i].Comm, events[i].Exe,
			events[i].Cmdline, events[i].Success, events[i].ThreatTag,
		)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

// GetAuditEventsByAgent returns the most recent audit events for an agent.
func GetAuditEventsByAgent(agentID string, limit int) ([]models.AuditEvent, error) {
	if limit <= 0 {
		limit = 200
	}

	rows, err := database.DB.Query(`
		SELECT id, agent_id, event_id, ts, pid, ppid, uid, euid,
		       username, comm, exe, cmdline, success, threat_tag, created_at
		FROM audit_events
		WHERE agent_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.AuditEvent{}
	for rows.Next() {
		var e models.AuditEvent
		err := rows.Scan(
			&e.ID, &e.AgentID, &e.EventID, &e.Timestamp, &e.PID, &e.PPID,
			&e.UID, &e.EUID, &e.Username, &e.Comm, &e.Exe,
			&e.Cmdline, &e.Success, &e.ThreatTag, &e.CreatedAt,
		)
		if err == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

// GetThreatAuditEvents returns audit events tagged as threats, across every
// agent within tenantID.
func GetThreatAuditEvents(limit int, tenantID int) ([]models.AuditEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := database.DB.Query(`
		SELECT id, agent_id, event_id, ts, pid, ppid, uid, euid,
		       username, comm, exe, cmdline, success, threat_tag, created_at
		FROM audit_events
		WHERE threat_tag <> '' AND tenant_id = $2
		ORDER BY created_at DESC
		LIMIT $1
	`, limit, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.AuditEvent{}
	for rows.Next() {
		var e models.AuditEvent
		if err := rows.Scan(
			&e.ID, &e.AgentID, &e.EventID, &e.Timestamp, &e.PID, &e.PPID,
			&e.UID, &e.EUID, &e.Username, &e.Comm, &e.Exe,
			&e.Cmdline, &e.Success, &e.ThreatTag, &e.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
