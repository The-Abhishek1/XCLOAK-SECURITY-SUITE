package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

func SaveDrivers(ctx context.Context, agentID, tenantID int, records []models.DriverInventoryRecord) error {
	raw, err := json.Marshal(records)
	if err != nil {
		return err
	}
	return replaceAgentSnapshot(ctx, "endpoint_drivers", agentID, tenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			WITH receipt AS (
			    UPDATE agents SET driver_snapshot_at=clock_timestamp()
			    WHERE id=$1 AND tenant_id=$2 RETURNING driver_snapshot_at
			)
			INSERT INTO endpoint_drivers
			    (agent_id,tenant_id,name,display_name,state,start_mode,size_bytes,used_by,collected_at)
			SELECT $1,$2,r.name,r.display_name,r.state,r.start_mode,r.size_bytes,r.used_by,
			       receipt.driver_snapshot_at AT TIME ZONE 'UTC'
			FROM receipt CROSS JOIN jsonb_to_recordset($3::jsonb)
			    AS r(name text,display_name text,state text,start_mode text,size_bytes bigint,used_by text)
		`, agentID, tenantID, string(raw))
		return err
	})
}

type sourceInventoryStorage struct {
	table         string
	healthColumn  string
	receiptColumn string
	insert        string
}

// SQL fragments come from the fixed storage definitions below.
func saveSourceInventory[T any](ctx context.Context, agentID, tenantID int, survey models.SourceInventorySurvey[T], storage sourceInventoryStorage) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var raw []byte
		// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
		if err := tx.QueryRowContext(ctx, `
		    SELECT `+storage.healthColumn+` FROM agents
		    WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, agentID, tenantID).Scan(&raw); err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		health := make(map[string]models.PackageSourceHealth)
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &health); err != nil {
				return err
			}
		}
		var receivedAt *time.Time
		for _, source := range survey.Sources {
			status := health[source.Source]
			status.State, status.CheckedAt = source.State, now
			if source.State == "collected" {
				// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
				if _, err := tx.ExecContext(ctx, `DELETE FROM `+storage.table+`
				    WHERE agent_id=$1 AND tenant_id=$2 AND source=$3`, agentID, tenantID, source.Source); err != nil {
					return err
				}
				items, err := json.Marshal(source.Items)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, storage.insert,
					agentID, tenantID, source.Source, now, string(items)); err != nil {
					return err
				}
				status.LastSuccess, receivedAt = &now, &now
			}
			health[source.Source] = status
		}
		encoded, err := json.Marshal(health)
		if err != nil {
			return err
		}
		// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
		_, err = tx.ExecContext(ctx, `UPDATE agents SET `+storage.healthColumn+`=$3::jsonb,
		    `+storage.receiptColumn+`=COALESCE($4::timestamptz,`+storage.receiptColumn+`)
		    WHERE id=$1 AND tenant_id=$2`, agentID, tenantID, string(encoded), receivedAt)
		return err
	})
}

func SaveStartupSurvey(ctx context.Context, agentID, tenantID int, survey models.StartupSurvey) error {
	return saveSourceInventory(ctx, agentID, tenantID, survey, sourceInventoryStorage{
		table: "endpoint_startup", healthColumn: "startup_source_health", receiptColumn: "startup_snapshot_at",
		insert: `INSERT INTO endpoint_startup (agent_id,tenant_id,source,name,location,state,collected_at)
		    SELECT $1,$2,$3,r.name,r.location,r.state,$4::timestamptz AT TIME ZONE 'UTC'
		    FROM jsonb_to_recordset($5::jsonb) AS r(name text,location text,state text)`,
	})
}

func SaveScheduledTaskSurvey(ctx context.Context, agentID, tenantID int, survey models.SourceInventorySurvey[models.ScheduledTaskInventoryRecord]) error {
	return saveSourceInventory(ctx, agentID, tenantID, survey, sourceInventoryStorage{
		table: "endpoint_scheduled_tasks", healthColumn: "scheduled_task_source_health", receiptColumn: "scheduled_task_snapshot_at",
		insert: `INSERT INTO endpoint_scheduled_tasks (agent_id,tenant_id,source,name,location,owner,schedule,state,line,collected_at)
		    SELECT $1,$2,$3,r.name,r.location,r.owner,r.schedule,r.state,r.line,$4::timestamptz AT TIME ZONE 'UTC'
		    FROM jsonb_to_recordset($5::jsonb) AS r(name text,location text,owner text,schedule text,state text,line integer)`,
	})
}

func GetServiceInventory(ctx context.Context, agentID, tenantID int, query InventorySnapshotQuery) (models.SoftwareInventorySnapshot[models.Service], error) {
	page, rows, err := readInventorySnapshot[models.Service](ctx, agentID, tenantID, query, inventorySnapshotSource{
		table: "endpoint_services", columns: `id, agent_id, service_name, service_state, display_name,
		    start_mode, collected_at AT TIME ZONE 'UTC' AS collected_at`,
		search: `($3::text='' OR strpos(lower(service_name),lower($3))>0 OR strpos(lower(service_state),lower($3))>0
		    OR strpos(lower(display_name),lower($3))>0 OR strpos(lower(start_mode),lower($3))>0)`,
		receipt: "GREATEST(a.service_snapshot_at, summary.last_row)",
	})
	return models.SoftwareInventorySnapshot[models.Service]{InventorySnapshotPage: page, Rows: rows}, err
}

func GetDriverInventory(ctx context.Context, agentID, tenantID int, query InventorySnapshotQuery) (models.SoftwareInventorySnapshot[models.DriverInventoryRecord], error) {
	page, rows, err := readInventorySnapshot[models.DriverInventoryRecord](ctx, agentID, tenantID, query, inventorySnapshotSource{
		table: "endpoint_drivers", columns: `id, agent_id, name, display_name, state, start_mode, size_bytes,
		    used_by, collected_at AT TIME ZONE 'UTC' AS collected_at`,
		search: `($3::text='' OR strpos(lower(name),lower($3))>0 OR strpos(lower(display_name),lower($3))>0
		    OR strpos(lower(state),lower($3))>0 OR strpos(lower(start_mode),lower($3))>0 OR strpos(lower(used_by),lower($3))>0)`,
		receipt: "a.driver_snapshot_at",
		details: "jsonb_build_object('platform',a.platform_category)",
	})
	view := models.SoftwareInventorySnapshot[models.DriverInventoryRecord]{InventorySnapshotPage: page, Rows: rows}
	if err == nil {
		err = json.Unmarshal(page.SourceDetails, &view)
	}
	return view, err
}

func GetStartupInventory(ctx context.Context, agentID, tenantID int, query InventorySnapshotQuery) (models.SoftwareInventorySnapshot[models.StartupInventoryRecord], error) {
	page, rows, err := readInventorySnapshot[models.StartupInventoryRecord](ctx, agentID, tenantID, query, inventorySnapshotSource{
		table: "endpoint_startup", columns: `id, agent_id, source, name, location, state, collected_at AT TIME ZONE 'UTC' AS collected_at`,
		search: `($3::text='' OR strpos(lower(name),lower($3))>0 OR strpos(lower(location),lower($3))>0
		    OR strpos(lower(source),lower($3))>0 OR strpos(lower(state),lower($3))>0)`,
		receipt: "a.startup_snapshot_at",
		details: "jsonb_build_object('platform',a.platform_category,'sources',a.startup_source_health)",
	})
	view := models.SoftwareInventorySnapshot[models.StartupInventoryRecord]{InventorySnapshotPage: page, Rows: rows}
	if err == nil {
		err = json.Unmarshal(page.SourceDetails, &view)
	}
	return view, err
}

func GetScheduledTaskInventory(ctx context.Context, agentID, tenantID int, query InventorySnapshotQuery) (models.SoftwareInventorySnapshot[models.ScheduledTaskInventoryRecord], error) {
	page, rows, err := readInventorySnapshot[models.ScheduledTaskInventoryRecord](ctx, agentID, tenantID, query, inventorySnapshotSource{
		table:   "endpoint_scheduled_tasks",
		columns: `id, agent_id, source, name, location, owner, schedule, state, line, collected_at AT TIME ZONE 'UTC' AS collected_at`,
		search: `($3::text='' OR strpos(lower(name),lower($3))>0 OR strpos(lower(location),lower($3))>0
		    OR strpos(lower(source),lower($3))>0 OR strpos(lower(owner),lower($3))>0
		    OR strpos(lower(schedule),lower($3))>0 OR strpos(lower(state),lower($3))>0)`,
		receipt: "a.scheduled_task_snapshot_at",
		details: "jsonb_build_object('platform',a.platform_category,'sources',a.scheduled_task_source_health)",
	})
	view := models.SoftwareInventorySnapshot[models.ScheduledTaskInventoryRecord]{InventorySnapshotPage: page, Rows: rows}
	if err == nil {
		err = json.Unmarshal(page.SourceDetails, &view)
	}
	return view, err
}
