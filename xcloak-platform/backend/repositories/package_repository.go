package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

const packageInsert = `
	INSERT INTO endpoint_packages (agent_id, package_name, version, tenant_id, source, architecture, collected_at, source_package, source_version)
	VALUES ($1,$2,$3,$4,$5,$6,$7::timestamptz AT TIME ZONE 'UTC',$8,$9)`

func SavePackages(ctx context.Context, agentID, tenantID int, packages []models.Package) error {
	if len(packages) == 0 {
		return nil
	}
	return replaceAgentSnapshot(ctx, "endpoint_packages", agentID, tenantID, func(tx *sql.Tx) error {
		var receivedAt time.Time
		if err := tx.QueryRowContext(ctx, `UPDATE agents SET package_snapshot_at=clock_timestamp(), package_source_health=NULL
			WHERE id=$1 AND tenant_id=$2 RETURNING package_snapshot_at`, agentID, tenantID).Scan(&receivedAt); err != nil {
			return err
		}
		insert, err := tx.PrepareContext(ctx, packageInsert)
		if err != nil {
			return err
		}
		defer insert.Close()
		for _, pkg := range packages {
			if _, err := insert.ExecContext(ctx, agentID, pkg.PackageName, pkg.Version, tenantID, pkg.Source, pkg.Architecture, receivedAt, pkg.SourcePackage, pkg.SourceVersion); err != nil {
				return err
			}
		}
		return nil
	})
}

// SavePackageSurvey replaces successful sources in one transaction. The agent
// row lock serializes this merge with legacy uploads and on-demand collections.
func SavePackageSurvey(ctx context.Context, agentID, tenantID int, survey models.PackageSurvey) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var previous []byte
		if err := tx.QueryRowContext(ctx, `SELECT package_source_health FROM agents
			WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, agentID, tenantID).Scan(&previous); err != nil {
			return err
		}
		health := make(map[string]models.PackageSourceHealth)
		if len(previous) > 0 {
			if err := json.Unmarshal(previous, &health); err != nil {
				return err
			}
		}
		var receivedAt time.Time
		if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&receivedAt); err != nil {
			return err
		}
		insert, err := tx.PrepareContext(ctx, packageInsert)
		if err != nil {
			return err
		}
		defer insert.Close()
		var successfulAt *time.Time
		reports := make(map[string]string)
		hasFailures := false
		for _, source := range survey.Sources {
			reports[source.Source] = source.State
			hasFailures = hasFailures || source.State == "failed"
			status := health[source.Source]
			status.State, status.CheckedAt = source.State, receivedAt
			if source.State == "collected" {
				if _, err := tx.ExecContext(ctx, `DELETE FROM endpoint_packages WHERE agent_id=$1 AND tenant_id=$2 AND source=$3`,
					agentID, tenantID, source.Source); err != nil {
					return err
				}
				for _, pkg := range source.Packages {
					if _, err := insert.ExecContext(ctx, agentID, pkg.PackageName, pkg.Version, tenantID, source.Source, pkg.Architecture, receivedAt, pkg.SourcePackage, pkg.SourceVersion); err != nil {
						return err
					}
				}
				status.LastSuccess, successfulAt = &receivedAt, &receivedAt
			}
			health[source.Source] = status
		}

		// Unclassified rows have no reliable provenance. Retire them after a
		// complete platform survey, while keeping previous rows for failed sources.
		complete := reports["registry"] != "" && reports["appx"] != "" ||
			reports["dpkg"] != "" && reports["rpm"] != "" && reports["pacman"] != "" &&
				reports["snap"] != "" && reports["flatpak"] != "" && reports["pip"] != ""
		if successfulAt != nil && !hasFailures && complete {
			if _, err := tx.ExecContext(ctx, `DELETE FROM endpoint_packages WHERE agent_id=$1 AND tenant_id=$2
				AND (source='' OR ($3 AND source='wmic') OR ($4 AND source='winget'))`,
				agentID, tenantID, reports["registry"] == "collected", reports["appx"] == "collected"); err != nil {
				return err
			}
		} else if successfulAt != nil {
			if _, err := tx.ExecContext(ctx, `
				DELETE FROM endpoint_packages AS old
				USING endpoint_packages AS observed
				WHERE old.agent_id=$1 AND old.tenant_id=$2 AND old.source=''
				  AND observed.agent_id=$1 AND observed.tenant_id=$2 AND observed.source<>''
				  AND observed.collected_at=$3::timestamptz AT TIME ZONE 'UTC'
				  AND observed.package_name=old.package_name AND observed.version=old.version
			`, agentID, tenantID, receivedAt); err != nil {
				return err
			}
		}
		data, err := json.Marshal(health)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE agents SET package_source_health=$3::jsonb,
			package_snapshot_at=COALESCE($4::timestamptz,package_snapshot_at) WHERE id=$1 AND tenant_id=$2`,
			agentID, tenantID, string(data), successfulAt)
		return err
	})
}

func GetAgentPackageSnapshot(ctx context.Context, agentID, tenantID int, query InventorySnapshotQuery) (models.PackageInventorySnapshot, error) {
	page, rows, err := readInventorySnapshot[models.Package](ctx, agentID, tenantID, query, inventorySnapshotSource{
		table:   "endpoint_packages",
		columns: `id, agent_id, package_name, version, source, architecture, collected_at AT TIME ZONE 'UTC' AS collected_at`,
		search: `($3::text = '' OR strpos(lower(package_name),lower($3)) > 0 OR strpos(lower(version),lower($3)) > 0
			OR strpos(lower(source),lower($3)) > 0 OR strpos(lower(architecture),lower($3)) > 0)`,
		receipt: "GREATEST(a.package_snapshot_at, summary.last_row)",
		details: "a.package_source_health",
	})
	snapshot := models.PackageInventorySnapshot{InventorySnapshotPage: page, Packages: rows}
	if err == nil && len(page.SourceDetails) != 0 {
		err = json.Unmarshal(page.SourceDetails, &snapshot.Sources)
	}
	return snapshot, err
}
