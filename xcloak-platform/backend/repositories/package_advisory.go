package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

type PackageAdvisoryInventory struct {
	OS        string
	Token     string
	StartedAt time.Time
	Total     int
	DPKG      models.PackageSourceHealth
	Packages  []models.Package
}

// All package writers lock the agent and update its snapshot or source receipts.
// #nosec G101 -- SQL fragment name, not a secret
const packageAdvisoryToken = `jsonb_build_array(a.os, a.package_snapshot_at, a.package_source_health->'dpkg')::text`

func GetPackageAdvisoryInventory(ctx context.Context, tenantID, agentID int) (PackageAdvisoryInventory, error) {
	var inventory PackageAdvisoryInventory
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var health, packages []byte
		err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(a.os,''), `+packageAdvisoryToken+`, clock_timestamp(),
			       COALESCE(a.package_source_health->'dpkg','{}'::jsonb),
			       inventory.total, inventory.packages
			FROM agents a
			CROSS JOIN LATERAL (
				SELECT count(*) AS total, COALESCE(jsonb_agg(jsonb_build_object(
				   'package_name', p.package_name, 'version', p.version,
				   'source_package', p.source_package, 'source_version', p.source_version
				) ORDER BY p.id) FILTER (WHERE p.source='dpkg'), '[]'::jsonb) AS packages
				FROM endpoint_packages p WHERE p.agent_id=a.id AND p.tenant_id=a.tenant_id
			) inventory
			WHERE a.id=$1 AND a.tenant_id=$2`, agentID, tenantID).Scan(
			&inventory.OS, &inventory.Token, &inventory.StartedAt, &health, &inventory.Total, &packages)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(health, &inventory.DPKG); err != nil {
			return err
		}
		return json.Unmarshal(packages, &inventory.Packages)
	})
	return inventory, err
}

// SavePackageAdvisoryResult updates the assessment and its findings in one
// transaction. Imports and patch workflow state are left intact.
func SavePackageAdvisoryResult(ctx context.Context, tenantID, agentID int, token string, result *models.PackageAdvisoryScan, findings []models.Vulnerability) ([]models.Vulnerability, error) {
	var added []models.Vulnerability
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var currentToken, os string
		var stored []byte
		if err := tx.QueryRowContext(ctx, `SELECT `+packageAdvisoryToken+`, a.package_advisory_assessment, COALESCE(a.os,'')
			FROM agents a WHERE a.id=$1 AND a.tenant_id=$2 FOR UPDATE`, agentID, tenantID).
			Scan(&currentToken, &stored, &os); err != nil {
			return err
		}
		var assessment models.PackageAdvisoryAssessment
		if stored != nil {
			if err := json.Unmarshal(stored, &assessment); err != nil {
				return err
			}
		}
		if assessment.LastAttempt != nil && !result.StartedAt.After(assessment.LastAttempt.StartedAt) {
			result.Coverage, result.Checked, result.Matches = "superseded", 0, 0
			return nil
		}
		if result.Coverage == "advisory" && currentToken != token {
			result.Coverage, result.Checked, result.Matches = "inventory_changed", 0, 0
		}
		if result.Coverage == "advisory" {
			var err error
			added, err = replacePackageAdvisories(ctx, tx, tenantID, agentID, findings)
			if err != nil {
				return err
			}
			assessment.LastComplete = result
			assessment.InventoryOS = os
		}
		assessment.LastAttempt = result
		encoded, err := json.Marshal(assessment)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE agents SET package_advisory_assessment=$3::jsonb
			WHERE id=$1 AND tenant_id=$2`, agentID, tenantID, string(encoded))
		return err
	})
	return added, err
}

type advisoryFindingKey struct {
	name, pkg, version string
}

func replacePackageAdvisories(ctx context.Context, tx *sql.Tx, tenantID, agentID int, findings []models.Vulnerability) ([]models.Vulnerability, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, package_name, package_version
		FROM vulnerabilities WHERE agent_id=$1 AND tenant_id=$2 AND source=$3
		ORDER BY (patch_status <> 'open') DESC, id FOR UPDATE`, agentID, tenantID, models.PackageAdvisorySource)
	if err != nil {
		return nil, err
	}
	existing := make(map[advisoryFindingKey]int)
	for rows.Next() {
		var id int
		var key advisoryFindingKey
		if err := rows.Scan(&id, &key.name, &key.pkg, &key.version); err != nil {
			rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
			return nil, err
		}
		if _, present := existing[key]; !present {
			existing[key] = id
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		return nil, err
	}
	rows.Close() // #nosec G104 -- error is intentionally ignored at this call site

	keep := make([]int, 0, len(findings))
	var added []models.Vulnerability
	for _, v := range findings {
		id := existing[advisoryFindingKey{v.Name, v.PackageName, v.PackageVersion}]
		if id == 0 {
			err = tx.QueryRowContext(ctx, `
				INSERT INTO vulnerabilities (cve_id, severity, cvss_score,
					description, remediation, epss_score, epss_percentile, is_kev,
					kev_date_added, kev_ransomware, agent_id, tenant_id, source,
					name, package_name, package_version)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
				RETURNING id`, v.CVEID, v.Severity, v.CVSSScore, v.Description, v.Remediation,
				v.EPSSScore, v.EPSSPercentile, v.IsKEV, v.KEVDateAdded, v.KEVRansomware,
				agentID, tenantID, models.PackageAdvisorySource, v.Name, v.PackageName, v.PackageVersion).Scan(&id)
			if err != nil {
				return nil, err
			}
			v.ID = id
			added = append(added, v)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE vulnerabilities SET cve_id=$1, severity=$2, cvss_score=$3,
				description=$4, remediation=$5, epss_score=$6, epss_percentile=$7, is_kev=$8,
				kev_date_added=$9, kev_ransomware=$10 WHERE id=$11 AND tenant_id=$12`,
				v.CVEID, v.Severity, v.CVSSScore, v.Description, v.Remediation, v.EPSSScore, v.EPSSPercentile,
				v.IsKEV, v.KEVDateAdded, v.KEVRansomware, id, tenantID)
			if err != nil {
				return nil, err
			}
		}
		keep = append(keep, id)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM vulnerabilities
		WHERE agent_id=$1 AND tenant_id=$2 AND source=$3 AND NOT (id=ANY($4))`,
		agentID, tenantID, models.PackageAdvisorySource, pq.Array(keep))
	return added, err
}

func GetPackageAdvisoryView(ctx context.Context, tenantID, agentID int) (models.PackageAdvisoryView, error) {
	var view models.PackageAdvisoryView
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var stored, health []byte
		var os string
		if err := tx.QueryRowContext(ctx, `SELECT package_advisory_assessment,
			COALESCE(package_source_health->'dpkg','{}'::jsonb), COALESCE(a.os,'')
			FROM agents a WHERE id=$1 AND tenant_id=$2 FOR SHARE`, agentID, tenantID).
			Scan(&stored, &health, &os); err != nil {
			return err
		}
		if stored != nil {
			if err := json.Unmarshal(stored, &view.PackageAdvisoryAssessment); err != nil {
				return err
			}
			var dpkg models.PackageSourceHealth
			if err := json.Unmarshal(health, &dpkg); err != nil {
				return err
			}
			if complete := view.LastComplete; complete != nil {
				view.InventoryChanged = view.InventoryOS != os || dpkg.State != "collected" || dpkg.LastSuccess == nil ||
					complete.InventoryAt == nil || !dpkg.LastSuccess.Equal(*complete.InventoryAt) ||
					time.Since(*dpkg.LastSuccess) > models.PackageAdvisoryMaxInventoryAge
			}
		}
		var err error
		view.Findings, err = readAgentVulnerabilities(ctx, tx, agentID, tenantID)
		return err
	})
	return view, err
}
