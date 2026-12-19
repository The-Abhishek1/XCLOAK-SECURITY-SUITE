package repositories

import (
	"context"
	"database/sql"
	"errors"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// errIncidentAlreadyExists signals CreateIncident's dedup hit (fingerprint
// fired within the last hour) — every existing caller already treats a
// non-nil error here as "go look up the existing incident," so this reuses
// that path instead of needing callers to special-case it.
var errIncidentAlreadyExists = errors.New("incident already exists for fingerprint")

// CreateIncident inserts a new incident, or returns the existing one's ID
// if the fingerprint already fired within the dedup window (IncidentExists).
// Every caller distinguishes "new" vs "existing" by checking err != nil —
// returning (0, nil) for the existing case used to break that contract:
// callers took the "new incident" branch on a nil error regardless, firing
// incident_created playbooks again and logging a timeline event against a
// nonexistent incident #0 on every repeat. Resolving the real ID here means
// callers can't get this wrong even if they assume err!=nil means "exists".
func CreateIncident(
	incident *models.Incident,
) (int, error) {

	var tenantID int
	if err := database.DB.QueryRow(`SELECT resolve_agent_tenant($1)`, incident.AgentID).Scan(&tenantID); err != nil {
		return 0, err
	}

	if IncidentExists(
		tenantID, incident.Fingerprint,
	) {
		existingID, err := GetIncidentIDByFingerprint(tenantID, incident.Fingerprint)
		if err != nil {
			return 0, err
		}
		return existingID, errIncidentAlreadyExists
	}

	var incidentID int

	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO incidents
			(
				agent_id,
				title,
				severity,
				description,
				fingerprint,
				tenant_id
			)
			VALUES ($1,$2,$3,$4,$5,$6)
			RETURNING id
		`,
			incident.AgentID,
			incident.Title,
			incident.Severity,
			incident.Description,
			incident.Fingerprint,
			tenantID,
		).Scan(&incidentID)
	})

	if err != nil {
		return 0, err
	}

	incident.TenantID = tenantID
	return incidentID, nil
}

// GetIncidents returns incidents belonging to tenantID only. Use this from
// user-facing API paths that have a real tenant context from the request.
func GetIncidents(tenantID int) ([]models.Incident, error) {
	return queryIncidents(tenantID, `
		SELECT i.id, COALESCE(i.agent_id,0), COALESCE(a.hostname,''), COALESCE(i.title,''), COALESCE(i.severity,''), COALESCE(i.status,'open'),
		       COALESCE(i.description,''), i.created_at AT TIME ZONE 'UTC', i.tenant_id
		FROM incidents i
		LEFT JOIN agents a ON a.id = i.agent_id AND a.tenant_id = i.tenant_id
		WHERE i.tenant_id = $1
		ORDER BY i.created_at DESC
	`, tenantID)
}

// GetAllIncidents returns every incident across every tenant. For internal
// background jobs (AI chat/compliance/risk scoring) that operate fleet-wide
// with no per-request tenant context — not for user-facing API responses,
// which must use GetIncidents(tenantID) instead. Iterates tenants explicitly
// (RLS rejects a genuinely unscoped read as zero rows).
func GetAllIncidents() ([]models.Incident, error) {
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil {
		return nil, err
	}
	var all []models.Incident
	for _, tid := range tenantIDs {
		incidents, err := queryIncidents(tid, `
			SELECT i.id, COALESCE(i.agent_id,0), COALESCE(a.hostname,''), COALESCE(i.title,''), COALESCE(i.severity,''), COALESCE(i.status,'open'),
			       COALESCE(i.description,''), i.created_at, i.tenant_id
			FROM incidents i
			LEFT JOIN agents a ON a.id = i.agent_id AND a.tenant_id = i.tenant_id
			WHERE i.tenant_id = $1
			ORDER BY i.created_at DESC
		`, tid)
		if err != nil {
			continue
		}
		all = append(all, incidents...)
	}
	return all, nil
}

func queryIncidents(tenantID int, query string, args ...interface{}) ([]models.Incident, error) {

	scan := func(rows *sql.Rows) ([]models.Incident, error) {
		incidents := []models.Incident{}
		for rows.Next() {
			var incident models.Incident
			err := rows.Scan(
				&incident.ID,
				&incident.AgentID,
				&incident.Hostname,
				&incident.Title,
				&incident.Severity,
				&incident.Status,
				&incident.Description,
				&incident.CreatedAt,
				&incident.TenantID,
			)
			if err != nil {
				continue
			}
			incidents = append(incidents, incident)
		}
		return incidents, rows.Err()
	}

	if tenantID <= 0 {
		rows, err := database.DB.Query(query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scan(rows)
	}

	var incidents []models.Incident
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		var scanErr error
		incidents, scanErr = scan(rows)
		return scanErr
	})
	return incidents, err
}

func IncidentExists(
	tenantID int,
	fingerprint string,
) bool {

	var count int

	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT COUNT(*)
			FROM incidents
			WHERE
				fingerprint = $1
				AND created_at >
				NOW() - INTERVAL '1 hour'
		`,
			fingerprint,
		).Scan(&count)
	})

	if err != nil {
		return false
	}

	return count > 0
}
