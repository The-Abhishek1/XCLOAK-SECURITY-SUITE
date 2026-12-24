package repositories

import (
	"context"
	"database/sql"
	"fmt"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// PaginatedResult wraps a page of results with metadata for the frontend.
type PaginatedAlerts struct {
	Data       []models.Alert `json:"data"`
	Total      int            `json:"total"`
	Page       int            `json:"page"`
	PerPage    int            `json:"per_page"`
	TotalPages int            `json:"total_pages"`
}

type PaginatedIncidents struct {
	Data       []models.Incident `json:"data"`
	Total      int               `json:"total"`
	Page       int               `json:"page"`
	PerPage    int               `json:"per_page"`
	TotalPages int               `json:"total_pages"`
}

type PaginatedAuditLogs struct {
	Data       []models.AuditLog `json:"data"`
	Total      int               `json:"total"`
	Page       int               `json:"page"`
	PerPage    int               `json:"per_page"`
	TotalPages int               `json:"total_pages"`
}

func clampPage(page, perPage, defaultPerPage, maxPerPage int) (int, int) {
	if page < 1 {
		page = 1
	}
	if perPage < 1 || perPage > maxPerPage {
		perPage = defaultPerPage
	}
	return page, perPage
}

// GetAlertsPaginated returns one page of alerts for tenantID, optionally
// filtered by severity and/or agent_id. Newest first.
func GetAlertsPaginated(tenantID int, page, perPage int, severity, agentID string) (*PaginatedAlerts, error) {

	page, perPage = clampPage(page, perPage, 50, 200)

	offset := (page - 1) * perPage

	where := "WHERE tenant_id = $1"
	args := []interface{}{tenantID}
	idx := 2

	if severity != "" && severity != "all" {
		where += fmt.Sprintf(" AND severity = $%d", idx)
		args = append(args, severity)
		idx++
	}
	if agentID != "" {
		where += fmt.Sprintf(" AND agent_id = $%d", idx)
		args = append(args, agentID)
		idx++
	}

	var total int
	countQuery := "SELECT COUNT(*) FROM alerts " + where
	if err := database.DB.QueryRow(countQuery, args...).Scan(&total); err != nil {
		return nil, err
	}

	dataArgs := append(args, perPage, offset)
	rows, err := database.DB.Query(fmt.Sprintf(`
		SELECT id, COALESCE(agent_id,0), COALESCE(severity,''), COALESCE(rule_name,''), COALESCE(fingerprint,''),
		       COALESCE(mitre_tactic,''), COALESCE(mitre_technique,''), COALESCE(mitre_name,''), COALESCE(log_message,''), created_at
		FROM alerts %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d
	`, where, idx, idx+1), dataArgs...)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	alerts := []models.Alert{}
	for rows.Next() {
		var a models.Alert
		if err := rows.Scan(&a.ID, &a.AgentID, &a.Severity, &a.RuleName, &a.Fingerprint,
			&a.MitreTactic, &a.MitreTechnique, &a.MitreName, &a.LogMessage, &a.CreatedAt); err == nil {
			alerts = append(alerts, a)
		}
	}

	if alerts == nil {
		alerts = []models.Alert{}
	}

	totalPages := (total + perPage - 1) / perPage

	return &PaginatedAlerts{
		Data:       alerts,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: totalPages,
	}, nil
}

// GetIncidentsPaginated uses one snapshot for the filtered rows and their count.
func GetIncidentsPaginated(ctx context.Context, tenantID, page, perPage int, status, severity, query string) (*PaginatedIncidents, error) {
	page = max(page, 1)
	if perPage < 1 || perPage > 100 {
		perPage = 25
	}
	where := ` WHERE i.tenant_id = $1
		AND ($2 IN ('', 'all') OR COALESCE(i.status, 'open') = $2)
		AND ($3 = '' OR i.severity = $3)
		AND ($4 = '' OR POSITION(LOWER($4) IN LOWER(COALESCE(i.title, ''))) > 0
		             OR POSITION(LOWER($4) IN LOWER(COALESCE(i.description, ''))) > 0)`
	result := &PaginatedIncidents{Data: []models.Incident{}, PerPage: perPage}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM incidents i"+where, tenantID, status, severity, query).Scan(&result.Total); err != nil {
			return err
		}
		result.TotalPages = (result.Total + perPage - 1) / perPage
		result.Page = min(page, max(result.TotalPages, 1))
		rows, err := tx.QueryContext(ctx, `
			SELECT i.id, COALESCE(i.agent_id, 0), COALESCE(a.hostname, ''),
			       COALESCE(i.title, ''), COALESCE(i.severity, ''), COALESCE(i.status, 'open'),
			       COALESCE(i.description, ''), i.created_at AT TIME ZONE 'UTC'
			FROM incidents i LEFT JOIN agents a ON a.id = i.agent_id AND a.tenant_id = i.tenant_id
		`+where+` ORDER BY i.created_at DESC, i.id DESC LIMIT $5 OFFSET $6`,
			tenantID, status, severity, query, perPage, (result.Page-1)*perPage)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item := models.Incident{TenantID: tenantID}
			if err := rows.Scan(&item.ID, &item.AgentID, &item.Hostname, &item.Title, &item.Severity,
				&item.Status, &item.Description, &item.CreatedAt); err != nil {
				return err
			}
			result.Data = append(result.Data, item)
		}
		return rows.Err()
	})
	return result, err
}

// GetAuditLogsPaginated returns one page of audit logs.
func GetAuditLogsPaginated(page, perPage int, action string) (*PaginatedAuditLogs, error) {

	page, perPage = clampPage(page, perPage, 50, 200)

	offset := (page - 1) * perPage

	where := "WHERE 1=1"
	args := []interface{}{}
	idx := 1

	if action != "" {
		where += fmt.Sprintf(" AND action ILIKE $%d", idx)
		args = append(args, "%"+action+"%")
		idx++
	}

	var total int
	if err := database.DB.QueryRow("SELECT COUNT(*) FROM audit_logs "+where, args...).Scan(&total); err != nil {
		return nil, err
	}

	dataArgs := append(args, perPage, offset)
	rows, err := database.DB.Query(fmt.Sprintf(`
		SELECT id, action, details, username, created_at
		FROM audit_logs %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d
	`, where, idx, idx+1), dataArgs...)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	logs := []models.AuditLog{}
	for rows.Next() {
		var l models.AuditLog
		if err := rows.Scan(&l.ID, &l.Action, &l.Details, &l.Username, &l.CreatedAt); err == nil {
			logs = append(logs, l)
		}
	}

	if logs == nil {
		logs = []models.AuditLog{}
	}

	totalPages := (total + perPage - 1) / perPage

	return &PaginatedAuditLogs{
		Data:       logs,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: totalPages,
	}, nil
}
