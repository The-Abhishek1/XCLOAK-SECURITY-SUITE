package repositories

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// CreateAuditLog resolves tenant_id from the acting username where
// possible, falling back to the Default tenant for system/background
// events (e.g. "system", "admin"-as-fallback literals) that don't match a
// real user row.
func CreateAuditLog(action, details, username string) error {
	tenantID := 1
	_ = database.DB.QueryRow(`SELECT tenant_id FROM users WHERE username=$1::varchar LIMIT 1`, username).Scan(&tenantID) // #nosec G104 -- error is intentionally ignored at this call site
	if tenantID <= 0 {
		tenantID = 1
	}
	return CreateTenantAuditLog(tenantID, action, details, username)
}

// CreateTenantAuditLog records an event for the tenant supplied by its producer.
func CreateTenantAuditLog(tenantID int, action, details, actor string) error {
	if tenantID <= 0 {
		return errors.New("audit event has no tenant")
	}
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO audit_logs (tenant_id, action, details, username)
			VALUES ($1,$2,$3,left($4, 100))
		`, tenantID, action, details, actor)
		return err
	})
}

// GetAuditLogs returns audit log entries belonging to tenantID only.
func GetAuditLogs(tenantID int) ([]models.AuditLog, error) {
	logs := []models.AuditLog{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, action, details, username, created_at
			FROM audit_logs WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 200
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l models.AuditLog
			if err := rows.Scan(&l.ID, &l.Action, &l.Details, &l.Username, &l.CreatedAt); err == nil {
				logs = append(logs, l)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return logs, nil
}

type AuditPage struct {
	Logs    []models.AuditLog `json:"logs"`
	Total   int               `json:"total"`
	Page    int               `json:"page"`
	PerPage int               `json:"per_page"`
	Pages   int               `json:"pages"`
}

// GetAuditLogsFiltered — search + date range filter with pagination, scoped
// to tenantID.
func GetAuditLogsFiltered(tenantID int, page, perPage int, q, from, to string) (*AuditPage, error) {
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 50
	}
	if perPage > 200 {
		perPage = 200
	}

	where := "WHERE tenant_id = $1"
	args := []interface{}{tenantID}
	idx := 2

	if q != "" {
		where += fmt.Sprintf(
			" AND (action ILIKE $%d OR details ILIKE $%d OR username ILIKE $%d)",
			idx, idx, idx,
		)
		args = append(args, "%"+q+"%")
		idx++
	}

	if from != "" {
		where += fmt.Sprintf(" AND created_at >= $%d::timestamptz", idx)
		args = append(args, from)
		idx++
	}

	if to != "" {
		where += fmt.Sprintf(" AND created_at <= $%d::timestamptz", idx)
		args = append(args, to)
		idx++
	}

	var total int
	logs := []models.AuditLog{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		if err := tx.QueryRow(
			"SELECT COUNT(*) FROM audit_logs "+where, args...,
		).Scan(&total); err != nil {
			return err
		}

		offset := (page - 1) * perPage
		dataArgs := append(args, perPage, offset)

		rows, err := tx.Query(fmt.Sprintf(`
			SELECT id, action, details, username, created_at
			FROM audit_logs %s
			ORDER BY created_at DESC
			LIMIT $%d OFFSET $%d
		`, where, idx, idx+1), dataArgs...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var l models.AuditLog
			if err := rows.Scan(&l.ID, &l.Action, &l.Details, &l.Username, &l.CreatedAt); err == nil {
				logs = append(logs, l)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}

	pages := total / perPage
	if total%perPage != 0 {
		pages++
	}

	return &AuditPage{
		Logs: logs, Total: total,
		Page: page, PerPage: perPage, Pages: pages,
	}, nil
}
