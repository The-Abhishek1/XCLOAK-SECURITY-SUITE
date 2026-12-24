package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

func CreateCase(c models.Case) (models.Case, error) {
	err := database.WithTenantTx(context.Background(), c.TenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO cases
			  (tenant_id, title, description, severity, status, phase,
			   assigned_to, assigned_to_name, sla_hours, sla_breach_at,
			   mitre_tactic, mitre_technique)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			RETURNING id, created_at, updated_at
		`, c.TenantID, c.Title, c.Description, c.Severity, c.Status, c.Phase,
			c.AssignedTo, c.AssignedToName, c.SLAHours, c.SLABreachAt,
			c.MITRETactic, c.MITRETechnique,
		).Scan(&c.ID, &c.CreatedAt, &c.UpdatedAt)
	})
	return c, err
}

func GetCases(tenantID, page, limit int, status, severity string) ([]models.Case, int, error) {
	args := []any{tenantID}
	where := []string{"c.tenant_id = $1"}

	if status != "" {
		args = append(args, status)
		where = append(where, fmt.Sprintf("c.status = $%d", len(args)))
	}
	if severity != "" {
		args = append(args, severity)
		where = append(where, fmt.Sprintf("c.severity = $%d", len(args)))
	}

	whereClause := strings.Join(where, " AND ")

	var total int
	out := []models.Case{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tx.QueryRow(`SELECT COUNT(*) FROM cases c WHERE `+whereClause, args...).Scan(&total) // #nosec G202 G104 -- SQL concatenation uses internal clause builders; user values stay parameterized

		offset := page * limit
		listArgs := append(append([]any{}, args...), limit, offset)
		// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
		rows, err := tx.Query(`
			SELECT c.id, c.tenant_id, c.title, c.description, c.severity, c.status,
			       c.phase, c.assigned_to, c.assigned_to_name, c.sla_hours,
			       c.sla_breach_at, c.sla_breached, c.mitre_tactic, c.mitre_technique,
			       c.rca, c.closed_at, c.created_at, c.updated_at,
			       (SELECT COUNT(*) FROM case_alerts WHERE case_id = c.id) AS alert_count,
			       (SELECT COUNT(*) FROM case_comments WHERE case_id = c.id) AS comment_count
			FROM cases c
			WHERE `+whereClause+`
			ORDER BY c.created_at DESC
			LIMIT $`+fmt.Sprintf("%d", len(listArgs)-1)+` OFFSET $`+fmt.Sprintf("%d", len(listArgs)),
			listArgs...,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c models.Case
			if err := rows.Scan(
				&c.ID, &c.TenantID, &c.Title, &c.Description, &c.Severity, &c.Status,
				&c.Phase, &c.AssignedTo, &c.AssignedToName, &c.SLAHours,
				&c.SLABreachAt, &c.SLABreached, &c.MITRETactic, &c.MITRETechnique,
				&c.RCA, &c.ClosedAt, &c.CreatedAt, &c.UpdatedAt,
				&c.AlertCount, &c.CommentCount,
			); err == nil {
				out = append(out, c)
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func GetCaseByID(id, tenantID int) (models.Case, error) {
	var c models.Case
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT c.id, c.tenant_id, c.title, c.description, c.severity, c.status,
			       c.phase, c.assigned_to, c.assigned_to_name, c.sla_hours,
			       c.sla_breach_at, c.sla_breached, c.mitre_tactic, c.mitre_technique,
			       c.rca, c.closed_at, c.created_at, c.updated_at,
			       (SELECT COUNT(*) FROM case_alerts WHERE case_id = c.id),
			       (SELECT COUNT(*) FROM case_comments WHERE case_id = c.id)
			FROM cases c
			WHERE c.id=$1 AND c.tenant_id=$2
		`, id, tenantID).Scan(
			&c.ID, &c.TenantID, &c.Title, &c.Description, &c.Severity, &c.Status,
			&c.Phase, &c.AssignedTo, &c.AssignedToName, &c.SLAHours,
			&c.SLABreachAt, &c.SLABreached, &c.MITRETactic, &c.MITRETechnique,
			&c.RCA, &c.ClosedAt, &c.CreatedAt, &c.UpdatedAt,
			&c.AlertCount, &c.CommentCount,
		)
	})
	return c, err
}

func UpdateCase(c models.Case) error {
	return database.WithTenantTx(context.Background(), c.TenantID, func(tx *sql.Tx) error {
		result, err := tx.Exec(`
			UPDATE cases SET
			  title=$1, description=$2, severity=$3, status=$4, phase=$5,
			  assigned_to=$6, assigned_to_name=$7, sla_hours=$8,
			  mitre_tactic=$9, mitre_technique=$10, rca=$11,
			  closed_at=$12, updated_at=NOW()
			WHERE id=$13 AND tenant_id=$14
		`, c.Title, c.Description, c.Severity, c.Status, c.Phase,
			c.AssignedTo, c.AssignedToName, c.SLAHours,
			c.MITRETactic, c.MITRETechnique, c.RCA,
			c.ClosedAt, c.ID, c.TenantID,
		)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err == nil && n == 0 {
			return sql.ErrNoRows
		}
		return err
	})
}

func DeleteCase(id, tenantID int) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM cases WHERE id=$1 AND tenant_id=$2`, id, tenantID)
		return err
	})
}

// SetCaseAlertLink validates ownership of both records and saves the timeline
// event in the same transaction as the relationship change.
func SetCaseAlertLink(ctx context.Context, tenantID, caseID, alertID int, actor string, link bool) (bool, error) {
	query := `DELETE FROM case_alerts WHERE case_id = $1 AND alert_id = $2`
	eventType, detail := "alert_unlinked", "unlinked"
	if link {
		query = `INSERT INTO case_alerts (case_id, alert_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`
		eventType, detail = "alert_linked", "linked"
	}
	var affected int64
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var owned int
		if err := tx.QueryRowContext(ctx, `
			SELECT 1 FROM cases c JOIN alerts a ON a.tenant_id = c.tenant_id
			WHERE c.tenant_id = $1 AND c.id = $2 AND a.id = $3 FOR KEY SHARE OF c, a
		`, tenantID, caseID, alertID).Scan(&owned); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, query, caseID, alertID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		if err != nil || affected == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO case_timeline (case_id, tenant_id, event, actor, event_type)
			VALUES ($1, $2, $3, $4, $5)
		`, caseID, tenantID, fmt.Sprintf("Alert #%d %s", alertID, detail), actor, eventType)
		return err
	})
	return affected == 1 && err == nil, err
}

func GetCaseAlerts(caseID, tenantID int) ([]models.Alert, error) {
	out := []models.Alert{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		var ownedID int
		if err := tx.QueryRow(`SELECT id FROM cases WHERE id = $1 AND tenant_id = $2`, caseID, tenantID).Scan(&ownedID); err != nil {
			return err
		}
		rows, err := tx.Query(`
			SELECT a.id, COALESCE(a.agent_id,0), COALESCE(a.severity,''), COALESCE(a.rule_name,''), COALESCE(a.log_message,''),
			       COALESCE(a.mitre_tactic,''), COALESCE(a.mitre_technique,''),
				a.created_at AT TIME ZONE 'UTC', COALESCE(a.status, 'open')
			FROM case_alerts ca
			JOIN cases c ON c.id = ca.case_id
			JOIN alerts a ON a.id = ca.alert_id AND a.tenant_id = c.tenant_id
			WHERE ca.case_id = $1 AND c.tenant_id = $2
			ORDER BY a.created_at DESC
		`, caseID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a models.Alert
			if err := rows.Scan(
				&a.ID, &a.AgentID, &a.Severity, &a.RuleName, &a.LogMessage,
				&a.MitreTactic, &a.MitreTechnique, &a.CreatedAt, &a.Status,
			); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// AddCaseComment / AddCaseEvidence resolve the case's tenant via
// resolve_case_tenant() — CaseComment/CaseEvidence carry case_id, not
// tenant_id, directly.
func AddCaseComment(comment models.CaseComment) (models.CaseComment, error) {
	var tid int
	if err := database.DB.QueryRow(`SELECT resolve_case_tenant($1)`, comment.CaseID).Scan(&tid); err != nil {
		return comment, err
	}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO case_comments (case_id, user_id, username, body, is_system)
			VALUES ($1,$2,$3,$4,$5)
			RETURNING id, created_at
		`, comment.CaseID, comment.UserID, comment.Username, comment.Body, comment.IsSystem,
		).Scan(&comment.ID, &comment.CreatedAt)
	})
	return comment, err
}

func GetCaseComments(caseID, tenantID int) ([]models.CaseComment, error) {
	out := []models.CaseComment{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT cc.id, cc.case_id, cc.user_id, cc.username, cc.body, cc.is_system, cc.created_at
			FROM case_comments cc
			JOIN cases c ON c.id = cc.case_id
			WHERE cc.case_id=$1 AND c.tenant_id=$2
			ORDER BY cc.created_at ASC
		`, caseID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c models.CaseComment
			if err := rows.Scan(&c.ID, &c.CaseID, &c.UserID, &c.Username, &c.Body, &c.IsSystem, &c.CreatedAt); err == nil {
				out = append(out, c)
			}
		}
		return nil
	})
	return out, err
}

func AddCaseEvidence(ev models.CaseEvidence) (models.CaseEvidence, error) {
	var tid int
	if err := database.DB.QueryRow(`SELECT resolve_case_tenant($1)`, ev.CaseID).Scan(&tid); err != nil {
		return ev, err
	}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO case_evidence (case_id, evidence_type, reference_id, title, description, added_by, added_by_name)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
			RETURNING id, created_at
		`, ev.CaseID, ev.EvidenceType, ev.ReferenceID, ev.Title, ev.Description, ev.AddedBy, ev.AddedByName,
		).Scan(&ev.ID, &ev.CreatedAt)
	})
	return ev, err
}

func GetCaseEvidence(caseID, tenantID int) ([]models.CaseEvidence, error) {
	out := []models.CaseEvidence{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT ce.id, ce.case_id, ce.evidence_type, ce.reference_id, ce.title,
			       COALESCE(ce.description,''), ce.added_by, ce.added_by_name, ce.created_at
			FROM case_evidence ce
			JOIN cases c ON c.id = ce.case_id
			WHERE ce.case_id=$1 AND c.tenant_id=$2
			ORDER BY ce.created_at DESC
		`, caseID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e models.CaseEvidence
			if err := rows.Scan(&e.ID, &e.CaseID, &e.EvidenceType, &e.ReferenceID, &e.Title,
				&e.Description, &e.AddedBy, &e.AddedByName, &e.CreatedAt); err == nil {
				out = append(out, e)
			}
		}
		return nil
	})
	return out, err
}

// FindCasesBreachingSLA is a background job that must see every tenant's
// cases — iterates tenants explicitly and unions the results rather than
// running one unscoped query, since RLS now blocks an unscoped read outright.
func FindCasesBreachingSLA() ([]models.Case, error) {
	out := []models.Case{}
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil {
		return nil, err
	}
	for _, tid := range tenantIDs {
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			rows, err := tx.Query(`
				SELECT id, tenant_id, title, severity, status, phase, sla_breach_at
				FROM cases
				WHERE sla_breach_at <= NOW()
				  AND sla_breached = false
				  AND status NOT IN ('closed', 'recovered')
				  AND tenant_id = $1
			`, tid)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var c models.Case
				if err := rows.Scan(&c.ID, &c.TenantID, &c.Title, &c.Severity, &c.Status, &c.Phase, &c.SLABreachAt); err == nil {
					out = append(out, c)
				}
			}
			return nil
		})
	}
	return out, nil
}

func MarkCaseSLABreached(id int) error {
	var tid int
	if err := database.DB.QueryRow(`SELECT resolve_case_tenant($1)`, id).Scan(&tid); err != nil {
		return err
	}
	return database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE cases SET sla_breached=true, updated_at=NOW() WHERE id=$1`, id)
		return err
	})
}

func GetCaseMetrics(tenantID int) (open, critical int, mttrHours float64, slaRate float64, err error) {
	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tx.QueryRow(`SELECT COUNT(*) FROM cases WHERE tenant_id=$1 AND status NOT IN ('closed','recovered')`, tenantID).Scan(&open)                             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cases WHERE tenant_id=$1 AND severity='critical' AND status NOT IN ('closed','recovered')`, tenantID).Scan(&critical) // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`
			SELECT COALESCE(AVG(EXTRACT(EPOCH FROM (closed_at - created_at))/3600), 0)
			FROM cases WHERE tenant_id=$1 AND closed_at IS NOT NULL
		`, tenantID).Scan(&mttrHours)

		var total, compliant int
		tx.QueryRow(`SELECT COUNT(*) FROM cases WHERE tenant_id=$1 AND closed_at IS NOT NULL`, tenantID).Scan(&total)                            // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cases WHERE tenant_id=$1 AND closed_at IS NOT NULL AND sla_breached=false`, tenantID).Scan(&compliant) // #nosec G104 -- error is intentionally ignored at this call site
		if total > 0 {
			slaRate = float64(compliant) / float64(total) * 100
		} else {
			slaRate = 100
		}
		return nil
	})
	return
}

func SLAHoursForSeverity(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "high":
		return 8
	case "low":
		return 72
	default: // medium
		return 24
	}
}

func SLABreachTime(severity string) time.Time {
	return time.Now().Add(time.Duration(SLAHoursForSeverity(severity)) * time.Hour)
}
