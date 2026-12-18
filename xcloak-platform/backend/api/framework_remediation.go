package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"xcloak-platform/database"
)

const fceRemediationPageSize = 100

const remedPriorityRank = "CASE priority WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END"

var errFCERemediationStale = errors.New("task changed since it was loaded; refresh and try again")

func fceRemediationTransitions(status string, verified bool) []string {
	switch status {
	case "open":
		return []string{"in_progress", "cancelled"}
	case "in_progress":
		return []string{"in_review", "open", "cancelled"}
	case "in_review":
		return []string{"verified", "in_progress", "cancelled"}
	case "verified":
		if verified {
			return []string{"closed", "in_progress"}
		}
		return []string{"in_progress"}
	default:
		// Closed, cancelled, and records from releases that accepted custom statuses.
		return []string{"open"}
	}
}

type fceRemediationRow struct {
	ID                 int        `json:"id"`
	RemediationID      string     `json:"remediation_id"`
	FrameworkID        string     `json:"framework_id"`
	ControlID          string     `json:"control_id"`
	ControlName        string     `json:"control_name"`
	Title              string     `json:"title"`
	Description        *string    `json:"description"`
	Priority           string     `json:"priority"`
	Status             string     `json:"status"`
	AssignedTo         *string    `json:"assigned_to"`
	AssignedTeam       *string    `json:"assigned_team"`
	DueDate            *string    `json:"due_date"`
	LinkedVulns        string     `json:"linked_vulns"`
	LinkedCases        string     `json:"linked_cases"`
	LinkedPlaybooks    string     `json:"linked_playbooks"`
	VerificationStatus string     `json:"verification_status"`
	VerifiedBy         *string    `json:"verified_by"`
	VerifiedAt         *time.Time `json:"verified_at"`
	ClosedAt           *time.Time `json:"closed_at"`
	Notes              *string    `json:"notes"`
	CreatedBy          string     `json:"created_by"`
	CreatedAt          *time.Time `json:"created_at"`
	UpdatedAt          *time.Time `json:"updated_at"`
	Revision           int64      `json:"revision"`
	Overdue            bool       `json:"overdue"`
	AllowedStatuses    []string   `json:"allowed_statuses"`
}

func GetFCERemediations(c *gin.Context) {
	var before int64
	if raw := c.Query("before_id"); raw != "" {
		var err error
		before, err = strconv.ParseInt(raw, 10, 32)
		if err != nil || before <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remediation cursor"})
			return
		}
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	result := make([]fceRemediationRow, 0)
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			WITH tasks AS NOT MATERIALIZED (
				SELECT *, COALESCE(status,'open') AS task_status, `+remedPriorityRank+` AS priority_rank,
				       COALESCE(due_date, 'infinity'::date) AS due_order,
				       COALESCE(verification_status='verified' AND btrim(verified_by)<>'' AND verified_at IS NOT NULL
				                AND status IN ('verified','closed'),false) AS has_review
				FROM fce_remediations
				WHERE tenant_id=$1 AND ($2='' OR COALESCE(status,'open')=$2) AND ($3='' OR framework_id=$3)
			)
			SELECT id, remediation_id, framework_id, control_id, control_name, title, description,
			       COALESCE(priority,'medium'),task_status,assigned_to,assigned_team,due_date::text,
			       COALESCE(linked_vulns,'[]'),COALESCE(linked_cases,'[]'),COALESCE(linked_playbooks,'[]'),
			       has_review,CASE WHEN has_review THEN verified_by END,
			       CASE WHEN has_review THEN verified_at AT TIME ZONE 'UTC' END,
			       CASE WHEN task_status='closed' THEN closed_at AT TIME ZONE 'UTC' END,
			       notes,created_by,created_at AT TIME ZONE 'UTC',updated_at AT TIME ZONE 'UTC',revision,
			       COALESCE(due_date < (NOW() AT TIME ZONE 'UTC')::date AND task_status NOT IN ('closed','cancelled'),false)
			FROM tasks
			WHERE $4=0 OR (priority_rank,due_order,id) > (
			    SELECT `+remedPriorityRank+`,COALESCE(due_date,'infinity'::date),id
			    FROM fce_remediations WHERE tenant_id=$1 AND id=$4
			)
			ORDER BY priority_rank,due_order,id LIMIT $5
		`, tid, c.Query("status"), c.Query("framework_id"), before, fceRemediationPageSize+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row fceRemediationRow
			var hasReview bool
			if err := rows.Scan(&row.ID, &row.RemediationID, &row.FrameworkID, &row.ControlID, &row.ControlName, &row.Title,
				&row.Description, &row.Priority, &row.Status, &row.AssignedTo, &row.AssignedTeam, &row.DueDate,
				&row.LinkedVulns, &row.LinkedCases, &row.LinkedPlaybooks, &hasReview, &row.VerifiedBy, &row.VerifiedAt,
				&row.ClosedAt, &row.Notes, &row.CreatedBy, &row.CreatedAt, &row.UpdatedAt, &row.Revision, &row.Overdue); err != nil {
				return err
			}
			row.VerificationStatus = "unverified"
			if hasReview {
				row.VerificationStatus = "verified"
			}
			row.AllowedStatuses = fceRemediationTransitions(row.Status, hasReview)
			result = append(result, row)
		}
		return rows.Err()
	})
	if err != nil {
		writeFCEError(c, err, "could not load remediation tasks")
		return
	}
	if len(result) > fceRemediationPageSize {
		result = result[:fceRemediationPageSize]
		c.Header("X-Next-Remediation-ID", strconv.Itoa(result[len(result)-1].ID))
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, result)
}

func validFCEDueDate(value string) bool {
	if value == "" {
		return true
	}
	date, err := time.Parse(time.DateOnly, value)
	return err == nil && date.Year() > 0
}

func PostFCERemediation(c *gin.Context) {
	var body struct {
		FrameworkID  string `json:"framework_id" binding:"required,max=120"`
		ControlID    string `json:"control_id" binding:"required,max=120"`
		Title        string `json:"title" binding:"required,max=240"`
		Description  string `json:"description" binding:"max=4000"`
		Priority     string `json:"priority" binding:"omitempty,oneof=critical high medium low"`
		AssignedTo   string `json:"assigned_to" binding:"max=240"`
		AssignedTeam string `json:"assigned_team" binding:"max=240"`
		DueDate      string `json:"due_date"`
		Notes        string `json:"notes" binding:"max=4000"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Title) == "" ||
		strings.TrimSpace(body.FrameworkID) == "" || strings.TrimSpace(body.ControlID) == "" || !validFCEDueDate(body.DueDate) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a framework, control ID, task title, and a valid due date if supplied"})
		return
	}
	body.Title = strings.TrimSpace(body.Title)
	body.FrameworkID = strings.TrimSpace(body.FrameworkID)
	body.ControlID = strings.TrimSpace(body.ControlID)
	if body.Priority == "" {
		body.Priority = "medium"
	}

	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	rid := "REM-" + uuid.NewString()
	var id int
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var active bool
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(is_active,false) FROM fce_frameworks
			WHERE tenant_id=$1 AND framework_id=$2 FOR SHARE`, tid, body.FrameworkID).Scan(&active); err != nil {
			return err
		}
		if !active {
			return fmt.Errorf("%w: activate the framework before creating a task", errFCEConflict)
		}
		var controlName string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM fce_controls
			WHERE tenant_id=$1 AND framework_id=$2 AND control_id=$3 ORDER BY id LIMIT 1 FOR KEY SHARE`,
			tid, body.FrameworkID, body.ControlID).Scan(&controlName); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO fce_remediations
			(tenant_id,remediation_id,framework_id,control_id,control_name,title,description,priority,
			 assigned_to,assigned_team,due_date,notes,created_by,created_at,updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),$8,NULLIF($9,''),NULLIF($10,''),NULLIF($11,'')::date,
			        NULLIF($12,''),$13,NOW() AT TIME ZONE 'UTC',NOW() AT TIME ZONE 'UTC') RETURNING id`,
			tid, rid, body.FrameworkID, body.ControlID, controlName, body.Title, body.Description, body.Priority,
			strings.TrimSpace(body.AssignedTo), strings.TrimSpace(body.AssignedTeam), body.DueDate, body.Notes, actor).Scan(&id); err != nil {
			return err
		}
		return insertFCEAudit(ctx, tx, tid, "remediation_created", "remediation", rid, body.Title, actor,
			fmt.Sprintf("Framework: %s, control: %s, priority: %s", body.FrameworkID, body.ControlID, body.Priority))
	})
	if err != nil {
		writeFCEError(c, err, "could not create the remediation task")
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "remediation_id": rid})
}

func PatchFCERemediation(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	var body struct {
		Status           *string `json:"status" binding:"omitempty,oneof=open in_progress in_review verified closed cancelled"`
		Priority         *string `json:"priority" binding:"omitempty,oneof=critical high medium low"`
		AssignedTo       *string `json:"assigned_to" binding:"omitempty,max=240"`
		AssignedTeam     *string `json:"assigned_team" binding:"omitempty,max=240"`
		DueDate          *string `json:"due_date"`
		Notes            *string `json:"notes" binding:"omitempty,max=4000"`
		ExpectedRevision *int64  `json:"expected_revision" binding:"omitempty,min=0"`
	}
	if err != nil || id <= 0 || c.ShouldBindJSON(&body) != nil ||
		(body.DueDate != nil && !validFCEDueDate(*body.DueDate)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a valid remediation update"})
		return
	}
	metadata := body.Priority != nil || body.AssignedTo != nil || body.AssignedTeam != nil ||
		body.DueDate != nil || body.Notes != nil
	if body.Status == nil && !metadata {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a status or task fields to update"})
		return
	}

	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	var revision int64
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var rid, title, status, frameworkID, controlID string
		var hasReview bool
		err := tx.QueryRowContext(ctx, `SELECT remediation_id,title,COALESCE(status,'open'),framework_id,control_id,revision,
				COALESCE(verification_status='verified' AND btrim(verified_by)<>'' AND verified_at IS NOT NULL AND status IN ('verified','closed'),false)
			FROM fce_remediations WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tid, id).
			Scan(&rid, &title, &status, &frameworkID, &controlID, &revision, &hasReview)
		if err != nil {
			return err
		}
		if body.ExpectedRevision != nil && *body.ExpectedRevision != revision {
			return errFCERemediationStale
		}
		to := status
		if body.Status != nil {
			to = *body.Status
		}
		changedStatus := to != status
		if changedStatus && !slices.Contains(fceRemediationTransitions(status, hasReview), to) {
			return fmt.Errorf("%w: cannot move a task from %s to %s", errFCEConflict, status, to)
		}
		if !changedStatus && !metadata {
			return nil
		}

		err = tx.QueryRowContext(ctx, `UPDATE fce_remediations SET status=$3, priority=COALESCE($4,priority),
			assigned_to=CASE WHEN $5::text IS NULL THEN assigned_to ELSE NULLIF(btrim($5),'') END,
			assigned_team=CASE WHEN $6::text IS NULL THEN assigned_team ELSE NULLIF(btrim($6),'') END,
			due_date=CASE WHEN $7::text IS NULL THEN due_date ELSE NULLIF($7,'')::date END,
			notes=CASE WHEN $8::text IS NULL THEN notes ELSE NULLIF($8,'') END,
			verification_status=CASE WHEN NOT $9 OR $3='closed' THEN verification_status WHEN $3='verified' THEN 'verified' ELSE 'unverified' END,
			verified_by=CASE WHEN NOT $9 OR $3='closed' THEN verified_by WHEN $3='verified' THEN $10 ELSE NULL END,
			verified_at=CASE WHEN NOT $9 OR $3='closed' THEN verified_at WHEN $3='verified' THEN NOW() AT TIME ZONE 'UTC' ELSE NULL END,
			closed_at=CASE WHEN NOT $9 THEN closed_at WHEN $3='closed' THEN NOW() AT TIME ZONE 'UTC' ELSE NULL END,
			updated_at=NOW() AT TIME ZONE 'UTC', revision=revision+1
			WHERE tenant_id=$1 AND id=$2 RETURNING revision`,
			tid, id, to, body.Priority, body.AssignedTo, body.AssignedTeam, body.DueDate, body.Notes, changedStatus, actor).Scan(&revision)
		if err != nil {
			return err
		}

		details := "Task details updated"
		if changedStatus {
			details = fmt.Sprintf("Status: %s → %s", status, to)
			if metadata {
				details += ". Task details updated."
			}
		}
		if err := insertFCEAudit(ctx, tx, tid, "remediation_updated", "remediation", rid, title, actor, details); err != nil {
			return err
		}
		if !changedStatus {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO fce_notifications
			(tenant_id,event_type,title,message,severity,framework_id,control_id)
			VALUES ($1,'remediation_status_changed','Remediation status changed',$2,'info',$3,$4)`,
			tid, fmt.Sprintf("%s: %s → %s", title, status, to), frameworkID, controlID)
		return err
	})
	if errors.Is(err, errFCERemediationStale) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		writeFCEError(c, err, "could not update the remediation task")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "revision": revision})
}

type fceRemediationStats struct {
	Total, Open, Closed, Cancelled, Overdue int
}

func (stats fceRemediationStats) progress() int {
	if denominator := stats.Total - stats.Cancelled; denominator > 0 {
		return stats.Closed * 100 / denominator
	}
	return 0
}

func getFCERemediationStats(ctx context.Context, tid int) (fceRemediationStats, error) {
	var stats fceRemediationStats
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT COUNT(*),
			COUNT(*) FILTER (WHERE COALESCE(status,'open') NOT IN ('closed','cancelled')),
			COUNT(*) FILTER (WHERE status='closed'),
			COUNT(*) FILTER (WHERE status='cancelled'),
			COUNT(*) FILTER (WHERE COALESCE(status,'open') NOT IN ('closed','cancelled') AND due_date < (NOW() AT TIME ZONE 'UTC')::date)
			FROM fce_remediations WHERE tenant_id=$1`, tid).
			Scan(&stats.Total, &stats.Open, &stats.Closed, &stats.Cancelled, &stats.Overdue)
	})
	return stats, err
}
