package api

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

type alertTransition struct {
	status string
	action string
	count  string
	update string
}

var acknowledgeAlert = alertTransition{
	status: "acknowledged", action: "ALERT_ACK", count: "acknowledged",
	update: `UPDATE alerts SET status = 'acknowledged', acknowledged_by = $1,
		acknowledged_at = $2, note = COALESCE(NULLIF($3, ''), note)
		WHERE tenant_id = $4 AND id = ANY($5) AND COALESCE(status, 'open') = 'open'`,
}

var resolveAlert = alertTransition{
	status: "resolved", action: "ALERT_RESOLVE", count: "resolved",
	update: `UPDATE alerts SET status = 'resolved', resolved_by = $1,
		resolved_at = $2, note = COALESCE(NULLIF($3, ''), note)
		WHERE tenant_id = $4 AND id = ANY($5) AND COALESCE(status, 'open') IN ('open', 'acknowledged')`,
}

func AcknowledgeAlert(c *gin.Context)      { changeAlertStatus(c, acknowledgeAlert, false) }
func ResolveAlert(c *gin.Context)          { changeAlertStatus(c, resolveAlert, false) }
func BulkAcknowledgeAlerts(c *gin.Context) { changeAlertStatus(c, acknowledgeAlert, true) }
func BulkResolveAlerts(c *gin.Context)     { changeAlertStatus(c, resolveAlert, true) }

func changeAlertStatus(c *gin.Context, transition alertTransition, bulk bool) {
	var body struct {
		IDs  []int  `json:"ids"`
		Note string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && (err != io.EOF || bulk) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert action"})
		return
	}

	if !bulk {
		id, err := strconv.Atoi(c.Param("id"))
		if err != nil || id < 1 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert id"})
			return
		}
		body.IDs = []int{id}
	}
	if len(body.IDs) == 0 || len(body.IDs) > 200 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide between 1 and 200 alert ids"})
		return
	}
	for _, id := range body.IDs {
		if id < 1 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert id"})
			return
		}
	}

	tenantID := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	now := time.Now().UTC()
	var count int64
	err := database.WithTenantTx(c.Request.Context(), tenantID, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(c.Request.Context(), transition.update, actor, now, body.Note, tenantID, pq.Array(body.IDs))
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 && !bulk {
			var status string
			if err := tx.QueryRowContext(c.Request.Context(),
				`SELECT COALESCE(status, 'open') FROM alerts WHERE tenant_id = $1 AND id = $2`,
				tenantID, body.IDs[0]).Scan(&status); err != nil {
				return err
			}
			if status != transition.status {
				return errInvalidAlertState
			}
			return nil
		}
		if count == 0 {
			return nil
		}
		details := fmt.Sprintf("%d alerts %s", count, transition.status)
		if !bulk {
			details = fmt.Sprintf("Alert #%d %s", body.IDs[0], transition.status)
		}
		return recordTenantAudit(c, tx, tenantID, transition.action, details)
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "alert not found"})
	case errors.Is(err, errInvalidAlertState):
		c.JSON(http.StatusConflict, gin.H{"error": "alert is not eligible for this action"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not update alerts"})
	case bulk:
		c.JSON(http.StatusOK, gin.H{transition.count: count})
	default:
		response := gin.H{"message": "alert " + transition.status, "changed": count == 1}
		if count == 1 && transition.status == "acknowledged" {
			response["acknowledged_by"] = actor
			response["acknowledged_at"] = now
		}
		c.JSON(http.StatusOK, response)
	}
}

var errInvalidAlertState = errors.New("invalid alert state")

// GetAlertsPaginated applies the same tenant and filters to the count and rows.
func GetAlertsPaginated(c *gin.Context) {
	requestedPage, _ := strconv.ParseInt(c.DefaultQuery("page", "1"), 10, 32) // #nosec G104 -- error is intentionally ignored at this call site
	perPage, _ := strconv.Atoi(c.DefaultQuery("per_page", "50"))              // #nosec G104 -- error is intentionally ignored at this call site
	page := max(int(requestedPage), 1)
	if perPage < 1 {
		perPage = 50
	}
	perPage = min(perPage, 200)
	tenantID := tenantIDFromContext(c)
	where := "WHERE alerts.tenant_id = $1"
	args := []any{tenantID}
	severity, status, agentID, query := c.Query("severity"), c.Query("status"), c.Query("agent_id"), c.Query("q")
	query = strings.TrimSpace(query)
	if utf8.RuneCountInString(query) > 160 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "search must be 160 characters or fewer"})
		return
	}
	from, err := parseAlertDate(c.Query("from"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "from must be a UTC date in YYYY-MM-DD format"})
		return
	}
	to, err := parseAlertDate(c.Query("to"))
	if err != nil || (!from.IsZero() && !to.IsZero() && to.Before(from)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "to must be a UTC date on or after from"})
		return
	}
	if !from.IsZero() {
		args = append(args, from)
		where += fmt.Sprintf(" AND alerts.created_at >= $%d::timestamp", len(args))
	}
	if !to.IsZero() {
		args = append(args, to.AddDate(0, 0, 1))
		where += fmt.Sprintf(" AND alerts.created_at < $%d::timestamp", len(args))
	}

	if severity == "other" {
		where += " AND COALESCE(alerts.severity, '') NOT IN ('critical', 'high', 'medium', 'low')"
	} else if severity != "" && severity != "all" {
		args = append(args, severity)
		where += fmt.Sprintf(" AND alerts.severity = $%d", len(args))
	}
	if status == "" || status == "open" {
		where += " AND COALESCE(alerts.status, 'open') = 'open' AND (alerts.suppressed_until IS NULL OR alerts.suppressed_until <= NOW())"
	} else if status == "snoozed" {
		where += " AND COALESCE(alerts.status, 'open') = 'open' AND alerts.suppressed_until > NOW()"
	} else if status != "all" {
		args = append(args, status)
		where += fmt.Sprintf(" AND alerts.status = $%d", len(args))
	}
	if agentID != "" {
		id, err := strconv.Atoi(agentID)
		if err != nil || id < 1 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
			return
		}
		args = append(args, id)
		where += fmt.Sprintf(" AND alerts.agent_id = $%d", len(args))
	}
	if query != "" {
		literal := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(query)
		args = append(args, "%"+literal+"%")
		idx := len(args)
		where += fmt.Sprintf(" AND (alerts.rule_name ILIKE $%d OR alerts.log_message ILIKE $%d OR alerts.mitre_technique ILIKE $%d)", idx, idx, idx)
	}

	var total int
	alerts := []models.Alert{}
	err = database.WithTenantTx(c.Request.Context(), tenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(c.Request.Context(), `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`); err != nil {
			return err
		}
		if err := tx.QueryRowContext(c.Request.Context(), "SELECT COUNT(*) FROM alerts "+where, args...).Scan(&total); err != nil {
			return err
		}
		page = min(page, max((total+perPage-1)/perPage, 1))
		dataArgs := append(args, perPage, int64(page-1)*int64(perPage))
		// #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
		rows, err := tx.QueryContext(c.Request.Context(), fmt.Sprintf(`
			SELECT alerts.id, COALESCE(alerts.agent_id, 0), COALESCE(agents.hostname, ''),
			       COALESCE(alerts.severity, ''), COALESCE(alerts.rule_name, ''), COALESCE(alerts.fingerprint, ''),
			       COALESCE(alerts.mitre_tactic, ''), COALESCE(alerts.mitre_technique, ''), COALESCE(alerts.mitre_name, ''),
			       COALESCE(alerts.log_message, ''), alerts.created_at AT TIME ZONE 'UTC',
			       COALESCE(alerts.status, 'open'), COALESCE(alerts.acknowledged_by, ''), alerts.acknowledged_at,
			       COALESCE(alerts.resolved_by, ''), alerts.resolved_at, COALESCE(alerts.note, ''), alerts.suppressed_until,
			       COALESCE(alerts.ai_summary, ''), COALESCE(alerts.ai_action, ''), alerts.ai_triaged_at
			FROM alerts LEFT JOIN agents ON agents.id = alerts.agent_id AND agents.tenant_id = alerts.tenant_id
			%s ORDER BY alerts.created_at DESC, alerts.id DESC LIMIT $%d OFFSET $%d
		`, where, len(args)+1, len(args)+2), dataArgs...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a := models.Alert{TenantID: tenantID}
			if err := rows.Scan(
				&a.ID, &a.AgentID, &a.Hostname, &a.Severity, &a.RuleName, &a.Fingerprint,
				&a.MitreTactic, &a.MitreTechnique, &a.MitreName, &a.LogMessage, &a.CreatedAt,
				&a.Status, &a.AcknowledgedBy, &a.AcknowledgedAt, &a.ResolvedBy, &a.ResolvedAt, &a.Note, &a.SuppressedUntil,
				&a.AISummary, &a.AIAction, &a.AITriagedAt,
			); err != nil {
				return err
			}
			alerts = append(alerts, a)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load alerts"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"alerts": alerts, "total": total, "page": page,
		"per_page": perPage, "pages": (total + perPage - 1) / perPage,
	})
}

func parseAlertDate(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.DateOnly, value)
}

func SnoozeAlert(c *gin.Context) {
	var body struct {
		Minutes int `json:"minutes"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Minutes < 1 || body.Minutes > 20160 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "minutes must be between 1 and 20160"})
		return
	}
	until := time.Now().UTC().Add(time.Duration(body.Minutes) * time.Minute)
	if updateAlertField(c, "ALERT_SNOOZE", "snoozed",
		`UPDATE alerts SET suppressed_until = $1 WHERE id = $2 AND tenant_id = $3 AND COALESCE(status, 'open') = 'open'`, until) {
		c.JSON(http.StatusOK, gin.H{"message": "alert snoozed", "suppressed_until": until})
	}
}

func ResumeAlert(c *gin.Context) {
	if updateAlertField(c, "ALERT_RESUME", "resumed",
		`UPDATE alerts SET suppressed_until = $1 WHERE id = $2 AND tenant_id = $3 AND COALESCE(status, 'open') = 'open'`, nil) {
		c.JSON(http.StatusOK, gin.H{"message": "alert returned to the open queue"})
	}
}

func UpdateAlertNote(c *gin.Context) {
	var body struct {
		Note string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid note"})
		return
	}
	if updateAlertField(c, "ALERT_NOTE_UPDATE", "note updated",
		`UPDATE alerts SET note = $1 WHERE id = $2 AND tenant_id = $3`, body.Note) {
		c.JSON(http.StatusOK, gin.H{"message": "note saved"})
	}
}

func updateAlertField(c *gin.Context, action, detail, query string, value any) bool {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert id"})
		return false
	}
	tenantID := tenantIDFromContext(c)
	err = database.WithTenantTx(c.Request.Context(), tenantID, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(c.Request.Context(), query, value, id, tenantID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		return recordTenantAudit(c, tx, tenantID, action, fmt.Sprintf("Alert #%d %s", id, detail))
	})
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "alert not found"})
	} else if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not update alert"})
	}
	return err == nil
}
