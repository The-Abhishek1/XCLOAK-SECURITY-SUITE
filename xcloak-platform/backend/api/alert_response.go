package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

type ResponseAction struct {
	ActionType string         `json:"action_type"`
	Payload    map[string]any `json:"payload"`
}

// DispatchAlertResponse — POST /api/alerts/:id/respond
// Body: { "action_type": "kill_process", "payload": { "pid": 1234 } }
// Dispatches a task to the alert's agent and logs the action.
func DispatchAlertResponse(c *gin.Context) {
	alertID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid alert id"})
		return
	}

	var body ResponseAction
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Allowed action types for manual response
	allowed := map[string]bool{
		"kill_process":          true,
		"kill_process_tree":     true,
		"isolate_host":          true,
		"quarantine_file":       true,
		"delete_dropped_file":   true,
		"delete_registry_key":   true,
		"delete_scheduled_task": true,
		"collect_processes":     true,
		"collect_connections":   true,
		"collect_file_hashes":   true,
		"process_snapshot":      true,
		"fim_scan":              true,
		"vulnerability_scan":    true,
	}
	if body.ActionType == "memory_dump" {
		c.JSON(501, gin.H{"error": "memory_dump is not supported by the agent yet"})
		return
	}
	if !allowed[body.ActionType] {
		c.JSON(400, gin.H{"error": "action_type not permitted: " + body.ActionType})
		return
	}

	// Look up the alert to get agent_id — tenant-scoped, otherwise any
	// authenticated user could dispatch a destructive action (kill_process,
	// isolate_host, quarantine_file) against another tenant's agent just by
	// guessing/incrementing the alert id.
	var agentID int
	var ruleName, severity string
	err = database.DB.QueryRow(
		`SELECT agent_id, rule_name, severity FROM alerts WHERE id=$1 AND tenant_id=$2`, alertID, tenantIDFromContext(c),
	).Scan(&agentID, &ruleName, &severity)
	if err != nil {
		c.JSON(404, gin.H{"error": "alert not found"})
		return
	}

	// Build task payload merging alert context + user payload
	taskPayload := map[string]any{
		"alert_id":  alertID,
		"rule_name": ruleName,
		"severity":  severity,
	}
	for k, v := range body.Payload {
		taskPayload[k] = v
	}
	payloadJSON, _ := json.Marshal(taskPayload) // #nosec G104 -- error is intentionally ignored at this call site

	task := models.AgentTask{
		AgentID:  agentID,
		TaskType: body.ActionType,
		Payload:  payloadJSON,
	}

	// Destructive actions go through the same pending_approval gate as
	// playbook-dispatched ones — a compromised/malicious session hitting
	// this endpoint directly is no less dangerous than a bad playbook.
	username, _ := c.Get("username")
	user := fmt.Sprintf("%v", username)
	requiresApproval := services.IsDestructiveTask(body.ActionType)
	if requiresApproval {
		_, err = repositories.QueueTaskForApproval(c.Request.Context(), task, tenantIDFromContext(c), user, userIDFromContext(c))
	} else {
		err = repositories.CreateTask(task, tenantIDFromContext(c))
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "failed to dispatch task: " + err.Error()})
		return
	}

	if requiresApproval {
		services.LogEvent(
			"MANUAL_RESPONSE_PENDING_APPROVAL",
			fmt.Sprintf("Alert #%d → %s on agent #%d requested by %s, awaiting approval", alertID, body.ActionType, agentID, user),
			user,
		)
		c.JSON(200, gin.H{
			"message":  "task pending approval",
			"action":   body.ActionType,
			"agent_id": agentID,
			"alert_id": alertID,
		})
		return
	}

	services.LogEvent(
		"MANUAL_RESPONSE",
		fmt.Sprintf("Alert #%d → %s on agent #%d by %s", alertID, body.ActionType, agentID, user),
		user,
	)

	c.JSON(200, gin.H{
		"message":  "task dispatched",
		"action":   body.ActionType,
		"agent_id": agentID,
		"alert_id": alertID,
	})
}

// GetAlertWithTriage — GET /api/alerts/:id
// Returns the alert plus any AI triage data.
func GetAlertWithTriage(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(400, gin.H{"error": "invalid alert id"})
		return
	}
	alert, err := loadAlertDetails(c.Request.Context(), tenantIDFromContext(c), id)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "alert not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load alert"})
		return
	}
	c.JSON(200, gin.H{"alert": alert, "ai_summary": alert.AISummary, "ai_action": alert.AIAction})
}

func loadAlertDetails(ctx context.Context, tenantID, id int) (models.Alert, error) {
	alert := models.Alert{TenantID: tenantID}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			SELECT a.id, COALESCE(a.agent_id, 0), COALESCE(host.hostname, ''), COALESCE(a.severity, ''), COALESCE(a.rule_name, ''), COALESCE(a.fingerprint, ''),
			       COALESCE(a.mitre_tactic, ''), COALESCE(a.mitre_technique, ''), COALESCE(a.mitre_name, ''),
			       COALESCE(a.log_message, ''), a.created_at AT TIME ZONE 'UTC',
			       COALESCE(a.status, 'open'), COALESCE(a.acknowledged_by, ''), a.acknowledged_at, COALESCE(a.note, ''),
			       COALESCE(a.resolved_by, ''), a.resolved_at, a.suppressed_until,
			       COALESCE(a.ai_summary, ''), COALESCE(a.ai_action, ''), a.ai_triaged_at
			FROM alerts a LEFT JOIN agents host ON host.id = a.agent_id AND host.tenant_id = a.tenant_id
			WHERE a.id = $1 AND a.tenant_id = $2
		`, id, tenantID).Scan(
			&alert.ID, &alert.AgentID, &alert.Hostname, &alert.Severity, &alert.RuleName, &alert.Fingerprint,
			&alert.MitreTactic, &alert.MitreTechnique, &alert.MitreName, &alert.LogMessage, &alert.CreatedAt,
			&alert.Status, &alert.AcknowledgedBy, &alert.AcknowledgedAt, &alert.Note,
			&alert.ResolvedBy, &alert.ResolvedAt, &alert.SuppressedUntil,
			&alert.AISummary, &alert.AIAction, &alert.AITriagedAt,
		)
	})
	return alert, err
}
