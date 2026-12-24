package api

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

type pendingApprovalRow struct {
	ID          int    `json:"id"`
	AgentID     int    `json:"agent_id"`
	Hostname    string `json:"hostname"`
	TaskType    string `json:"task_type"`
	Payload     string `json:"payload"`
	RequestedBy string `json:"requested_by"`
	CreatedAt   string `json:"created_at"`
}

// GetPendingApprovalTasks — GET /api/tasks/pending-approval
// Lists destructive SOAR actions an enabled playbook tried to auto-dispatch,
// held for human review before the agent can pick them up.
func GetPendingApprovalTasks(c *gin.Context) {
	ctx := c.Request.Context()
	tenantID := tenantIDFromContext(c)
	out := []pendingApprovalRow{}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT t.id, t.agent_id, COALESCE(a.hostname, ''), t.task_type,
			       COALESCE(t.payload::text, '{}'), COALESCE(t.requested_by, ''), t.created_at
			FROM agent_tasks t
			LEFT JOIN agents a ON a.id = t.agent_id AND a.tenant_id = t.tenant_id
			WHERE t.status = 'pending_approval' AND t.tenant_id = $1
			ORDER BY t.created_at DESC, t.id DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r pendingApprovalRow
			if err := rows.Scan(&r.ID, &r.AgentID, &r.Hostname, &r.TaskType, &r.Payload, &r.RequestedBy, &r.CreatedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load pending approvals"})
		return
	}
	c.JSON(200, out)
}

// recordEndpointTaskDecision mirrors an endpoint task approval/rejection into
// aq_requests, aq_decisions, and aq_audit so SOAR Approval Queue KPIs, Approved/
// Rejected tabs, Analytics, and Audit Trail reflect real endpoint task decisions.
func recordEndpointTaskDecision(tenantID int, taskID int, decision string, actor string, notes string, clientIP string) {
	createAQTables()
	var (
		agentID     int
		hostname    string
		taskType    string
		requestedBy string
	)
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`
			SELECT t.agent_id, COALESCE(a.hostname, ''), COALESCE(t.task_type, 'endpoint_task'),
			       COALESCE(t.requested_by, '')
			FROM agent_tasks t
			LEFT JOIN agents a ON a.id = t.agent_id AND a.tenant_id = t.tenant_id
			WHERE t.id = $1 AND t.tenant_id = $2
		`, taskID, tenantID).Scan(&agentID, &hostname, &taskType, &requestedBy)
	})
	if hostname == "" {
		hostname = fmt.Sprintf("Agent #%d", agentID)
	}
	if requestedBy == "" {
		requestedBy = "operator"
	}
	approvalID := fmt.Sprintf("TASK-%d", taskID)
	status := "approved"
	auditAction := "approved"
	if decision == "reject" {
		status = "rejected"
		auditAction = "rejected"
	}
	desc := fmt.Sprintf("Endpoint task #%d (%s) on %s", taskID, taskType, hostname)
	if notes != "" {
		desc = fmt.Sprintf("%s — %s", desc, notes)
	}

	var reqID int
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		if status == "approved" {
			err := tx.QueryRow(`
				INSERT INTO aq_requests
				  (tenant_id, approval_id, request_type, action_category, severity, risk_score,
				   description, requested_action, target_asset, requester, current_approver,
				   status, risk_level, policy, approved_at, created_at, updated_at)
				VALUES ($1,$2,'endpoint_task','endpoint','high',75,$3,$4,$5,$6,$7,'approved','high','manager_approval',NOW(),NOW(),NOW())
				RETURNING id
			`, tenantID, approvalID, desc, taskType, hostname, requestedBy, actor).Scan(&reqID)
			if err != nil {
				return err
			}
		} else {
			err := tx.QueryRow(`
				INSERT INTO aq_requests
				  (tenant_id, approval_id, request_type, action_category, severity, risk_score,
				   description, requested_action, target_asset, requester, current_approver,
				   status, risk_level, policy, created_at, updated_at)
				VALUES ($1,$2,'endpoint_task','endpoint','high',75,$3,$4,$5,$6,$7,'rejected','high','manager_approval',NOW(),NOW())
				RETURNING id
			`, tenantID, approvalID, desc, taskType, hostname, requestedBy, actor).Scan(&reqID)
			if err != nil {
				return err
			}
		}
		// #nosec G104 -- error is intentionally ignored at this call site
		_, _ = tx.Exec(`
			INSERT INTO aq_decisions (tenant_id, request_id, decision, actor, notes)
			VALUES ($1,$2,$3,$4,$5)
		`, tenantID, reqID, status, actor, notes)
		// #nosec G104 -- error is intentionally ignored at this call site
		_, _ = tx.Exec(`
			INSERT INTO aq_audit (tenant_id, request_id, approval_id, actor, action, details, ip_address)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
		`, tenantID, reqID, approvalID, actor, auditAction, desc, clientIP)
		return nil
	})
}

// ApproveTask — POST /api/tasks/:id/approve
func ApproveTask(c *gin.Context) {
	taskID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid task id"})
		return
	}

	tenantID := tenantIDFromContext(c)
	n, err := repositories.ApproveTask(taskID, tenantID, userIDFromContext(c))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if n == 0 {
		c.JSON(409, gin.H{"error": "Four-eyes policy: another administrator must approve this task (or it is no longer pending)."})
		return
	}

	username, _ := c.Get("username")
	user := fmt.Sprintf("%v", username)
	services.LogEvent("SOAR_ACTION_APPROVED", fmt.Sprintf("task #%d approved by %s", taskID, user), user)
	recordEndpointTaskDecision(tenantID, taskID, "approve", user, "Approved in Approval Queue", c.ClientIP())

	c.JSON(200, gin.H{"message": "task approved — agent will pick it up on next poll"})
}

// RejectTask — POST /api/tasks/:id/reject
// Body (optional): { "reason": "false positive, alert was benign" }
func RejectTask(c *gin.Context) {
	taskID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid task id"})
		return
	}

	var body struct {
		Reason string `json:"reason"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.Reason == "" {
		body.Reason = "rejected by analyst"
	}

	tenantID := tenantIDFromContext(c)
	n, err := repositories.RejectTask(taskID, body.Reason, tenantID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if n == 0 {
		c.JSON(409, gin.H{"error": "task is not awaiting approval (already approved, rejected, or expired)"})
		return
	}

	username, _ := c.Get("username")
	user := fmt.Sprintf("%v", username)
	services.LogEvent("SOAR_ACTION_REJECTED",
		fmt.Sprintf("task #%d rejected by %s: %s", taskID, user, body.Reason), user)
	recordEndpointTaskDecision(tenantID, taskID, "reject", user, body.Reason, c.ClientIP())

	c.JSON(200, gin.H{"message": "task rejected"})
}
