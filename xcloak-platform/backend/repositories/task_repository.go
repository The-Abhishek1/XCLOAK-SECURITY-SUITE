package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// CreateTask inserts a task, running inside a tenant-scoped transaction so
// the RLS INSERT policy's WITH CHECK (tenant_id = current_setting(...))
// passes. tenantID must be the tenant that owns task.AgentID.
func CreateTask(task models.AgentTask, tenantID int) error {
	payload := task.Payload
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO agent_tasks (agent_id, task_type, payload, tenant_id)
			VALUES ($1, $2, $3, $4)
		`, task.AgentID, task.TaskType, payload, tenantID)
		return err
	})
}

// CreateTaskPendingApproval inserts a task with status='pending_approval'
// instead of the default 'pending' — the agent's GetPendingTasks query only
// looks at status='pending', so the agent never sees it until an admin
// approves it via ApproveTask. Runs inside a tenant-scoped transaction so
// the RLS INSERT policy passes.
func CreateTaskPendingApproval(task models.AgentTask, tenantID int) error {
	_, err := QueueTaskForApproval(context.Background(), task, tenantID, "", 0)
	return err
}

// QueueTaskForApproval records the authenticated requester's identity.
func QueueTaskForApproval(ctx context.Context, task models.AgentTask, tenantID int, requester string, requesterID int) (int, error) {
	payload := task.Payload
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	var id int
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			INSERT INTO agent_tasks (agent_id, task_type, payload, status, tenant_id, requested_by, requested_by_user_id)
			VALUES ($1,$2,$3,'pending_approval',$4,NULLIF($5,''),NULLIF($6,0)) RETURNING id`,
			task.AgentID, task.TaskType, payload, tenantID, requester, requesterID).Scan(&id)
	})
	return id, err
}

// ApproveTask releases a pending_approval task for dispatch by flipping it
// to 'pending' — the agent will pick it up on its next poll. Scoped to
// tenantID so an admin can't approve/release another tenant's destructive
// action. Only affects rows still in pending_approval, so approving an
// already-expired/rejected/wrong-tenant task is a no-op (0 rows affected).
//
// For execute_script tasks, four-eyes separation of duties is enforced
// whenever the tenant has more than one active admin. In solo-admin tenants
// (<= 1 active admin), the sole authenticated administrator can approve after
// explicit review in the Approval Queue instead of being permanently deadlocked.
func ApproveTask(taskID int, tenantID int, approverID int) (int64, error) {
	var affected int64
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		res, err := tx.Exec(`
			UPDATE agent_tasks SET status = 'pending'
			WHERE id = $1 AND status = 'pending_approval' AND tenant_id = $2
			  AND (
			    task_type <> 'execute_script'
			    OR (requested_by_user_id IS NOT NULL AND requested_by_user_id <> NULLIF($3, 0))
			    OR (
			      NULLIF($3, 0) IS NOT NULL
			      AND (
			        SELECT COUNT(*)
			        FROM users
			        WHERE tenant_id = $2 AND role = 'admin' AND is_active = true
			      ) <= 1
			    )
			  )
		`, taskID, tenantID, approverID)
		if err != nil {
			return err
		}
		affected, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err
	}
	return affected, nil
}

// RejectTask marks a pending_approval task as rejected so it's never
// dispatched to the agent. Scoped to tenantID for the same reason as
// ApproveTask.
func RejectTask(taskID int, reason string, tenantID int) (int64, error) {
	var affected int64
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		res, err := tx.Exec(`
			UPDATE agent_tasks
			SET status = 'rejected', result = $2, completed_at = NOW()
			WHERE id = $1 AND status = 'pending_approval' AND tenant_id = $3
		`, taskID, reason, tenantID)
		if err != nil {
			return err
		}
		affected, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err
	}
	return affected, nil
}

func GetPendingTasks(agentID string) ([]models.AgentTask, error) {
	rows, err := database.DB.Query(`
		SELECT
			id,
			agent_id,
			task_type,
			COALESCE(payload, '{}')::text,
			status,
			result,
			created_at,
			completed_at
		FROM agent_tasks
		WHERE agent_id = $1
		AND status = 'pending'
		ORDER BY created_at
	`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tasks := []models.AgentTask{}
	for rows.Next() {
		var task models.AgentTask
		var payloadStr string
		err := rows.Scan(
			&task.ID,
			&task.AgentID,
			&task.TaskType,
			&payloadStr,
			&task.Status,
			&task.Result,
			&task.CreatedAt,
			&task.CompletedAt,
		)
		if err != nil {
			fmt.Println("Error scanning task row:", err)
			continue
		}
		if payloadStr == "" || payloadStr == "null" {
			payloadStr = "{}"
		}
		task.Payload = json.RawMessage(payloadStr)
		tasks = append(tasks, task)
	}
	return tasks, nil
}

func MarkTaskRunning(taskID int) error {
	_, err := database.DB.Exec(`
		UPDATE agent_tasks SET status = 'running' WHERE id = $1
	`, taskID)
	return err
}

// CompleteTask marks a task completed, scoped to agentID — without this,
// any agent's bearer token could submit a fabricated result for any other
// agent's task (including destructive SOAR actions), since RequireAgentAuth
// only proves the token is valid for SOME agent, not that it owns taskID.
func CompleteTask(taskID int, result string, agentID int) (tenantID int, taskType string, err error) {
	err = database.DB.QueryRow(`
		UPDATE agent_tasks
		SET status='completed', result=$1, completed_at=NOW()
		WHERE id=$2 AND agent_id=$3 AND status='running'
		RETURNING tenant_id, task_type
	`, result, taskID, agentID).Scan(&tenantID, &taskType)
	if errors.Is(err, sql.ErrNoRows) {
		err = fmt.Errorf("task not found")
	}
	return tenantID, taskType, err
}

// CreateInventoryTask records the actor and returns the persisted ID.
func CreateInventoryTask(ctx context.Context, task models.AgentTask, tenantID int, requestedBy string) (int, error) {
	payload := json.RawMessage("{}")
	if task.TaskType == "fim_scan" && len(task.Payload) > 0 && string(task.Payload) != "null" {
		payload = task.Payload
	}
	var id int
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			INSERT INTO agent_tasks (agent_id, tenant_id, task_type, payload, requested_by)
			VALUES ($1,$2,$3,$4::jsonb,NULLIF($5,''))
			RETURNING id`, task.AgentID, tenantID, task.TaskType, string(payload), requestedBy).Scan(&id)
	})
	return id, err
}

// ClaimAgentTasks prevents simultaneous polls from taking the same queued rows.
// Approval and tenant scope are checked while claiming and while taking results.
func ClaimAgentTasks(ctx context.Context, agentID, tenantID int) ([]models.AgentTask, error) {
	tasks := []models.AgentTask{}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			WITH ready AS (
				SELECT id FROM agent_tasks WHERE tenant_id=$1 AND agent_id=$2 AND status='pending'
				ORDER BY id FOR UPDATE SKIP LOCKED
			),
			claimed AS (
				UPDATE agent_tasks t SET status='running' FROM ready WHERE t.id=ready.id
				RETURNING t.id, t.agent_id, t.task_type, COALESCE(t.payload, '{}'::jsonb)::text,
				          t.created_at
			)
			SELECT * FROM claimed ORDER BY id`, tenantID, agentID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t := models.AgentTask{Status: "running"}
			var payload string
			if err := rows.Scan(&t.ID, &t.AgentID, &t.TaskType, &payload, &t.CreatedAt); err != nil {
				return err
			}
			t.Payload = json.RawMessage(payload)
			tasks = append(tasks, t)
		}
		return rows.Err()
	})
	return tasks, err
}

func RecordAgentTaskResult(ctx context.Context, tenantID, agentID, taskID int, result, status string) (string, error) {
	var taskType string
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `
			SELECT task_type FROM agent_tasks WHERE tenant_id=$1 AND agent_id=$2 AND id=$3
			AND status='running' FOR UPDATE`, tenantID, agentID, taskID).Scan(&taskType); err != nil {
			return err
		}
		if status == "failed" && !models.IsInventoryTask(taskType) {
			status = "completed"
		}
		if models.IsInventoryTask(taskType) && (strings.HasPrefix(result, "unknown task type:") ||
			(taskType == "collect_cron_jobs" && result == "cron job inventory collected")) {
			status = "failed"
			result = "This agent does not support this inventory task. Update the desktop agent."
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE agent_tasks SET status=$4, result=$5, completed_at=NOW()
			WHERE tenant_id=$1 AND agent_id=$2 AND id=$3`, tenantID, agentID, taskID, status, result)
		return err
	})
	return taskType, err
}
