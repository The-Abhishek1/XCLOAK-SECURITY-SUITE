package repositories

import (
	"context"
	"database/sql"
	"xcloak-platform/database"
	"xcloak-platform/models"
)

// GetAgentTaskHistory returns all tasks (any status) for one agent, newest first.
func GetAgentTaskHistory(ctx context.Context, agentID string, tenantID int) ([]models.AgentTask, error) {
	tasks := []models.AgentTask{}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, agent_id, task_type, COALESCE(payload::text, '{}'), status,
			       result, created_at, completed_at, requested_by
			FROM agent_tasks WHERE agent_id=$1 AND tenant_id=$2
			ORDER BY id DESC LIMIT 200`, agentID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t models.AgentTask
			var payload string
			if err := rows.Scan(&t.ID, &t.AgentID, &t.TaskType, &payload, &t.Status,
				&t.Result, &t.CreatedAt, &t.CompletedAt, &t.RequestedBy); err != nil {
				return err
			}
			t.Payload = []byte(payload)
			tasks = append(tasks, t)
		}
		return rows.Err()
	})
	return tasks, err
}

// GetTaskByID returns a single task, scoped to tenantID — used to poll for
// script results.
func GetTaskByID(taskID string, tenantID int) (*models.AgentTask, error) {
	var t models.AgentTask
	var payloadStr, result string

	err := database.DB.QueryRow(`
		SELECT id, agent_id, task_type,
		       COALESCE(payload::text, '{}'),
		       status,
		       COALESCE(result, ''),
		       created_at, completed_at
		FROM agent_tasks WHERE id = $1 AND tenant_id = $2
	`, taskID, tenantID).Scan(
		&t.ID, &t.AgentID, &t.TaskType, &payloadStr,
		&t.Status, &result, &t.CreatedAt, &t.CompletedAt,
	)
	if err != nil {
		return nil, err
	}
	t.Payload = []byte(payloadStr)
	r := result
	t.Result = &r
	return &t, nil
}
