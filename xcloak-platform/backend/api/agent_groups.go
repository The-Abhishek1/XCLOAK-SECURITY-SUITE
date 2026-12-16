package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"xcloak-platform/database"
)

type AgentGroup struct {
	ID          int           `json:"id"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	AgentCount  int           `json:"agent_count"`
	AgentIDs    pq.Int64Array `json:"agent_ids"`
	CreatedAt   time.Time     `json:"created_at"`
}

func ListAgentGroups(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	groups := []AgentGroup{}
	err := database.WithTenantTx(c.Request.Context(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), `
			SELECT g.id, g.name, g.description, COUNT(m.agent_id),
			       COALESCE(array_agg(m.agent_id ORDER BY m.agent_id)
			           FILTER (WHERE m.agent_id IS NOT NULL), ARRAY[]::integer[]),
			       g.created_at
			FROM agent_groups g
			LEFT JOIN agent_group_members m ON m.group_id = g.id AND m.tenant_id = g.tenant_id
			WHERE g.tenant_id = $1
			GROUP BY g.id
			ORDER BY g.name, g.id
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g AgentGroup
			if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.AgentCount, &g.AgentIDs, &g.CreatedAt); err != nil {
				return err
			}
			groups = append(groups, g)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load agent groups"})
		return
	}
	c.JSON(http.StatusOK, groups)
}

func CreateAgentGroup(c *gin.Context) { saveAgentGroup(c, 0) }

func UpdateAgentGroup(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid group id"})
		return
	}
	saveAgentGroup(c, id)
}

var errAgentSelection = errors.New("one or more selected endpoints are unavailable")

func saveAgentGroup(c *gin.Context, id int) {
	var body struct {
		Name        string  `json:"name"`
		Description string  `json:"description"`
		AgentIDs    []int64 `json:"agent_ids"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid group"})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.Description = strings.TrimSpace(body.Description)
	if size := utf8.RuneCountInString(body.Name); size == 0 || size > 120 || len(body.Description) > 2000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "group name is required and must be at most 120 characters"})
		return
	}
	if len(body.AgentIDs) > 1000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "a group can contain at most 1000 endpoints"})
		return
	}
	tenantID := tenantIDFromContext(c)
	ctx := c.Request.Context()
	creating := id == 0
	group := AgentGroup{ID: id, Name: body.Name, Description: body.Description, AgentIDs: pq.Int64Array{}}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if creating {
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO agent_groups (tenant_id, name, description) VALUES ($1, $2, $3)
				RETURNING id, created_at
			`, tenantID, body.Name, body.Description).Scan(&group.ID, &group.CreatedAt); err != nil {
				return err
			}
		} else {
			if err := tx.QueryRowContext(ctx, `
				UPDATE agent_groups SET name = $1, description = $2
				WHERE id = $3 AND tenant_id = $4 RETURNING created_at
			`, body.Name, body.Description, id, tenantID).Scan(&group.CreatedAt); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				DELETE FROM agent_group_members WHERE group_id = $1 AND tenant_id = $2
			`, group.ID, tenantID); err != nil {
				return err
			}
		}

		if len(body.AgentIDs) > 0 {
			rows, err := tx.QueryContext(ctx, `
				WITH inserted AS (
				    INSERT INTO agent_group_members (tenant_id, group_id, agent_id)
				    SELECT a.tenant_id, $1, a.id FROM agents a
				    WHERE a.tenant_id = $2 AND a.id = ANY($3)
				      AND COALESCE(a.machine_id, '') NOT LIKE 'logsource-%'
				      AND NOT EXISTS (SELECT 1 FROM log_sources s WHERE s.agent_id = a.id AND s.tenant_id = a.tenant_id)
				    RETURNING agent_id
				)
				SELECT agent_id FROM inserted ORDER BY agent_id
			`, group.ID, tenantID, pq.Array(body.AgentIDs))
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var agentID int64
				if err := rows.Scan(&agentID); err != nil {
					return err
				}
				group.AgentIDs = append(group.AgentIDs, agentID)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			if len(group.AgentIDs) != len(body.AgentIDs) {
				return errAgentSelection
			}
		}
		group.AgentCount = len(group.AgentIDs)
		return recordTenantAudit(c, tx, tenantID, "AGENT_GROUP_SAVED", fmt.Sprintf("Group #%d saved with %d endpoints", group.ID, group.AgentCount))
	})
	var constraint *pq.Error
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "agent group not found"})
	case errors.Is(err, errAgentSelection):
		c.JSON(http.StatusBadRequest, gin.H{"error": "select distinct enrolled endpoints in this tenant"})
	case errors.As(err, &constraint) && constraint.Code == "23505":
		c.JSON(http.StatusConflict, gin.H{"error": "an agent group already has that name"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not save agent group"})
	case creating:
		c.JSON(http.StatusCreated, group)
	default:
		c.JSON(http.StatusOK, group)
	}
}

func DeleteAgentGroup(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid group id"})
		return
	}
	tenantID := tenantIDFromContext(c)
	err = database.WithTenantTx(c.Request.Context(), tenantID, func(tx *sql.Tx) error {
		var deleted int
		if err := tx.QueryRowContext(c.Request.Context(), `
			DELETE FROM agent_groups WHERE id = $1 AND tenant_id = $2 RETURNING id
		`, id, tenantID).Scan(&deleted); err != nil {
			return err
		}
		return recordTenantAudit(c, tx, tenantID, "AGENT_GROUP_DELETED", fmt.Sprintf("Group #%d deleted", id))
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "agent group not found"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not delete agent group"})
	default:
		c.JSON(http.StatusOK, gin.H{"ok": true})
	}
}

// BulkAgentAction checks the complete selection under the tenant context
// before persisting it. An unavailable endpoint rolls back the whole batch.
func BulkAgentAction(c *gin.Context) {
	var body struct {
		AgentIDs []int64        `json:"agent_ids"`
		Action   string         `json:"action"`
		Payload  map[string]any `json:"payload"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if err := c.ShouldBindJSON(&body); err != nil || len(body.AgentIDs) == 0 || len(body.AgentIDs) > 200 || body.Action == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action and between 1 and 200 agent ids required"})
		return
	}
	switch body.Action {
	case "collect_processes", "collect_packages", "vulnerability_scan", "isolate_host":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "action is unavailable for bulk requests"})
		return
	}
	status := "pending"
	if requiresManualTaskApproval(body.Action) {
		status = "pending_approval"
	}
	if body.Payload == nil {
		body.Payload = map[string]any{}
	}
	payload, err := json.Marshal(body.Payload)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid task payload"})
		return
	}
	tenantID := tenantIDFromContext(c)
	ctx := c.Request.Context()
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var owned int
		if err := tx.QueryRowContext(ctx, `
			SELECT count(*) FROM agents a WHERE a.tenant_id = $1 AND a.id = ANY($2)
			AND COALESCE(a.machine_id, '') NOT LIKE 'logsource-%'
			AND NOT EXISTS (SELECT 1 FROM log_sources s WHERE s.tenant_id = a.tenant_id AND s.agent_id = a.id)
		`, tenantID, pq.Array(body.AgentIDs)).Scan(&owned); err != nil {
			return err
		}
		if owned != len(body.AgentIDs) {
			return errAgentSelection
		}
		result, err := tx.ExecContext(ctx, `
			INSERT INTO agent_tasks (agent_id, task_type, payload, status, tenant_id)
			SELECT id, $2, $3, $5, tenant_id FROM agents a WHERE a.tenant_id = $1 AND a.id = ANY($4)
			AND COALESCE(a.machine_id, '') NOT LIKE 'logsource-%'
			AND NOT EXISTS (SELECT 1 FROM log_sources s WHERE s.tenant_id = a.tenant_id AND s.agent_id = a.id)
		`, tenantID, body.Action, string(payload), pq.Array(body.AgentIDs), status)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != int64(owned) {
			return errAgentSelection
		}
		return recordTenantAudit(c, tx, tenantID, "AGENT_BULK_QUEUED", fmt.Sprintf("%d tasks queued with status %s", count, status))
	})
	switch {
	case errors.Is(err, errAgentSelection):
		c.JSON(http.StatusNotFound, gin.H{"error": "one or more selected endpoints are unavailable"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not queue tasks"})
	default:
		dispatched := len(body.AgentIDs)
		if status == "pending_approval" {
			dispatched = 0
		}
		c.JSON(http.StatusOK, gin.H{"dispatched": dispatched, "total": len(body.AgentIDs), "status": status})
	}
}
