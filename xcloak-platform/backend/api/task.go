package api

import (
	"database/sql"
	"errors"
	"log/slog"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"xcloak-platform/middleware"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func requiresManualTaskApproval(taskType string) bool {
	return services.IsDestructiveTask(taskType) || taskType == "restart_host" || taskType == "shutdown_host" || taskType == "update_agent" || taskType == "collect_memory"
}

func CreateTask(c *gin.Context) {

	var task models.AgentTask

	if err := c.ShouldBindJSON(&task); err != nil {

		c.JSON(400, gin.H{
			"error": err.Error(),
		})

		return
	}

	// task.AgentID comes straight from the request body — without this
	// check, any authenticated user (any role) could dispatch any task
	// type, including destructive ones, to an agent outside their tenant.
	target, err := repositories.GetAgentByID(strconv.Itoa(task.AgentID), tenantIDFromContext(c))
	if err != nil {
		c.JSON(404, gin.H{"error": "agent not found"})
		return
	}
	if task.TaskType == "collect_scheduled_tasks" || task.TaskType == "collect_cron_jobs" {
		switch services.ClassifyOS(target.OS) {
		case "linux", "windows":
		default:
			c.JSON(422, gin.H{"error": "scheduled-task inventory requires a Linux or Windows desktop agent"})
			return
		}
	}

	if task.TaskType == "execute_script" {
		switch services.ClassifyOS(target.OS) {
		case "linux", "windows":
		default:
			c.JSON(422, gin.H{"error": "remote script execution requires a Linux or Windows desktop agent (use Mobile MDM for Android devices)"})
			return
		}
		if userIDFromContext(c) <= 0 || !services.HasPermission(c.GetString("role"), tenantIDFromContext(c), "run_scripts") {
			c.JSON(403, gin.H{"error": "script permission required"})
			return
		}
	}

	if models.IsInventoryTask(task.TaskType) {
		id, err := repositories.CreateInventoryTask(c.Request.Context(), task, tenantIDFromContext(c), c.GetString("username"))
		if err != nil {
			slog.Error("could not queue inventory collection", "agent_id", task.AgentID, "err", err)
			c.JSON(500, gin.H{"error": "unable to queue inventory collection"})
			return
		}
		c.JSON(200, gin.H{"id": id, "status": "pending", "message": "Collection queued"})
		return
	}

	if requiresManualTaskApproval(task.TaskType) {
		id, err := repositories.QueueTaskForApproval(c.Request.Context(), task, tenantIDFromContext(c), c.GetString("username"), userIDFromContext(c))
		if err != nil {
			c.JSON(500, gin.H{"error": "unable to queue request for approval"})
			return
		}
		c.JSON(200, gin.H{"id": id, "status": "pending_approval", "message": "Task awaiting approval"})
		return
	}
	if err := services.CreateTask(task, tenantIDFromContext(c)); err != nil {

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, gin.H{
		"message": "Task Created",
		"status":  "pending",
	})
}

func GetAgentTasks(c *gin.Context) {
	agent := middleware.AgentFromContext(c)
	requestedID, err := strconv.Atoi(c.Param("id"))
	if err != nil || requestedID != agent.ID {
		c.JSON(403, gin.H{"error": "cannot fetch another agent's tasks"})
		return
	}
	tasks, err := repositories.ClaimAgentTasks(c.Request.Context(), agent.ID, agent.TenantID)
	if err != nil {
		slog.Error("could not claim agent tasks", "agent_id", agent.ID, "err", err)
		c.JSON(500, gin.H{"error": "unable to claim agent tasks"})
		return
	}
	c.JSON(200, gin.H{"count": len(tasks), "tasks": tasks})
}

func SubmitTaskResult(c *gin.Context) {
	var result models.TaskResult
	if c.ShouldBindJSON(&result) != nil || result.TaskID <= 0 {
		c.JSON(400, gin.H{"error": "invalid task result"})
		return
	}
	status := result.Status
	if status == "" {
		status = "completed"
	}
	if status != "completed" && status != "failed" {
		c.JSON(400, gin.H{"error": "invalid task result status"})
		return
	}
	agent := middleware.AgentFromContext(c)
	result.Result = strings.ReplaceAll(result.Result, "\x00", "\u2400")
	taskType, err := repositories.RecordAgentTaskResult(c.Request.Context(), agent.TenantID, agent.ID, result.TaskID, result.Result, status)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "running task not found"})
		return
	}
	if err != nil {
		slog.Error("could not store agent task result", "agent_id", agent.ID, "task_id", result.TaskID, "err", err)
		c.JSON(500, gin.H{"error": "unable to store agent task result"})
		return
	}
	go services.PublishTaskCompleted(agent.TenantID, result.TaskID, agent.ID, taskType, result.Result)
	c.JSON(200, gin.H{"message": "Result Received"})
}
