package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
	"xcloak-platform/services"
)

func InitSTETables() { createSTETables() }

func createSTETables() {
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS ste_tasks (
		id                  SERIAL PRIMARY KEY,
		tenant_id           TEXT NOT NULL,
		task_id             TEXT NOT NULL,
		name                TEXT NOT NULL,
		description         TEXT,
		category            TEXT NOT NULL DEFAULT 'security_operations',
		task_type           TEXT NOT NULL DEFAULT 'script_execution',
		script_language     TEXT,
		status              TEXT NOT NULL DEFAULT 'active',
		owner               TEXT,
		priority            TEXT NOT NULL DEFAULT 'medium',
		schedule_type       TEXT NOT NULL DEFAULT 'cron',
		cron_expr           TEXT,
		schedule_config     TEXT DEFAULT '{}',
		target_type         TEXT NOT NULL DEFAULT 'all',
		target_ids          TEXT DEFAULT '[]',
		trigger_conditions  TEXT DEFAULT '[]',
		max_runtime         INTEGER DEFAULT 3600,
		retry_attempts      INTEGER DEFAULT 3,
		retry_delay         INTEGER DEFAULT 60,
		timeout             INTEGER DEFAULT 300,
		parallel            BOOLEAN DEFAULT FALSE,
		concurrency_limit   INTEGER DEFAULT 5,
		dependencies        TEXT DEFAULT '[]',
		requires_approval   BOOLEAN DEFAULT FALSE,
		approval_policy     TEXT,
		tags                TEXT DEFAULT '[]',
		enabled             BOOLEAN DEFAULT TRUE,
		last_run_at         TIMESTAMP,
		next_run_at         TIMESTAMP,
		run_count           INTEGER DEFAULT 0,
		success_count       INTEGER DEFAULT 0,
		failure_count       INTEGER DEFAULT 0,
		avg_duration        INTEGER DEFAULT 0,
		created_by          TEXT NOT NULL DEFAULT 'system',
		created_at          TIMESTAMP DEFAULT NOW(),
		updated_at          TIMESTAMP DEFAULT NOW()
	)`)
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS ste_executions (
		id              SERIAL PRIMARY KEY,
		tenant_id       TEXT NOT NULL,
		execution_id    TEXT NOT NULL,
		task_id         TEXT NOT NULL,
		task_name       TEXT NOT NULL,
		start_time      TIMESTAMP DEFAULT NOW(),
		end_time        TIMESTAMP,
		duration        INTEGER,
		status          TEXT NOT NULL DEFAULT 'running',
		trigger         TEXT NOT NULL DEFAULT 'scheduled',
		executed_by     TEXT NOT NULL DEFAULT 'system',
		target_count    INTEGER DEFAULT 0,
		success_count   INTEGER DEFAULT 0,
		failure_count   INTEGER DEFAULT 0,
		output_logs     TEXT,
		error_message   TEXT,
		exit_code       INTEGER,
		created_at      TIMESTAMP DEFAULT NOW()
	)`)
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS ste_approvals (
		id              SERIAL PRIMARY KEY,
		tenant_id       TEXT NOT NULL,
		task_id         TEXT NOT NULL,
		task_name       TEXT NOT NULL,
		execution_id    TEXT,
		requester       TEXT NOT NULL,
		approver        TEXT,
		status          TEXT NOT NULL DEFAULT 'pending',
		reason          TEXT,
		decision_note   TEXT,
		policy          TEXT NOT NULL DEFAULT 'manual',
		decided_at      TIMESTAMP,
		expires_at      TIMESTAMP,
		created_at      TIMESTAMP DEFAULT NOW()
	)`)
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS ste_notifications (
		id           SERIAL PRIMARY KEY,
		tenant_id    TEXT NOT NULL,
		task_id      TEXT,
		task_name    TEXT,
		event_type   TEXT NOT NULL,
		message      TEXT NOT NULL,
		severity     TEXT NOT NULL DEFAULT 'info',
		read         BOOLEAN DEFAULT FALSE,
		created_at   TIMESTAMP DEFAULT NOW()
	)`)
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS ste_audit (
		id          SERIAL PRIMARY KEY,
		tenant_id   TEXT NOT NULL,
		task_id     TEXT,
		task_name   TEXT,
		action      TEXT NOT NULL,
		actor       TEXT NOT NULL,
		details     TEXT,
		created_at  TIMESTAMP DEFAULT NOW()
	)`)
	// agent_task_ids carries the real agent_tasks.id rows a dispatched
	// execution is waiting on — used by syncSTEExecution to reflect genuine
	// agent-reported completion instead of a timer-based fake result.
	database.DB.Exec(`ALTER TABLE ste_executions ADD COLUMN IF NOT EXISTS agent_task_ids TEXT DEFAULT '[]'`)
}

func steAudit(tid int, taskID, taskName, action, actor, details string) {
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		tx.Exec(`INSERT INTO ste_audit (tenant_id,task_id,task_name,action,actor,details)
			VALUES ($1,$2,$3,$4,$5,$6)`, tid, taskID, taskName, action, actor, details)
		return nil
	})
}

func steNotify(tid int, taskID, taskName, eventType, message, severity string) {
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		tx.Exec(`INSERT INTO ste_notifications (tenant_id,task_id,task_name,event_type,message,severity)
			VALUES ($1,$2,$3,$4,$5,$6)`, tid, taskID, taskName, eventType, message, severity)
		return nil
	})
}

// GET /api/ste/dashboard
func GetSTEDashboard(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var totalTasks, activeTasks, pausedTasks, failedTasksCount int
	var runningExec, completedExec, failedExec, totalExec int
	var avgDuration float64
	var pendingApprovals, unreadNotifications int

	type upcoming struct {
		TaskID    string `json:"task_id"`
		Name      string `json:"name"`
		NextRunAt string `json:"next_run_at"`
	}
	upcomingList := []upcoming{}

	type recentFail struct {
		TaskName  string `json:"task_name"`
		Status    string `json:"status"`
		StartTime string `json:"start_time"`
	}
	recentFails := []recentFail{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		count := func(where string, args ...any) int {
			var n int
			tx.QueryRow(`SELECT COUNT(*) FROM ste_tasks WHERE tenant_id=$1`+where, append([]any{tid}, args...)...).Scan(&n)
			return n
		}
		countExec := func(where string, args ...any) int {
			var n int
			tx.QueryRow(`SELECT COUNT(*) FROM ste_executions WHERE tenant_id=$1`+where, append([]any{tid}, args...)...).Scan(&n)
			return n
		}
		totalTasks = count(``)
		activeTasks = count(` AND status='active' AND enabled=TRUE`)
		pausedTasks = count(` AND enabled=FALSE`)
		failedTasksCount = count(` AND failure_count>0`)
		runningExec = countExec(` AND status='running'`)
		completedExec = countExec(` AND status='completed'`)
		failedExec = countExec(` AND status='failed'`)
		totalExec = countExec(``)

		tx.QueryRow(`SELECT COALESCE(AVG(duration),0) FROM ste_executions WHERE tenant_id=$1 AND status='completed'`, tid).Scan(&avgDuration)
		tx.QueryRow(`SELECT COUNT(*) FROM ste_approvals WHERE tenant_id=$1 AND status='pending'`, tid).Scan(&pendingApprovals)
		tx.QueryRow(`SELECT COUNT(*) FROM ste_notifications WHERE tenant_id=$1 AND read=FALSE`, tid).Scan(&unreadNotifications)

		// Upcoming executions (next 5)
		rows, _ := tx.Query(`SELECT task_id,name,next_run_at FROM ste_tasks WHERE tenant_id=$1 AND enabled=TRUE AND next_run_at IS NOT NULL ORDER BY next_run_at ASC LIMIT 5`, tid)
		if rows != nil {
			for rows.Next() {
				var u upcoming
				var t time.Time
				rows.Scan(&u.TaskID, &u.Name, &t)
				u.NextRunAt = t.Format(time.RFC3339)
				upcomingList = append(upcomingList, u)
			}
			rows.Close()
		}

		// Recent failures
		failRows, _ := tx.Query(`SELECT task_name,status,start_time FROM ste_executions WHERE tenant_id=$1 AND status='failed' ORDER BY start_time DESC LIMIT 5`, tid)
		if failRows != nil {
			for failRows.Next() {
				var f recentFail
				var t time.Time
				failRows.Scan(&f.TaskName, &f.Status, &t)
				f.StartTime = t.Format(time.RFC3339)
				recentFails = append(recentFails, f)
			}
			failRows.Close()
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"total_tasks":          totalTasks,
		"active_tasks":         activeTasks,
		"paused_tasks":         pausedTasks,
		"running_tasks":        runningExec,
		"failed_tasks":         failedTasksCount,
		"completed_executions": completedExec,
		"failed_executions":    failedExec,
		"total_executions":     totalExec,
		"avg_execution_time":   avgDuration,
		"pending_approvals":    pendingApprovals,
		"unread_notifications": unreadNotifications,
		"upcoming_executions":  upcomingList,
		"recent_failures":      recentFails,
	})
}

// GET /api/ste/tasks
func GetSTETasks(c *gin.Context) {
	tid := tenantIDFromContext(c)
	search := c.Query("search")
	category := c.Query("category")
	status := c.Query("status")
	taskType := c.Query("task_type")
	owner := c.Query("owner")
	scheduleType := c.Query("schedule_type")
	tag := c.Query("tag")
	limit := parseLimit(c, 200)

	q := `SELECT id,task_id,name,description,category,task_type,script_language,status,owner,priority,
		schedule_type,cron_expr,schedule_config,target_type,target_ids,trigger_conditions,
		max_runtime,retry_attempts,retry_delay,timeout,parallel,concurrency_limit,
		dependencies,requires_approval,approval_policy,tags,enabled,
		last_run_at,next_run_at,run_count,success_count,failure_count,avg_duration,
		created_by,created_at,updated_at
		FROM ste_tasks WHERE tenant_id=$1`
	args := []any{tid}
	i := 2

	if category != "" {
		q += fmt.Sprintf(` AND category=$%d`, i)
		args = append(args, category)
		i++
	}
	if status != "" {
		q += fmt.Sprintf(` AND status=$%d`, i)
		args = append(args, status)
		i++
	}
	if taskType != "" {
		q += fmt.Sprintf(` AND task_type=$%d`, i)
		args = append(args, taskType)
		i++
	}
	if owner != "" {
		q += fmt.Sprintf(` AND owner ILIKE $%d`, i)
		args = append(args, "%"+owner+"%")
		i++
	}
	if scheduleType != "" {
		q += fmt.Sprintf(` AND schedule_type=$%d`, i)
		args = append(args, scheduleType)
		i++
	}
	if tag != "" {
		q += fmt.Sprintf(` AND tags LIKE $%d`, i)
		args = append(args, "%"+tag+"%")
		i++
	}
	if search != "" {
		q += fmt.Sprintf(` AND (name ILIKE $%d OR task_id ILIKE $%d OR description ILIKE $%d OR owner ILIKE $%d)`, i, i, i, i)
		args = append(args, "%"+search+"%")
		i++
	}
	q += fmt.Sprintf(` ORDER BY created_at DESC LIMIT $%d`, i)
	args = append(args, limit)

	tasks := []map[string]any{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id, maxRuntime, retryAttempts, retryDelay, timeout, concurrencyLimit int
				runCount, successCount, failureCount, avgDuration                    int
				parallel, requiresApproval, enabled                                  bool
				taskID, name, category2, taskType2, scriptLang, status2, owner2      string
				priority, schedType, cronExpr, schedCfg, targetType                  string
				targetIDs, triggerConds, deps, approvalPolicy, tags, createdBy       string
				description                                                          string
				lastRunAt, nextRunAt                                                 *time.Time
				createdAt, updatedAt                                                 time.Time
			)
			rows.Scan(
				&id, &taskID, &name, &description, &category2, &taskType2, &scriptLang, &status2, &owner2, &priority,
				&schedType, &cronExpr, &schedCfg, &targetType, &targetIDs, &triggerConds,
				&maxRuntime, &retryAttempts, &retryDelay, &timeout, &parallel, &concurrencyLimit,
				&deps, &requiresApproval, &approvalPolicy, &tags, &enabled,
				&lastRunAt, &nextRunAt, &runCount, &successCount, &failureCount, &avgDuration,
				&createdBy, &createdAt, &updatedAt,
			)
			t := map[string]any{
				"id": id, "task_id": taskID, "name": name, "description": description,
				"category": category2, "task_type": taskType2, "script_language": scriptLang,
				"status": status2, "owner": owner2, "priority": priority,
				"schedule_type": schedType, "cron_expr": cronExpr, "schedule_config": schedCfg,
				"target_type": targetType, "target_ids": targetIDs, "trigger_conditions": triggerConds,
				"max_runtime": maxRuntime, "retry_attempts": retryAttempts, "retry_delay": retryDelay,
				"timeout": timeout, "parallel": parallel, "concurrency_limit": concurrencyLimit,
				"dependencies": deps, "requires_approval": requiresApproval, "approval_policy": approvalPolicy,
				"tags": tags, "enabled": enabled,
				"run_count": runCount, "success_count": successCount, "failure_count": failureCount,
				"avg_duration": avgDuration, "created_by": createdBy,
				"created_at": createdAt.Format(time.RFC3339), "updated_at": updatedAt.Format(time.RFC3339),
			}
			if lastRunAt != nil {
				t["last_run_at"] = lastRunAt.Format(time.RFC3339)
			}
			if nextRunAt != nil {
				t["next_run_at"] = nextRunAt.Format(time.RFC3339)
			}
			tasks = append(tasks, t)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, tasks)
}

// GET /api/ste/tasks/:id
func GetSTETask(c *gin.Context) {
	tid := tenantIDFromContext(c)
	id := c.Param("id")
	var row map[string]any
	var (
		dbID, maxRuntime, retryAttempts, retryDelay, timeout, concurrencyLimit int
		runCount, successCount, failureCount, avgDuration                      int
		parallel, requiresApproval, enabled                                    bool
		taskID, name, cat, tt, sl, st, own, pri, sched, cron, scfg, tgt        string
		tids, trig, deps, apol, tags, cb, desc                                 string
		lr, nr                                                                 *time.Time
		ca                                                                     time.Time
	)
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT id,task_id,name,description,category,task_type,script_language,status,owner,priority,
			schedule_type,cron_expr,schedule_config,target_type,target_ids,trigger_conditions,
			max_runtime,retry_attempts,retry_delay,timeout,parallel,concurrency_limit,
			dependencies,requires_approval,approval_policy,tags,enabled,
			last_run_at,next_run_at,run_count,success_count,failure_count,avg_duration,created_by,created_at
			FROM ste_tasks WHERE tenant_id=$1 AND id=$2`, tid, id).Scan(&dbID, &taskID, &name, &desc, &cat, &tt, &sl, &st, &own, &pri,
			&sched, &cron, &scfg, &tgt, &tids, &trig,
			&maxRuntime, &retryAttempts, &retryDelay, &timeout, &parallel, &concurrencyLimit,
			&deps, &requiresApproval, &apol, &tags, &enabled,
			&lr, &nr, &runCount, &successCount, &failureCount, &avgDuration, &cb, &ca)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	row = map[string]any{
		"id": dbID, "task_id": taskID, "name": name, "description": desc,
		"category": cat, "task_type": tt, "script_language": sl, "status": st,
		"owner": own, "priority": pri, "schedule_type": sched, "cron_expr": cron,
		"schedule_config": scfg, "target_type": tgt, "target_ids": tids,
		"trigger_conditions": trig, "max_runtime": maxRuntime, "retry_attempts": retryAttempts,
		"retry_delay": retryDelay, "timeout": timeout, "parallel": parallel,
		"concurrency_limit": concurrencyLimit, "dependencies": deps,
		"requires_approval": requiresApproval, "approval_policy": apol,
		"tags": tags, "enabled": enabled, "run_count": runCount,
		"success_count": successCount, "failure_count": failureCount, "avg_duration": avgDuration,
		"created_by": cb, "created_at": ca.Format(time.RFC3339),
	}
	if lr != nil {
		row["last_run_at"] = lr.Format(time.RFC3339)
	}
	if nr != nil {
		row["next_run_at"] = nr.Format(time.RFC3339)
	}
	c.JSON(http.StatusOK, row)
}

// POST /api/ste/tasks
func PostSTETask(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		Name              string `json:"name"`
		Description       string `json:"description"`
		Category          string `json:"category"`
		TaskType          string `json:"task_type"`
		ScriptLanguage    string `json:"script_language"`
		Owner             string `json:"owner"`
		Priority          string `json:"priority"`
		ScheduleType      string `json:"schedule_type"`
		CronExpr          string `json:"cron_expr"`
		ScheduleConfig    string `json:"schedule_config"`
		TargetType        string `json:"target_type"`
		TargetIDs         string `json:"target_ids"`
		TriggerConditions string `json:"trigger_conditions"`
		MaxRuntime        int    `json:"max_runtime"`
		RetryAttempts     int    `json:"retry_attempts"`
		RetryDelay        int    `json:"retry_delay"`
		Timeout           int    `json:"timeout"`
		Parallel          bool   `json:"parallel"`
		ConcurrencyLimit  int    `json:"concurrency_limit"`
		Dependencies      string `json:"dependencies"`
		RequiresApproval  bool   `json:"requires_approval"`
		ApprovalPolicy    string `json:"approval_policy"`
		Tags              string `json:"tags"`
		Enabled           bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if b.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name required"})
		return
	}
	setDefault := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	b.Category = setDefault(b.Category, "security_operations")
	b.TaskType = setDefault(b.TaskType, "script_execution")
	b.Priority = setDefault(b.Priority, "medium")
	b.ScheduleType = setDefault(b.ScheduleType, "cron")
	b.TargetType = setDefault(b.TargetType, "all")
	b.ScheduleConfig = setDefault(b.ScheduleConfig, "{}")
	b.TargetIDs = setDefault(b.TargetIDs, "[]")
	b.TriggerConditions = setDefault(b.TriggerConditions, "[]")
	b.Dependencies = setDefault(b.Dependencies, "[]")
	b.Tags = setDefault(b.Tags, "[]")
	if b.MaxRuntime == 0 {
		b.MaxRuntime = 3600
	}
	if b.RetryAttempts == 0 {
		b.RetryAttempts = 3
	}
	if b.RetryDelay == 0 {
		b.RetryDelay = 60
	}
	if b.Timeout == 0 {
		b.Timeout = 300
	}
	if b.ConcurrencyLimit == 0 {
		b.ConcurrencyLimit = 5
	}

	taskID := fmt.Sprintf("ST-%06d", rand.Intn(999999))
	// This used to only compute next_run_at when cron_expr was non-empty —
	// meaning every non-cron schedule_type (one_time/hourly/daily/weekly/
	// monthly/yearly, the vast majority of the SCHEDULE_TYPES the create
	// form offers) got next_run_at=NULL at creation, so those tasks never
	// appeared in "Upcoming Executions" and (now that a real scheduler
	// exists) would never be picked up for dispatch either.
	nextRun := services.NextSTERunTime(b.ScheduleType, b.CronExpr)

	var id int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`INSERT INTO ste_tasks
			(tenant_id,task_id,name,description,category,task_type,script_language,status,owner,priority,
			schedule_type,cron_expr,schedule_config,target_type,target_ids,trigger_conditions,
			max_runtime,retry_attempts,retry_delay,timeout,parallel,concurrency_limit,
			dependencies,requires_approval,approval_policy,tags,enabled,next_run_at,created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'active',$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)
			RETURNING id`,
			tid, taskID, b.Name, b.Description, b.Category, b.TaskType, b.ScriptLanguage, b.Owner, b.Priority,
			b.ScheduleType, b.CronExpr, b.ScheduleConfig, b.TargetType, b.TargetIDs, b.TriggerConditions,
			b.MaxRuntime, b.RetryAttempts, b.RetryDelay, b.Timeout, b.Parallel, b.ConcurrencyLimit,
			b.Dependencies, b.RequiresApproval, b.ApprovalPolicy, b.Tags, b.Enabled, nextRun, actor,
		).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	steAudit(tid, taskID, b.Name, "created", actor, "Task created")
	c.JSON(http.StatusCreated, gin.H{"id": id, "task_id": taskID})
}

// PATCH /api/ste/tasks/:id
func PatchSTETask(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	id := c.Param("id")
	var b map[string]any
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Toggle enabled
	if enabled, ok := b["enabled"]; ok {
		var taskID, name string
		err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			if _, err := tx.Exec(`UPDATE ste_tasks SET enabled=$1, updated_at=NOW() WHERE tenant_id=$2 AND id=$3`, enabled, tid, id); err != nil {
				return err
			}
			tx.QueryRow(`SELECT task_id, name FROM ste_tasks WHERE id=$1`, id).Scan(&taskID, &name)
			return nil
		})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		action := "enabled"
		if enabled == false {
			action = "disabled"
		}
		steAudit(tid, taskID, name, action, actor, "")
		c.JSON(http.StatusOK, gin.H{"ok": true})
		return
	}

	// General update
	var taskID, name string
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE ste_tasks SET
			name=COALESCE(NULLIF($3,''),name),
			description=COALESCE(NULLIF($4,''),description),
			owner=COALESCE(NULLIF($5,''),owner),
			priority=COALESCE(NULLIF($6,''),priority),
			cron_expr=COALESCE(NULLIF($7,''),cron_expr),
			schedule_type=COALESCE(NULLIF($8,''),schedule_type),
			requires_approval=$9,
			tags=COALESCE(NULLIF($10,''),tags),
			updated_at=NOW()
			WHERE tenant_id=$1 AND id=$2`,
			tid, id,
			b["name"], b["description"], b["owner"], b["priority"],
			b["cron_expr"], b["schedule_type"], b["requires_approval"], b["tags"],
		); err != nil {
			return err
		}
		tx.QueryRow(`SELECT task_id, name FROM ste_tasks WHERE id=$1`, id).Scan(&taskID, &name)
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	steAudit(tid, taskID, name, "modified", actor, "Task updated")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// DELETE /api/ste/tasks/:id
func DeleteSTETask(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	id := c.Param("id")
	var taskID, name string
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		tx.QueryRow(`SELECT task_id, name FROM ste_tasks WHERE id=$1`, id).Scan(&taskID, &name)
		tx.Exec(`DELETE FROM ste_tasks WHERE tenant_id=$1 AND id=$2`, tid, id)
		return nil
	})
	steAudit(tid, taskID, name, "deleted", actor, "Task deleted")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// POST /api/ste/tasks/:id/run
func PostSTERunTask(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	id := c.Param("id")

	var taskID, name string
	var requiresApproval bool
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT task_id, name, requires_approval FROM ste_tasks WHERE tenant_id=$1 AND id=$2`, tid, id).Scan(&taskID, &name, &requiresApproval)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "task not found"})
		return
	}

	if requiresApproval {
		var approvalID int
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`INSERT INTO ste_approvals
				(tenant_id,task_id,task_name,requester,status,policy,expires_at)
				VALUES ($1,$2,$3,$4,'pending','manual',NOW()+INTERVAL '24 hours')
				RETURNING id`, tid, taskID, name, actor).Scan(&approvalID)
		})
		steNotify(tid, taskID, name, "approval_required", fmt.Sprintf("Task '%s' requires approval before execution", name), "warning")
		steAudit(tid, taskID, name, "approval_requested", actor, "Manual run requested approval")
		c.JSON(http.StatusAccepted, gin.H{"status": "pending_approval", "approval_id": approvalID})
		return
	}

	execID, status, err := services.ExecuteSTETaskNow(tid, id, taskID, name, "manual", actor)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": status, "execution_id": execID})
}

// GET /api/ste/executions
func GetSTEExecutions(c *gin.Context) {
	tid := tenantIDFromContext(c)
	taskID := c.Query("task_id")
	status := c.Query("status")
	trigger := c.Query("trigger")
	limit := parseLimit(c, 100)

	q := `SELECT id,execution_id,task_id,task_name,start_time,end_time,duration,status,trigger,
		executed_by,target_count,success_count,failure_count,output_logs,error_message,exit_code
		FROM ste_executions WHERE tenant_id=$1`
	args := []any{tid}
	i := 2
	if taskID != "" {
		q += fmt.Sprintf(` AND task_id=$%d`, i)
		args = append(args, taskID)
		i++
	}
	if status != "" {
		q += fmt.Sprintf(` AND status=$%d`, i)
		args = append(args, status)
		i++
	}
	if trigger != "" {
		q += fmt.Sprintf(` AND trigger=$%d`, i)
		args = append(args, trigger)
		i++
	}
	q += fmt.Sprintf(` ORDER BY start_time DESC LIMIT $%d`, i)
	args = append(args, limit)

	execs := []map[string]any{}
	runningIdx := map[int]int{} // db row id -> index into execs
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id, targetCount, successCount, failureCount int
				duration, exitCode                          *int
				execID, taskID2, taskName, status2          string
				trigger2, executedBy                        string
				outputLogs, errMsg                          *string
				startTime                                   time.Time
				endTime                                     *time.Time
			)
			rows.Scan(&id, &execID, &taskID2, &taskName, &startTime, &endTime, &duration, &status2,
				&trigger2, &executedBy, &targetCount, &successCount, &failureCount, &outputLogs, &errMsg, &exitCode)
			e := map[string]any{
				"id": id, "execution_id": execID, "task_id": taskID2, "task_name": taskName,
				"start_time": startTime.Format(time.RFC3339), "status": status2,
				"trigger": trigger2, "executed_by": executedBy,
				"target_count": targetCount, "success_count": successCount, "failure_count": failureCount,
			}
			if endTime != nil {
				e["end_time"] = endTime.Format(time.RFC3339)
			}
			if duration != nil {
				e["duration"] = *duration
			}
			if exitCode != nil {
				e["exit_code"] = *exitCode
			}
			if outputLogs != nil {
				e["output_logs"] = *outputLogs
			}
			if errMsg != nil {
				e["error_message"] = *errMsg
			}
			execs = append(execs, e)
			if status2 == "running" {
				runningIdx[id] = len(execs) - 1
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// syncSTEExecutions used to exist in this file with zero callers
	// anywhere in the codebase — every dispatched execution stayed
	// "running" forever regardless of real agent completion. Sync on read
	// so a user viewing this tab sees fresh state immediately; the
	// scheduler tick's SyncAllRunningSTEExecutions covers it in the
	// background even when nobody's looking.
	if len(runningIdx) > 0 {
		ids := make([]int, 0, len(runningIdx))
		for id := range runningIdx {
			ids = append(ids, id)
		}
		services.SyncSTEExecutions(tid, ids)
		for id, idx := range runningIdx {
			var st, statusOut string
			var duration, exitCode *int
			var endTime *time.Time
			scanErr := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
				return tx.QueryRow(`SELECT status,duration,exit_code,end_time FROM ste_executions WHERE id=$1`, id).
					Scan(&st, &duration, &exitCode, &endTime)
			})
			if scanErr == nil {
				statusOut = st
				execs[idx]["status"] = statusOut
				if duration != nil {
					execs[idx]["duration"] = *duration
				}
				if exitCode != nil {
					execs[idx]["exit_code"] = *exitCode
				}
				if endTime != nil {
					execs[idx]["end_time"] = endTime.Format(time.RFC3339)
				}
			}
		}
	}
	c.JSON(http.StatusOK, execs)
}

// GET /api/ste/upcoming
func GetSTEUpcoming(c *gin.Context) {
	tid := tenantIDFromContext(c)
	items := []map[string]any{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT task_id,name,category,task_type,next_run_at,cron_expr,owner,priority
			FROM ste_tasks WHERE tenant_id=$1 AND enabled=TRUE AND next_run_at IS NOT NULL
			ORDER BY next_run_at ASC LIMIT 50`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var taskID, name, cat, tt, cron, owner, priority string
			var nextRun time.Time
			rows.Scan(&taskID, &name, &cat, &tt, &nextRun, &cron, &owner, &priority)
			items = append(items, map[string]any{
				"task_id": taskID, "name": name, "category": cat, "task_type": tt,
				"next_run_at": nextRun.Format(time.RFC3339), "cron_expr": cron,
				"owner": owner, "priority": priority,
			})
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusOK, []any{})
		return
	}
	c.JSON(http.StatusOK, items)
}

// GET /api/ste/approvals
func GetSTEApprovals(c *gin.Context) {
	tid := tenantIDFromContext(c)
	status := c.Query("status")
	q := `SELECT id,task_id,task_name,execution_id,requester,approver,status,reason,decision_note,policy,decided_at,expires_at,created_at
		FROM ste_approvals WHERE tenant_id=$1`
	args := []any{tid}
	if status != "" {
		q += ` AND status=$2`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC LIMIT 100`
	items := []map[string]any{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var taskID, taskName, requester, status2, policy string
			var execID, approver, reason, decisionNote *string
			var decidedAt, expiresAt *time.Time
			var createdAt time.Time
			rows.Scan(&id, &taskID, &taskName, &execID, &requester, &approver, &status2, &reason, &decisionNote, &policy, &decidedAt, &expiresAt, &createdAt)
			it := map[string]any{
				"id": id, "task_id": taskID, "task_name": taskName,
				"requester": requester, "status": status2, "policy": policy,
				"created_at": createdAt.Format(time.RFC3339),
			}
			if execID != nil {
				it["execution_id"] = *execID
			}
			if approver != nil {
				it["approver"] = *approver
			}
			if reason != nil {
				it["reason"] = *reason
			}
			if decisionNote != nil {
				it["decision_note"] = *decisionNote
			}
			if decidedAt != nil {
				it["decided_at"] = decidedAt.Format(time.RFC3339)
			}
			if expiresAt != nil {
				it["expires_at"] = expiresAt.Format(time.RFC3339)
			}
			items = append(items, it)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusOK, []any{})
		return
	}
	c.JSON(http.StatusOK, items)
}

// POST /api/ste/approvals/:id/decide
func PostSTEApprovalDecide(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	id := c.Param("id")
	var b struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	c.ShouldBindJSON(&b)
	if b.Decision != "approved" && b.Decision != "rejected" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "decision must be approved or rejected"})
		return
	}
	var taskID, taskName string
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE ste_approvals SET status=$1,approver=$2,decision_note=$3,decided_at=NOW() WHERE tenant_id=$4 AND id=$5`,
			b.Decision, actor, b.Note, tid, id)
		if err != nil {
			return err
		}
		tx.QueryRow(`SELECT task_id,task_name FROM ste_approvals WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(&taskID, &taskName)
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	steAudit(tid, taskID, taskName, b.Decision, actor, b.Note)
	severity := "info"
	if b.Decision == "rejected" {
		severity = "warning"
	}
	steNotify(tid, taskID, taskName, "approval_"+b.Decision, fmt.Sprintf("Task '%s' %s by %s", taskName, b.Decision, actor), severity)

	// Approving used to only flip ste_approvals.status — it never actually
	// dispatched the task, and PostSTERunTask unconditionally re-checks
	// requires_approval on every "Run Now" click regardless of any existing
	// decision, so a task with requires_approval=true could never run at
	// all: approving it did nothing, and running it again just filed
	// another pending approval request. Dispatch for real once approved.
	if b.Decision == "approved" {
		var dbID int
		found := false
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			found = tx.QueryRow(`SELECT id FROM ste_tasks WHERE tenant_id=$1 AND task_id=$2`, tid, taskID).Scan(&dbID) == nil
			return nil
		})
		if found {
			execID, status, execErr := services.ExecuteSTETaskNow(tid, strconv.Itoa(dbID), taskID, taskName, "manual", actor)
			if execErr == nil {
				c.JSON(http.StatusOK, gin.H{"ok": true, "execution_id": execID, "status": status})
				return
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GET /api/ste/notifications
func GetSTENotifications(c *gin.Context) {
	tid := tenantIDFromContext(c)
	items := []map[string]any{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id,task_id,task_name,event_type,message,severity,read,created_at
			FROM ste_notifications WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 100`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var taskID, eventType, message, severity string
			var taskName *string
			var read bool
			var createdAt time.Time
			rows.Scan(&id, &taskID, &taskName, &eventType, &message, &severity, &read, &createdAt)
			it := map[string]any{
				"id": id, "task_id": taskID, "event_type": eventType,
				"message": message, "severity": severity, "read": read,
				"created_at": createdAt.Format(time.RFC3339),
			}
			if taskName != nil {
				it["task_name"] = *taskName
			}
			items = append(items, it)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusOK, []any{})
		return
	}
	c.JSON(http.StatusOK, items)
}

// PATCH /api/ste/notifications/read
func PatchSTENotificationsRead(c *gin.Context) {
	tid := tenantIDFromContext(c)
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		tx.Exec(`UPDATE ste_notifications SET read=TRUE WHERE tenant_id=$1`, tid)
		return nil
	})
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GET /api/ste/analytics
func GetSTEAnalytics(c *gin.Context) {
	tid := tenantIDFromContext(c)

	type catStat struct {
		Category    string  `json:"category"`
		Total       int     `json:"total"`
		SuccessRate float64 `json:"success_rate"`
		AvgDuration float64 `json:"avg_duration"`
	}
	// ste_executions itself has no category column — it only exists on
	// ste_tasks. This query used to select category directly from
	// ste_executions, which fails outright (undefined column) on every
	// call, silently discarded via the ignored Query error — by_category
	// was permanently empty regardless of how much real execution data
	// existed. Joined to ste_tasks for the real category, mirroring the
	// by_task_type query just below, which already does this correctly.
	catStats := []catStat{}
	type typeStat struct {
		TaskType   string `json:"task_type"`
		Executions int    `json:"executions"`
	}
	typeStats := []typeStat{}
	var totalCompleted, totalFailed int
	var totalDuration float64
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, _ := tx.Query(`SELECT t.category,
			COUNT(e.id) as total,
			COALESCE(AVG(CASE WHEN e.status='completed' THEN 1.0 ELSE 0.0 END)*100,0) as success_rate,
			COALESCE(AVG(e.duration),0) as avg_duration
			FROM ste_executions e JOIN ste_tasks t ON t.task_id=e.task_id AND t.tenant_id=e.tenant_id
			WHERE e.tenant_id=$1
			GROUP BY t.category ORDER BY total DESC LIMIT 10`, tid)
		if rows != nil {
			for rows.Next() {
				var cs catStat
				rows.Scan(&cs.Category, &cs.Total, &cs.SuccessRate, &cs.AvgDuration)
				catStats = append(catStats, cs)
			}
			rows.Close()
		}

		trows, _ := tx.Query(`SELECT t.task_type, COUNT(e.id) as executions
			FROM ste_tasks t LEFT JOIN ste_executions e ON e.task_id=t.task_id AND e.tenant_id=t.tenant_id
			WHERE t.tenant_id=$1 GROUP BY t.task_type ORDER BY executions DESC LIMIT 10`, tid)
		if trows != nil {
			for trows.Next() {
				var ts typeStat
				trows.Scan(&ts.TaskType, &ts.Executions)
				typeStats = append(typeStats, ts)
			}
			trows.Close()
		}

		tx.QueryRow(`SELECT COUNT(*) FILTER (WHERE status='completed'), COUNT(*) FILTER (WHERE status='failed'), COALESCE(AVG(duration),0) FROM ste_executions WHERE tenant_id=$1`, tid).Scan(&totalCompleted, &totalFailed, &totalDuration)
		return nil
	})
	total := totalCompleted + totalFailed
	successRate := 0.0
	if total > 0 {
		successRate = float64(totalCompleted) / float64(total) * 100
	}

	automationHours := float64(totalCompleted) * (totalDuration / 1000) / 3600

	c.JSON(http.StatusOK, gin.H{
		"total_completed":  totalCompleted,
		"total_failed":     totalFailed,
		"success_rate":     successRate,
		"avg_duration_ms":  totalDuration,
		"automation_hours": automationHours,
		"by_category":      catStats,
		"by_task_type":     typeStats,
	})
}

// GET /api/ste/audit
func GetSTEAudit(c *gin.Context) {
	tid := tenantIDFromContext(c)
	items := []map[string]any{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id,task_id,task_name,action,actor,details,created_at
			FROM ste_audit WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 200`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var taskID, action, actor string
			var taskName, details *string
			var createdAt time.Time
			rows.Scan(&id, &taskID, &taskName, &action, &actor, &details, &createdAt)
			it := map[string]any{
				"id": id, "task_id": taskID, "action": action,
				"actor": actor, "created_at": createdAt.Format(time.RFC3339),
			}
			if taskName != nil {
				it["task_name"] = *taskName
			}
			if details != nil {
				it["details"] = *details
			}
			items = append(items, it)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusOK, []any{})
		return
	}
	c.JSON(http.StatusOK, items)
}

// POST /api/ste/ai
func PostSTEAI(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var b struct {
		Action  string `json:"action"`
		Context string `json:"context"`
		TaskID  string `json:"task_id"`
	}
	c.ShouldBindJSON(&b)

	var ctx strings.Builder
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		trows, _ := tx.Query(`SELECT task_id, name, task_type, cron_expr, schedule_type, next_run_at, enabled,
			run_count, success_count, failure_count, avg_duration
			FROM ste_tasks WHERE tenant_id=$1 ORDER BY enabled DESC, next_run_at ASC NULLS LAST LIMIT 25`, tid)
		if trows != nil {
			ctx.WriteString("Scheduled tasks:\n")
			for trows.Next() {
				var taskID, name, taskType, cron, schedType string
				var nextRun *time.Time
				var enabled bool
				var runCount, successCount, failureCount int
				var avgDuration float64
				trows.Scan(&taskID, &name, &taskType, &cron, &schedType, &nextRun, &enabled,
					&runCount, &successCount, &failureCount, &avgDuration)
				nextRunStr := "not scheduled"
				if nextRun != nil {
					nextRunStr = nextRun.Format("Mon 15:04 UTC")
				}
				fmt.Fprintf(&ctx, "- [%s] %s (%s), cron=%q, next_run=%s, enabled=%v, runs=%d (fail=%d), avg_duration=%.0fs\n",
					taskID, name, taskType, cron, nextRunStr, enabled, runCount, failureCount, avgDuration)
			}
			trows.Close()
		}

		frows, _ := tx.Query(`SELECT task_name, status, start_time FROM ste_executions
			WHERE tenant_id=$1 AND status='failed' ORDER BY start_time DESC LIMIT 8`, tid)
		if frows != nil {
			ctx.WriteString("Recent failed executions:\n")
			for frows.Next() {
				var name, status string
				var start time.Time
				frows.Scan(&name, &status, &start)
				fmt.Fprintf(&ctx, "- %s failed at %s\n", name, start.Format("2006-01-02 15:04"))
			}
			frows.Close()
		}

		if b.TaskID != "" {
			var name, desc, taskType, cron string
			err := tx.QueryRow(`SELECT name, COALESCE(description,''), task_type, cron_expr FROM ste_tasks
				WHERE tenant_id=$1 AND task_id=$2`, tid, b.TaskID).Scan(&name, &desc, &taskType, &cron)
			if err == nil {
				fmt.Fprintf(&ctx, "\nFocus task: %s (%s), cron=%q, description=%q\n", name, taskType, cron, desc)
			}
		}
		return nil
	})
	if b.Context != "" {
		fmt.Fprintf(&ctx, "\nAdditional context: %s\n", b.Context)
	}
	stectx := ctx.String()

	var task string
	switch b.Action {
	case "generate_schedule":
		task = "Recommend cron schedules for security tasks that would complement the existing schedule shown, avoiding overlap and peak business hours."
	case "optimize_schedule":
		task = "Analyze the current schedules for inefficiency (tasks running more often than needed, redundant overlap) and recommend optimizations."
	case "detect_conflicts":
		task = "Detect scheduling conflicts among the tasks shown (same/overlapping run times, resource contention) and describe each conflict found."
	case "recommend_windows":
		task = "Recommend optimal execution time windows for different task categories (maintenance, security scans, reporting, heavy tasks), based on the current schedule."
	case "explain_purpose":
		task = "Explain what the focus task does and why it's likely scheduled the way it is. If no focus task was given, explain the overall scheduled task setup shown."
	default:
		c.JSON(400, gin.H{"error": "unknown action"})
		return
	}

	prompt := fmt.Sprintf(`You are a SOC automation engineer reviewing this organization's real scheduled task configuration.

%s

Task: %s

Base your answer strictly on the data above — do not invent task names or schedules not present in the data. If there isn't enough data to detect a conflict or issue, say so. Respond in plain text (no markdown headers), suitable for direct display to the user.`, stectx, task)

	resp, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"response": strings.TrimSpace(resp), "action": b.Action})
}

// POST /api/ste/report
func PostSTEReport(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&b)

	titles := map[string]string{
		"scheduled_task": "Scheduled Task Report", "execution": "Execution Report",
		"failure": "Failure Report", "automation": "Automation Report",
		"audit": "Audit Report", "compliance": "Compliance Report",
	}
	title := titles[b.ReportType]
	if title == "" {
		title = "Scheduled Tasks Report"
	}

	var totalTasks, activeTasks, totalExecs, completedExecs, failedExecs, pendingApprovals int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		row := func(q string) int {
			var n int
			tx.QueryRow(q, tid).Scan(&n)
			return n
		}
		totalTasks = row(`SELECT COUNT(*) FROM ste_tasks WHERE tenant_id=$1`)
		activeTasks = row(`SELECT COUNT(*) FROM ste_tasks WHERE tenant_id=$1 AND enabled=TRUE`)
		totalExecs = row(`SELECT COUNT(*) FROM ste_executions WHERE tenant_id=$1`)
		completedExecs = row(`SELECT COUNT(*) FROM ste_executions WHERE tenant_id=$1 AND status='completed'`)
		failedExecs = row(`SELECT COUNT(*) FROM ste_executions WHERE tenant_id=$1 AND status='failed'`)
		pendingApprovals = row(`SELECT COUNT(*) FROM ste_approvals WHERE tenant_id=$1 AND status='pending'`)
		return nil
	})
	successRate := 0
	if totalExecs > 0 {
		successRate = completedExecs * 100 / totalExecs
	}

	// This used to return zero real numbers at all — not even a fabricated
	// snapshot, the single most minimal fake response on this page ("X
	// report generated successfully. Download will begin shortly."), with
	// no key_metrics field for the frontend to render even if it wanted to.
	prompt := fmt.Sprintf(`You are a SOC automation reporting assistant writing a %s. Real metrics for this tenant: %d total scheduled tasks (%d currently enabled), %d total executions, %d completed, %d failed (%d%% success rate), %d approvals currently pending. Respond as a JSON object with fields: executive_summary (2-3 sentences grounded only in these numbers, no invented incidents), recommendations (a JSON array of up to 4 short actionable strings based only on the real data given — if there isn't enough data, say so instead of inventing findings).`,
		title, totalTasks, activeTasks, totalExecs, completedExecs, failedExecs, successRate, pendingApprovals)
	var summary string
	var recommendations []string
	if raw, err := services.CallLLM(prompt); err == nil {
		clean := raw
		if idx := strings.Index(clean, "```json"); idx != -1 {
			clean = clean[idx+7:]
		} else if idx := strings.Index(clean, "```"); idx != -1 {
			clean = clean[idx+3:]
		}
		if idx := strings.LastIndex(clean, "```"); idx != -1 {
			clean = clean[:idx]
		}
		var parsed struct {
			ExecutiveSummary string   `json:"executive_summary"`
			Recommendations  []string `json:"recommendations"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(clean)), &parsed) == nil {
			summary = parsed.ExecutiveSummary
			recommendations = parsed.Recommendations
		}
	}
	if summary == "" {
		if totalTasks == 0 {
			summary = "No scheduled tasks have been configured for this tenant."
		} else {
			summary = fmt.Sprintf("%d scheduled tasks configured (%d enabled), %d executions recorded with a %d%% success rate. %d approval(s) currently pending.", totalTasks, activeTasks, totalExecs, successRate, pendingApprovals)
		}
		recommendations = []string{}
	}

	steAudit(tid, "", "", "report_generated", actor, fmt.Sprintf("Report type: %s", b.ReportType))
	c.JSON(http.StatusOK, gin.H{
		"ok":                true,
		"title":             title,
		"report_type":       b.ReportType,
		"generated_at":      time.Now().Format(time.RFC3339),
		"generated_by":      actor,
		"classification":    "CONFIDENTIAL",
		"executive_summary": summary,
		"key_metrics": gin.H{
			"total_tasks":       totalTasks,
			"active_tasks":      activeTasks,
			"total_executions":  totalExecs,
			"success_rate":      successRate,
			"failed_executions": failedExecs,
			"pending_approvals": pendingApprovals,
		},
		"recommendations": recommendations,
	})
}

func parseIntParam(s string, def int) int {
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}
