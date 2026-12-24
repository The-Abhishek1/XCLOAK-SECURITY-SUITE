package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"xcloak-platform/database"
	"xcloak-platform/services"
)

func writeSTEReadError(c *gin.Context, section string, err error) {
	slog.Error("could not read scheduler data", "section", section, "tenant_id", tenantIDFromContext(c), "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load scheduler " + section})
}

func readSTERows[T any](ctx context.Context, tx *sql.Tx, query string, tenantID int, scan func(*sql.Rows, *T) error) ([]T, error) {
	rows, err := tx.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []T{}
	for rows.Next() {
		var item T
		if err := scan(rows, &item); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// GET /api/ste/dashboard
func GetSTEDashboard(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var total, active, paused, failedTasks, running, completed, failed, executions, pending, unread int
	var avgDuration float64
	type upcoming struct {
		TaskID    string    `json:"task_id"`
		Name      string    `json:"name"`
		NextRunAt time.Time `json:"next_run_at"`
	}
	type recentFailure struct {
		TaskName  string    `json:"task_name"`
		Status    string    `json:"status"`
		StartTime time.Time `json:"start_time"`
	}
	var next []upcoming
	var recent []recentFailure
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT count(*),
			count(*) FILTER (WHERE enabled IS TRUE),
			count(*) FILTER (WHERE enabled IS NOT TRUE), count(*) FILTER (WHERE failure_count>0)
			FROM ste_tasks WHERE tenant_id=$1`, tid).Scan(&total, &active, &paused, &failedTasks); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE status='running'),
			count(*) FILTER (WHERE status='completed'), count(*) FILTER (WHERE status='failed'),
			COALESCE(avg(duration) FILTER (WHERE status='completed'),0)
			FROM ste_executions WHERE tenant_id=$1`, tid).Scan(&executions, &running, &completed, &failed, &avgDuration); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM ste_approvals WHERE tenant_id=$1 AND status='pending'
			 AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC')),
			(SELECT count(*) FROM ste_notifications WHERE tenant_id=$1 AND read IS NOT TRUE)`, tid).
			Scan(&pending, &unread); err != nil {
			return err
		}
		var err error
		next, err = readSTERows(ctx, tx, `SELECT task_id,name,next_run_at AT TIME ZONE 'UTC'
			FROM ste_tasks WHERE tenant_id=$1 AND enabled IS TRUE AND next_run_at IS NOT NULL
			ORDER BY next_run_at,id LIMIT 5`, tid, func(rows *sql.Rows, u *upcoming) error {
			return rows.Scan(&u.TaskID, &u.Name, &u.NextRunAt)
		})
		if err != nil {
			return err
		}
		recent, err = readSTERows(ctx, tx, `SELECT task_name,status,start_time AT TIME ZONE 'UTC'
			FROM ste_executions WHERE tenant_id=$1 AND status='failed'
			ORDER BY start_time DESC,id DESC LIMIT 5`, tid, func(rows *sql.Rows, f *recentFailure) error {
			return rows.Scan(&f.TaskName, &f.Status, &f.StartTime)
		})
		return err
	})
	if err != nil {
		writeSTEReadError(c, "dashboard", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"total_tasks": total, "active_tasks": active, "paused_tasks": paused, "failed_tasks": failedTasks,
		"running_tasks": running, "completed_executions": completed, "failed_executions": failed, "total_executions": executions,
		"avg_execution_time": avgDuration, "pending_approvals": pending, "unread_notifications": unread,
		"upcoming_executions": next, "recent_failures": recent,
	})
}

const steTaskViewColumns = `id,task_id,name,COALESCE(description,''),category,task_type,COALESCE(script_language,''),status,
	COALESCE(owner,''),priority,schedule_type,COALESCE(cron_expr,''),COALESCE(schedule_config,'{}'),
	target_type,COALESCE(target_ids,'[]'),COALESCE(trigger_conditions,'[]'),COALESCE(max_runtime,3600),
	COALESCE(retry_attempts,0),COALESCE(retry_delay,0),COALESCE(timeout,300),COALESCE(parallel,FALSE),COALESCE(concurrency_limit,1),
	COALESCE(dependencies,'[]'),COALESCE(requires_approval,FALSE),COALESCE(approval_policy,''),COALESCE(tags,'[]'),COALESCE(enabled,FALSE),
	last_run_at,next_run_at,COALESCE(run_count,0),COALESCE(success_count,0),COALESCE(failure_count,0),COALESCE(avg_duration,0),
	created_by,COALESCE(created_at,now() AT TIME ZONE 'UTC')`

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

	q := `SELECT ` + steTaskViewColumns + `,COALESCE(updated_at,created_at,now() AT TIME ZONE 'UTC')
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
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), q, args...)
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
			if err := rows.Scan(
				&id, &taskID, &name, &description, &category2, &taskType2, &scriptLang, &status2, &owner2, &priority,
				&schedType, &cronExpr, &schedCfg, &targetType, &targetIDs, &triggerConds,
				&maxRuntime, &retryAttempts, &retryDelay, &timeout, &parallel, &concurrencyLimit,
				&deps, &requiresApproval, &approvalPolicy, &tags, &enabled,
				&lastRunAt, &nextRunAt, &runCount, &successCount, &failureCount, &avgDuration,
				&createdBy, &createdAt, &updatedAt,
			); err != nil {
				return err
			}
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
		return rows.Err()
	})
	if err != nil {
		writeSTEReadError(c, "tasks", err)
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
		return tx.QueryRow(`SELECT `+steTaskViewColumns+` FROM ste_tasks WHERE tenant_id=$1 AND id=$2`, tid, id).Scan(&dbID, &taskID, &name, &desc, &cat, &tt, &sl, &st, &own, &pri,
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

func GetSTEOptions(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"collectors":       services.STESupportedCollectors(),
		"can_manage":       services.HasPermission(c.GetString("role"), tenantIDFromContext(c), "manage_scheduler"),
		"can_export_audit": services.HasPermission(c.GetString("role"), tenantIDFromContext(c), "export_audit_logs"),
	})
}

func PostSTETask(c *gin.Context) {
	tid, actor := tenantIDFromContext(c), usernameFromContext(c)
	var b struct {
		Name             string     `json:"name"`
		Description      string     `json:"description"`
		TaskType         string     `json:"task_type"`
		Category         string     `json:"category"`
		Owner            string     `json:"owner"`
		Priority         string     `json:"priority"`
		ScheduleType     string     `json:"schedule_type"`
		CronExpr         string     `json:"cron_expr"`
		RunAt            *time.Time `json:"run_at"`
		TargetType       string     `json:"target_type"`
		TargetIDs        string     `json:"target_ids"`
		Tags             string     `json:"tags"`
		RequiresApproval bool       `json:"requires_approval"`
		Enabled          *bool      `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid schedule"})
		return
	}
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 255 || !services.ValidSTECollector(b.TaskType) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "enter a schedule name and select a supported inventory collector"})
		return
	}
	if b.TargetType == "" {
		b.TargetType = "all"
	}
	if b.TargetIDs == "" {
		b.TargetIDs = "[]"
	}
	if b.Category == "" {
		b.Category = "security_operations"
	}
	if b.Priority == "" {
		b.Priority = "medium"
	}
	if b.Tags == "" {
		b.Tags = "[]"
	}
	if err := services.ValidateSTETargets(b.TargetType, b.TargetIDs); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	next, err := services.NextSTERunTime(b.ScheduleType, b.CronExpr, now)
	if b.RunAt != nil && b.ScheduleType == "one_time" {
		next = b.RunAt.UTC()
		if !next.After(now) {
			err = errors.New("choose a future time for this one-time schedule")
		}
	}
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	enabled := b.Enabled == nil || *b.Enabled
	taskID := "ST-" + uuid.NewString()
	var id int
	var targetIssue string
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		var err error
		targetIssue, err = services.CheckSTETargets(tx, tid, b.TargetType, b.TargetIDs)
		if err != nil {
			return err
		}
		if targetIssue != "" {
			return errors.New(targetIssue)
		}
		if err := tx.QueryRow(`INSERT INTO ste_tasks (tenant_id,task_id,name,description,task_type,category,owner,priority,
			schedule_type,cron_expr,target_type,target_ids,tags,requires_approval,enabled,next_run_at,created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id`,
			tid, taskID, b.Name, b.Description, b.TaskType, b.Category, b.Owner, b.Priority, b.ScheduleType, b.CronExpr,
			b.TargetType, b.TargetIDs, b.Tags, b.RequiresApproval, enabled, next, actor).Scan(&id); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO ste_audit (tenant_id,task_id,task_name,action,actor,details)
			VALUES ($1,$2,$3,'created',$4,'Task created')`, tid, taskID, b.Name, actor)
		return err
	})
	if targetIssue != "" {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": targetIssue})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to save schedule"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id, "task_id": taskID})
}

func PatchSTETask(c *gin.Context) {
	tid, actor := tenantIDFromContext(c), usernameFromContext(c)
	var b struct {
		Enabled          *bool   `json:"enabled"`
		Name             *string `json:"name"`
		Description      *string `json:"description"`
		Owner            *string `json:"owner"`
		Priority         *string `json:"priority"`
		CronExpr         *string `json:"cron_expr"`
		ScheduleType     *string `json:"schedule_type"`
		RequiresApproval *bool   `json:"requires_approval"`
		Tags             *string `json:"tags"`
	}
	if err := c.ShouldBindJSON(&b); err != nil || (b.Name != nil && strings.TrimSpace(*b.Name) == "") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid schedule change"})
		return
	}
	var invalid error
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		var taskID, name, cadence, expr, taskType string
		var next *time.Time
		if err := tx.QueryRow(`SELECT task_id,name,schedule_type,COALESCE(cron_expr,''),task_type,next_run_at FROM ste_tasks
			WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tid, c.Param("id")).Scan(&taskID, &name, &cadence, &expr, &taskType, &next); err != nil {
			return err
		}
		if b.ScheduleType != nil {
			cadence = *b.ScheduleType
		}
		if b.CronExpr != nil {
			expr = *b.CronExpr
		}
		if b.ScheduleType != nil || b.CronExpr != nil || (b.Enabled != nil && *b.Enabled) {
			if !services.ValidSTECollector(taskType) {
				invalid = errors.New("schedule uses an unavailable inventory collector")
				return invalid
			}
			if b.ScheduleType != nil || b.CronExpr != nil || next == nil || next.Before(time.Now()) {
				n, err := services.NextSTERunTime(cadence, expr, time.Now())
				if err != nil {
					invalid = err
					return err
				}
				next = &n
			}
		}
		if err := tx.QueryRow(`UPDATE ste_tasks SET name=COALESCE($3,name),description=COALESCE($4,description),
			owner=COALESCE($5,owner),priority=COALESCE($6,priority),cron_expr=$7,schedule_type=$8,
			requires_approval=COALESCE($9,requires_approval),tags=COALESCE($10,tags),enabled=COALESCE($11,enabled),
			next_run_at=$12,updated_at=now() AT TIME ZONE 'UTC' WHERE tenant_id=$1 AND id=$2 RETURNING name`,
			tid, c.Param("id"), b.Name, b.Description, b.Owner, b.Priority, expr, cadence, b.RequiresApproval, b.Tags, b.Enabled, next).Scan(&name); err != nil {
			return err
		}
		action := "modified"
		if b.Enabled != nil {
			if *b.Enabled {
				action = "enabled"
			} else {
				action = "disabled"
			}
		}
		_, err := tx.Exec(`INSERT INTO ste_audit (tenant_id,task_id,task_name,action,actor) VALUES ($1,$2,$3,$4,$5)`, tid, taskID, name, action, actor)
		return err
	})
	if invalid != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": invalid.Error()})
		return
	}
	if respondSTEError(c, err) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func DeleteSTETask(c *gin.Context) {
	tid := tenantIDFromContext(c)
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		var taskID, name string
		if err := tx.QueryRow(`DELETE FROM ste_tasks WHERE tenant_id=$1 AND id=$2 RETURNING task_id,name`, tid, c.Param("id")).Scan(&taskID, &name); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO ste_audit (tenant_id,task_id,task_name,action,actor) VALUES ($1,$2,$3,'deleted',$4)`,
			tid, taskID, name, usernameFromContext(c))
		return err
	})
	if respondSTEError(c, err) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func respondSTEError(c *gin.Context, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "schedule or approval not found"})
	case errors.Is(err, services.ErrSTEApprovalConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "schedule operation could not be saved"})
	}
	return true
}

func PostSTERunTask(c *gin.Context) {
	result, err := services.RunSTESchedule(c.Request.Context(), tenantIDFromContext(c), c.Param("id"), usernameFromContext(c))
	if respondSTEError(c, err) {
		return
	}
	if result.Status == "pending_approval" {
		c.JSON(http.StatusAccepted, result)
		return
	}
	c.JSON(http.StatusOK, result)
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
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), q, args...)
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
			if err := rows.Scan(&id, &execID, &taskID2, &taskName, &startTime, &endTime, &duration, &status2,
				&trigger2, &executedBy, &targetCount, &successCount, &failureCount, &outputLogs, &errMsg, &exitCode); err != nil {
				return err
			}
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
		return rows.Err()
	})
	if err != nil {
		writeSTEReadError(c, "execution history", err)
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
			var st string
			var success, failure int
			var reason *string
			var duration, exitCode *int
			var endTime *time.Time
			scanErr := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
				return tx.QueryRow(`SELECT status,duration,exit_code,end_time,success_count,failure_count,error_message FROM ste_executions WHERE tenant_id=$1 AND id=$2`, tid, id).
					Scan(&st, &duration, &exitCode, &endTime, &success, &failure, &reason)
			})
			if scanErr == nil {
				execs[idx]["status"] = st
				execs[idx]["success_count"] = success
				execs[idx]["failure_count"] = failure
				if reason != nil {
					execs[idx]["error_message"] = *reason
				}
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
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), `SELECT task_id,name,category,task_type,next_run_at,COALESCE(cron_expr,''),COALESCE(owner,''),priority
			FROM ste_tasks WHERE tenant_id=$1 AND enabled=TRUE AND next_run_at IS NOT NULL
			ORDER BY next_run_at ASC LIMIT 50`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var taskID, name, cat, tt, cron, owner, priority string
			var nextRun time.Time
			if err := rows.Scan(&taskID, &name, &cat, &tt, &nextRun, &cron, &owner, &priority); err != nil {
				return err
			}
			items = append(items, map[string]any{
				"task_id": taskID, "name": name, "category": cat, "task_type": tt,
				"next_run_at": nextRun.Format(time.RFC3339), "cron_expr": cron,
				"owner": owner, "priority": priority,
			})
		}
		return rows.Err()
	})
	if err != nil {
		writeSTEReadError(c, "upcoming runs", err)
		return
	}
	c.JSON(http.StatusOK, items)
}

// GET /api/ste/approvals
func GetSTEApprovals(c *gin.Context) {
	tid := tenantIDFromContext(c)
	status := c.Query("status")
	const state = `CASE WHEN status='pending' AND expires_at<=now() AT TIME ZONE 'UTC' THEN 'expired' ELSE status END`
	q := `SELECT id,task_id,task_name,execution_id,requester,approver,` + state + `,reason,decision_note,policy,decided_at,expires_at,created_at
		FROM ste_approvals WHERE tenant_id=$1`
	args := []any{tid}
	if status != "" {
		q += ` AND (` + state + `)=$2`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC LIMIT 100`
	items := []map[string]any{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), q, args...)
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
			if err := rows.Scan(&id, &taskID, &taskName, &execID, &requester, &approver, &status2, &reason, &decisionNote, &policy, &decidedAt, &expiresAt, &createdAt); err != nil {
				return err
			}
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
		return rows.Err()
	})
	if err != nil {
		writeSTEReadError(c, "approvals", err)
		return
	}
	c.JSON(http.StatusOK, items)
}

// POST /api/ste/approvals/:id/decide
func PostSTEApprovalDecide(c *gin.Context) {
	var b struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := c.ShouldBindJSON(&b); err != nil || (b.Decision != "approved" && b.Decision != "rejected") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "decision must be approved or rejected"})
		return
	}
	result, err := services.DecideSTEApproval(c.Request.Context(), tenantIDFromContext(c), c.Param("id"), usernameFromContext(c), b.Decision, b.Note)
	if respondSTEError(c, err) {
		return
	}
	c.JSON(http.StatusOK, result)
}

// GET /api/ste/notifications
func GetSTENotifications(c *gin.Context) {
	tid := tenantIDFromContext(c)
	items := []map[string]any{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), `SELECT id,COALESCE(task_id,''),task_name,event_type,message,severity,COALESCE(read,FALSE),created_at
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
			if err := rows.Scan(&id, &taskID, &taskName, &eventType, &message, &severity, &read, &createdAt); err != nil {
				return err
			}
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
		return rows.Err()
	})
	if err != nil {
		writeSTEReadError(c, "notifications", err)
		return
	}
	c.JSON(http.StatusOK, items)
}

// PATCH /api/ste/notifications/read
func PatchSTENotificationsRead(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE ste_notifications SET read=TRUE WHERE tenant_id=$1 AND read IS NOT TRUE`, tid)
		return err
	})
	if respondSTEError(c, err) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GET /api/ste/analytics
func GetSTEAnalytics(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	type categoryStat struct {
		Category    string  `json:"category"`
		Total       int     `json:"total"`
		SuccessRate float64 `json:"success_rate"`
		AvgDuration float64 `json:"avg_duration"`
	}
	type typeStat struct {
		TaskType   string `json:"task_type"`
		Executions int    `json:"executions"`
	}
	var categories []categoryStat
	var types []typeStat
	var completed, failed int
	var average, completedMilliseconds float64
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		// A legacy task ID can occur more than once. A single match keeps
		// those rows from multiplying the historical execution counts.
		const executionsWithSchedule = ` FROM ste_executions e LEFT JOIN LATERAL (
			SELECT t.category,t.task_type FROM ste_tasks t
			WHERE t.tenant_id=e.tenant_id AND t.task_id=e.task_id ORDER BY t.id LIMIT 1
		) schedule ON TRUE WHERE e.tenant_id=$1 `
		var err error
		categories, err = readSTERows(ctx, tx, `SELECT COALESCE(schedule.category,'unknown'),count(*),
			COALESCE(100.0*count(*) FILTER (WHERE e.status='completed')
			 / NULLIF(count(*) FILTER (WHERE e.status IN ('completed','failed')),0),0),
			COALESCE(avg(e.duration) FILTER (WHERE e.status='completed'),0)`+
			executionsWithSchedule+`GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 10`, tid,
			func(rows *sql.Rows, item *categoryStat) error {
				return rows.Scan(&item.Category, &item.Total, &item.SuccessRate, &item.AvgDuration)
			})
		if err != nil {
			return err
		}
		types, err = readSTERows(ctx, tx, `SELECT COALESCE(schedule.task_type,'unknown'),count(*)`+
			executionsWithSchedule+`GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 10`, tid,
			func(rows *sql.Rows, item *typeStat) error { return rows.Scan(&item.TaskType, &item.Executions) })
		if err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='completed'), count(*) FILTER (WHERE status='failed'),
			COALESCE(avg(duration) FILTER (WHERE status='completed'),0), COALESCE(sum(duration) FILTER (WHERE status='completed'),0)
			FROM ste_executions WHERE tenant_id=$1`, tid).Scan(&completed, &failed, &average, &completedMilliseconds)
	})
	if err != nil {
		writeSTEReadError(c, "analytics", err)
		return
	}
	rate := 0.0
	if completed+failed > 0 {
		rate = 100 * float64(completed) / float64(completed+failed)
	}
	c.JSON(http.StatusOK, gin.H{"total_completed": completed, "total_failed": failed, "success_rate": rate,
		"avg_duration_ms": average, "completed_runtime_hours": completedMilliseconds / 3600000,
		"automation_hours": completedMilliseconds / 3600000, "by_category": categories, "by_task_type": types})
}

// GET /api/ste/audit
func GetSTEAudit(c *gin.Context) {
	tid := tenantIDFromContext(c)
	items := []map[string]any{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(c.Request.Context(), `SELECT id,COALESCE(task_id,''),task_name,action,actor,details,created_at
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
			if err := rows.Scan(&id, &taskID, &taskName, &action, &actor, &details, &createdAt); err != nil {
				return err
			}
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
		return rows.Err()
	})
	if err != nil {
		writeSTEReadError(c, "audit trail", err)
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
	c.ShouldBindJSON(&b) // #nosec G104 -- error is intentionally ignored at this call site

	var ctx strings.Builder
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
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
				trows.Scan(&taskID, &name, &taskType, &cron, &schedType, &nextRun, &enabled, // #nosec G104 -- error is intentionally ignored at this call site
					&runCount, &successCount, &failureCount, &avgDuration)
				nextRunStr := "not scheduled"
				if nextRun != nil {
					nextRunStr = nextRun.Format("Mon 15:04 UTC")
				}
				fmt.Fprintf(&ctx, "- [%s] %s (%s), cron=%q, next_run=%s, enabled=%v, runs=%d (fail=%d), avg_duration=%.0fs\n",
					taskID, name, taskType, cron, nextRunStr, enabled, runCount, failureCount, avgDuration)
			}
			trows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		frows, _ := tx.Query(`SELECT task_name, status, start_time FROM ste_executions
			WHERE tenant_id=$1 AND status='failed' ORDER BY start_time DESC LIMIT 8`, tid)
		if frows != nil {
			ctx.WriteString("Recent failed executions:\n")
			for frows.Next() {
				var name, status string
				var start time.Time
				frows.Scan(&name, &status, &start) // #nosec G104 -- error is intentionally ignored at this call site
				fmt.Fprintf(&ctx, "- %s failed at %s\n", name, start.Format("2006-01-02 15:04"))
			}
			frows.Close() // #nosec G104 -- error is intentionally ignored at this call site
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

	if resp, err := services.CallLLM(prompt); err == nil && strings.TrimSpace(resp) != "" {
		c.JSON(http.StatusOK, gin.H{"response": strings.TrimSpace(resp), "action": b.Action})
		return
	}
	fallback := fmt.Sprintf(
		"Scheduled Tasks Summary (%s)\n\n%s\nRecommended Next Steps:\n- Review upcoming maintenance windows and pending approvals under Upcoming and Approvals.\n- Configure an LLM provider in Settings → AI → Models for AI-assisted schedule optimization.",
		strings.ReplaceAll(b.Action, "_", " "),
		strings.TrimSpace(stectx),
	)
	c.JSON(http.StatusOK, gin.H{"response": fallback, "action": b.Action})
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
