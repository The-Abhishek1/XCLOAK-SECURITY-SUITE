package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/robfig/cron/v3"

	"xcloak-platform/database"
	"xcloak-platform/repositories"
)

var steCollectors = []string{
	"collect_processes", "collect_connections", "collect_services", "collect_packages",
	"collect_users", "collect_auth_logs", "collect_startup", "collect_drivers", "collect_scheduled_tasks",
}

func STESupportedCollectors() []string { return slices.Clone(steCollectors) }

func steCollector(taskType string) string {
	switch taskType {
	case "vulnerability_scan":
		return "collect_packages"
	case "collect_kernel_modules":
		return "collect_drivers"
	case "collect_cron_jobs":
		return "collect_scheduled_tasks"
	}
	if slices.Contains(steCollectors, taskType) {
		return taskType
	}
	return ""
}

func ValidSTECollector(taskType string) bool { return steCollector(taskType) != "" }

var steCronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

func NextSTERunTime(scheduleType, expression string, after time.Time) (time.Time, error) {
	after = after.UTC()
	switch scheduleType {
	case "one_time", "hourly":
		return after.Add(time.Hour), nil
	case "daily":
		return after.AddDate(0, 0, 1), nil
	case "weekly":
		return after.AddDate(0, 0, 7), nil
	case "monthly":
		return after.AddDate(0, 1, 0), nil
	case "yearly":
		return after.AddDate(1, 0, 0), nil
	case "cron":
		// Use one documented timezone for stored schedules.
		if len(strings.Fields(expression)) != 5 || len(expression) > 128 || strings.Contains(expression, "=") {
			return time.Time{}, errors.New("enter a five-field UTC cron expression")
		}
		parsed, err := steCronParser.Parse(expression)
		if err != nil {
			return time.Time{}, errors.New("enter a valid five-field UTC cron expression")
		}
		next := parsed.Next(after)
		if next.IsZero() {
			return time.Time{}, errors.New("cron expression has no future occurrence")
		}
		return next, nil
	default:
		return time.Time{}, errors.New("unsupported schedule type")
	}
}

func nextSTEOccurrence(kind, expression string, due, now time.Time) (time.Time, error) {
	due, now = due.UTC(), now.UTC()
	var period time.Duration
	switch kind {
	case "hourly":
		period = time.Hour
	case "daily":
		period = 24 * time.Hour
	case "weekly":
		period = 7 * 24 * time.Hour
	default:
		return NextSTERunTime(kind, expression, now)
	}
	return due.Add((now.Sub(due)/period + 1) * period), nil
}

type STERun struct {
	Status      string `json:"status"`
	ExecutionID string `json:"execution_id,omitempty"`
	ApprovalID  int    `json:"approval_id,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type steSchedule struct {
	id                                                               int
	taskID, name, taskType, targetType, targets, cadence, expression string
	requiresApproval                                                 bool
	due                                                              *time.Time
}

const steScheduleColumns = `id,task_id,name,task_type,target_type,COALESCE(target_ids,'[]'),
	schedule_type,COALESCE(cron_expr,''),COALESCE(requires_approval,FALSE),next_run_at`

func scanSTESchedule(row *sql.Row) (steSchedule, error) {
	var task steSchedule
	err := row.Scan(&task.id, &task.taskID, &task.name, &task.taskType, &task.targetType, &task.targets,
		&task.cadence, &task.expression, &task.requiresApproval, &task.due)
	return task, err
}

var ErrSTEApprovalConflict = errors.New("approval is expired, already decided, or requires a different approver")

func RunSTESchedule(ctx context.Context, tenantID int, id, actor string) (result STERun, err error) {
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		task, err := scanSTESchedule(tx.QueryRowContext(ctx, `SELECT `+steScheduleColumns+`
			FROM ste_tasks WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, id))
		if err != nil {
			return err
		}
		result, err = startSTESchedule(tx, tenantID, task, actor, "manual", false)
		return err
	})
	return
}

func DecideSTEApproval(ctx context.Context, tenantID int, id, actor, decision, note string) (result STERun, err error) {
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var taskID, taskName, requester, trigger string
		var eligible bool
		err := tx.QueryRowContext(ctx, `SELECT task_id,task_name,requester,trigger,
			status='pending' AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC')
			FROM ste_approvals WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, id).
			Scan(&taskID, &taskName, &requester, &trigger, &eligible)
		if err != nil {
			return err
		}
		if !eligible || (decision == "approved" && trigger == "manual" && actor == requester) {
			return ErrSTEApprovalConflict
		}
		result.Status = decision
		if decision == "approved" {
			task, err := scanSTESchedule(tx.QueryRowContext(ctx, `SELECT `+steScheduleColumns+`
				FROM ste_tasks WHERE tenant_id=$1 AND task_id=$2 ORDER BY id LIMIT 1 FOR UPDATE`, tenantID, taskID))
			if err != nil {
				return err
			}
			result, err = startSTESchedule(tx, tenantID, task, actor, trigger, true)
			if err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE ste_approvals SET status=$1, approver=$2, decision_note=$3,
			decided_at=now() AT TIME ZONE 'UTC', execution_id=NULLIF($4,'') WHERE tenant_id=$5 AND id=$6`,
			decision, actor, note, result.ExecutionID, tenantID, id)
		if err != nil {
			return err
		}
		return writeSTEAudit(tx, tenantID, taskID, taskName, decision, actor, note)
	})
	return
}

func writeSTEAudit(tx *sql.Tx, tid int, taskID, name, action, actor, detail string) error {
	_, err := tx.Exec(`INSERT INTO ste_audit (tenant_id,task_id,task_name,action,actor,details)
		VALUES ($1,$2,$3,$4,$5,$6)`, tid, taskID, name, action, actor, detail)
	return err
}

func writeSTENotification(tx *sql.Tx, tid int, taskID, name, event, message, severity string) error {
	_, err := tx.Exec(`INSERT INTO ste_notifications (tenant_id,task_id,task_name,event_type,message,severity)
		VALUES ($1,$2,$3,$4,$5,$6)`, tid, taskID, name, event, message, severity)
	return err
}

func startSTESchedule(tx *sql.Tx, tid int, task steSchedule, actor, trigger string, approved bool) (STERun, error) {
	collector := steCollector(task.taskType)
	if collector == "" {
		return storeSTEExecution(tx, tid, task, actor, trigger, nil, "This schedule's task type is unavailable")
	}
	if task.requiresApproval && !approved {
		// A pending approval is shared across retries and later ticks until resolved.
		var id int
		err := tx.QueryRow(`SELECT id FROM ste_approvals WHERE tenant_id=$1 AND task_id=$2 AND status='pending'
			AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC') ORDER BY id LIMIT 1`, tid, task.taskID).Scan(&id)
		if err == nil {
			return STERun{Status: "pending_approval", ApprovalID: id}, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return STERun{}, err
		}
		err = tx.QueryRow(`INSERT INTO ste_approvals (tenant_id,task_id,task_name,requester,policy,trigger,expires_at)
			VALUES ($1,$2,$3,$4,'manual',$5,(now() AT TIME ZONE 'UTC')+interval '24 hours') RETURNING id`,
			tid, task.taskID, task.name, actor, trigger).Scan(&id)
		if err != nil {
			return STERun{}, err
		}
		if err := writeSTEAudit(tx, tid, task.taskID, task.name, "approval_requested", actor, trigger); err != nil {
			return STERun{}, err
		}
		err = writeSTENotification(tx, tid, task.taskID, task.name, "approval_required", task.name+" is awaiting approval", "warning")
		return STERun{Status: "pending_approval", ApprovalID: id}, err
	}
	agentIDs, reason, err := resolveSTETargets(tx, tid, task)
	if err != nil {
		return STERun{}, err
	}
	if reason != "" {
		return storeSTEExecution(tx, tid, task, actor, trigger, nil, reason)
	}
	rows, err := tx.Query(`INSERT INTO agent_tasks (tenant_id,agent_id,task_type,payload,requested_by)
		SELECT $1,agent_id,$2,'{}'::jsonb,$3 FROM unnest($4::integer[]) AS agent_id
		ORDER BY agent_id RETURNING id`, tid, collector, actor, pq.Array(agentIDs))
	if err != nil {
		return STERun{}, err
	}
	ids := make([]int, 0, len(agentIDs))
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
			return STERun{}, err
		}
		ids = append(ids, id)
	}
	rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
	if err := rows.Err(); err != nil {
		return STERun{}, err
	}
	return storeSTEExecution(tx, tid, task, actor, trigger, ids, "")
}

func storeSTEExecution(tx *sql.Tx, tid int, task steSchedule, actor, trigger string, ids []int, reason string) (STERun, error) {
	if ids == nil {
		ids = []int{}
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return STERun{}, err
	}
	result := STERun{Status: "running", ExecutionID: "EX-" + uuid.NewString(), Reason: reason}
	if reason != "" {
		result.Status = "failed"
	}
	_, err = tx.Exec(`INSERT INTO ste_executions
		(tenant_id,execution_id,task_id,task_name,status,trigger,executed_by,target_count,error_message,agent_task_ids,start_time,end_time,exit_code)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,''),$10,now() AT TIME ZONE 'UTC',
		        CASE WHEN $5='failed' THEN now() AT TIME ZONE 'UTC' END,
		        CASE WHEN $5='failed' THEN 1 END)`, tid, result.ExecutionID, task.taskID, task.name,
		result.Status, trigger, actor, len(ids), reason, string(raw))
	if err != nil {
		return STERun{}, err
	}
	_, err = tx.Exec(`UPDATE ste_tasks SET run_count=COALESCE(run_count,0)+1,
		failure_count=COALESCE(failure_count,0)+($3='failed')::int,last_run_at=now() AT TIME ZONE 'UTC'
		WHERE tenant_id=$1 AND id=$2`, tid, task.id, result.Status)
	if err != nil {
		return STERun{}, err
	}
	if err := writeSTEAudit(tx, tid, task.taskID, task.name, "executed", actor, fmt.Sprintf("%s · %d targets", trigger, len(ids))); err != nil {
		return STERun{}, err
	}
	event, severity, message := "task_started", "info", task.name+" dispatched"
	if reason != "" {
		event, severity, message = "task_failed", "warning", reason
	}
	return result, writeSTENotification(tx, tid, task.taskID, task.name, event, message, severity)
}

func ValidateSTETargets(kind, raw string) error {
	_, _, err := steTargetSelection(kind, raw)
	return err
}

func CheckSTETargets(tx *sql.Tx, tenantID int, kind, targets string) (string, error) {
	if kind == "all" {
		return "", nil
	}
	_, reason, err := resolveSTETargets(tx, tenantID, steSchedule{targetType: kind, targets: targets})
	return reason, err
}

func steTargetSelection(kind, raw string) (ids []int, names []string, err error) {
	if kind == "all" || kind == "" {
		return nil, nil, nil
	}
	if kind != "single_endpoint" && kind != "multiple_endpoints" {
		return nil, nil, errors.New("unsupported schedule target")
	}
	if json.Unmarshal([]byte(raw), &ids) != nil {
		ids = nil
		if json.Unmarshal([]byte(raw), &names) != nil {
			return nil, nil, errors.New("select registered desktop endpoints")
		}
	}
	count := len(ids) + len(names)
	if count < 1 || count > 200 || (kind == "single_endpoint" && count != 1) {
		return nil, nil, errors.New("select the required number of desktop endpoints")
	}
	for _, id := range ids {
		if id < 1 {
			return nil, nil, errors.New("agent IDs must be positive")
		}
	}
	for _, name := range names {
		if strings.TrimSpace(name) == "" {
			return nil, nil, errors.New("endpoint names cannot be empty")
		}
	}
	return ids, names, nil
}

func resolveSTETargets(tx *sql.Tx, tid int, task steSchedule) (ids []int, reason string, err error) {
	selected, names, e := steTargetSelection(task.targetType, task.targets)
	if e != nil {
		return nil, e.Error(), nil
	}
	all := task.targetType == "all" || task.targetType == ""
	rows, err := tx.Query(`SELECT id FROM agents WHERE tenant_id=$1 AND platform_category IN ('linux','windows')
		AND token_digest IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM mdm_devices d WHERE d.tenant_id=agents.tenant_id
			AND d.agent_id=agents.id AND d.status IN ('blocked','unenrolled'))
		AND ($2::boolean OR id=ANY($3::integer[]) OR hostname=ANY($4::text[]) OR ip_address=ANY($4::text[]))
		ORDER BY id FOR KEY SHARE`, tid, all, pq.Array(selected), pq.Array(names))
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, "", err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if len(ids) == 0 {
		return nil, "No eligible desktop endpoint matches this schedule", nil
	}
	if !all && (len(ids) != len(selected)+len(names)) {
		return nil, "One or more selected endpoints are unavailable or ambiguous", nil
	}
	return ids, "", nil
}

func RunDueSTETasks() {
	ctx := context.Background()
	tenants, err := repositories.GetActiveTenantIDs()
	if err != nil {
		return
	}
	for _, tid := range tenants {
		// Use a bounded batch per tenant and finish each occurrence in one transaction.
		for range 50 {
			err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
				task, err := scanSTESchedule(tx.QueryRow(`SELECT `+steScheduleColumns+` FROM ste_tasks
					WHERE tenant_id=$1 AND enabled IS TRUE AND next_run_at <= now() AT TIME ZONE 'UTC'
					ORDER BY next_run_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`, tid))
				if err != nil {
					return err
				}
				var now time.Time
				if err := tx.QueryRow(`SELECT now() AT TIME ZONE 'UTC'`).Scan(&now); err != nil {
					return err
				}
				next, scheduleErr := nextSTEOccurrence(task.cadence, task.expression, *task.due, now)
				pause := task.cadence == "one_time" || scheduleErr != nil || !ValidSTECollector(task.taskType)
				if scheduleErr != nil {
					if _, err := storeSTEExecution(tx, tid, task, "scheduler", "scheduled", nil, scheduleErr.Error()); err != nil {
						return err
					}
				} else if _, err := startSTESchedule(tx, tid, task, "scheduler", "scheduled", false); err != nil {
					return err
				}
				_, err = tx.Exec(`UPDATE ste_tasks SET enabled=NOT $1::boolean,
					next_run_at=CASE WHEN $1 THEN NULL ELSE $2::timestamp END,updated_at=now() AT TIME ZONE 'UTC'
					WHERE tenant_id=$3 AND id=$4`, pause, next, tid, task.id)
				return err
			})
			if errors.Is(err, sql.ErrNoRows) {
				break
			}
			if err != nil {
				slog.Warn("Scheduled inventory dispatch failed", "tenant_id", tid, "error", err)
				break
			}
		}
	}
}
