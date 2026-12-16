package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

const schedulerReportLimit = 100

type schedulerReportDefinition struct {
	title, summary, metrics, rows string
	currentInventory              bool
}

const reportExecutionWindow = ` FROM ste_executions WHERE tenant_id=$1
	AND start_time >= ($2::timestamptz AT TIME ZONE 'UTC') AND start_time < ($3::timestamptz AT TIME ZONE 'UTC')`

const reportAuditWindow = ` FROM ste_audit WHERE tenant_id=$1
	AND created_at >= ($2::timestamptz AT TIME ZONE 'UTC') AND created_at < ($3::timestamptz AT TIME ZONE 'UTC')`

const reportApprovalWindow = ` FROM ste_approvals WHERE tenant_id=$1
	AND created_at >= ($2::timestamptz AT TIME ZONE 'UTC') AND created_at < ($3::timestamptz AT TIME ZONE 'UTC')`

const reportApprovalState = `CASE WHEN status='pending' AND expires_at <= ($3::timestamptz AT TIME ZONE 'UTC')
	THEN 'expired' ELSE status END`

var schedulerReports = map[string]schedulerReportDefinition{
	"scheduled_task": {
		title: "Scheduled Task Report", summary: "Current schedules with their configured collector, cadence, and enabled state.",
		currentInventory: true,
		metrics: `SELECT jsonb_build_object('total_tasks',count(*),
			'active_tasks',count(*) FILTER (WHERE enabled IS TRUE),
			'paused_tasks',count(*) FILTER (WHERE enabled IS NOT TRUE)) FROM ste_tasks WHERE tenant_id=$1`,
		rows: `SELECT task_id,name AS task,task_type AS collector,schedule_type AS cadence,cron_expr,
			CASE WHEN enabled IS TRUE THEN 'enabled' ELSE 'paused' END AS status,
			CASE WHEN enabled IS TRUE THEN next_run_at AT TIME ZONE 'UTC' END AS next_run_at
			FROM ste_tasks WHERE tenant_id=$1 ORDER BY name,id`,
	},
	"execution": {
		title: "Execution Report", summary: "Executions started in the selected period. The success rate uses completed and failed runs.",
		metrics: `SELECT jsonb_build_object('total_executions',count(*),
			'completed_executions',count(*) FILTER (WHERE status='completed'),
			'failed_executions',count(*) FILTER (WHERE status='failed'),
			'success_rate',round(100.0*count(*) FILTER (WHERE status='completed')
			 / NULLIF(count(*) FILTER (WHERE status IN ('completed','failed')),0),1))` + reportExecutionWindow,
		rows: `SELECT execution_id,task_name AS task,trigger,status,start_time AT TIME ZONE 'UTC' AS started_at,
			end_time AT TIME ZONE 'UTC' AS ended_at,target_count,duration AS duration_ms` +
			reportExecutionWindow + ` ORDER BY start_time DESC,id DESC`,
	},
	"failure": {
		title: "Failure Report", summary: "Failed executions started in the selected period, with the recorded failure message where available.",
		metrics: `SELECT jsonb_build_object('failed_executions',count(*),'failed_agent_tasks',COALESCE(sum(failure_count),0),
			'executions_with_message',count(*) FILTER (WHERE NULLIF(trim(error_message),'') IS NOT NULL))` +
			reportExecutionWindow + ` AND status='failed'`,
		rows: `SELECT execution_id,task_name AS task,trigger,start_time AT TIME ZONE 'UTC' AS started_at,
			failure_count AS failed_agent_tasks,left(error_message,1024) AS recorded_failure` +
			reportExecutionWindow + ` AND status='failed' ORDER BY start_time DESC,id DESC`,
	},
	"automation": {
		title: "Automation Coverage Report", summary: "Timed executions grouped by schedule ID and recorded name. Runtime is the elapsed time recorded for completed timed runs.",
		metrics: `SELECT jsonb_build_object('scheduled_executions',count(*) FILTER (WHERE trigger='scheduled'),
			'manual_executions',count(*) FILTER (WHERE trigger='manual'),
			'schedules_with_timed_runs',count(DISTINCT task_id) FILTER (WHERE trigger='scheduled'),
			'completed_timed_runtime_ms',COALESCE(sum(duration) FILTER (WHERE trigger='scheduled' AND status='completed'),0))` +
			reportExecutionWindow,
		rows: `SELECT task_id,task_name AS task,
			count(*) AS scheduled_executions,count(*) FILTER (WHERE status='completed') AS completed_executions,
			count(*) FILTER (WHERE status='failed') AS failed_executions,
			COALESCE(sum(duration) FILTER (WHERE status='completed'),0) AS completed_timed_runtime_ms,
			max(start_time) AT TIME ZONE 'UTC' AS last_run_at` +
			reportExecutionWindow + ` AND trigger='scheduled' GROUP BY task_id,task_name ORDER BY max(start_time) DESC,task_id,task_name`,
	},
	"audit": {
		title: "Scheduler Audit Report", summary: "Scheduler audit events recorded during the selected period.",
		metrics: `SELECT jsonb_build_object('audit_events',count(*),'recorded_actors',count(DISTINCT actor))` +
			reportAuditWindow,
		rows: `SELECT created_at AT TIME ZONE 'UTC' AS recorded_at,task_id,task_name AS task,action,actor` +
			reportAuditWindow + ` ORDER BY created_at DESC,id DESC`,
	},
	"compliance": {
		title: "Approval Evidence Report", summary: "Approval requests created during the selected period and their decisions as of report generation.",
		metrics: `SELECT jsonb_build_object('approval_requests',count(*),
			'pending_approvals',count(*) FILTER (WHERE (` + reportApprovalState + `)='pending'),
			'approved_requests',count(*) FILTER (WHERE status='approved'),
			'rejected_requests',count(*) FILTER (WHERE status='rejected'),
			'expired_requests',count(*) FILTER (WHERE (` + reportApprovalState + `)='expired'))` + reportApprovalWindow,
		rows: `SELECT id AS approval_id,task_name AS task,requester,approver,
			` + reportApprovalState + ` AS status,created_at AT TIME ZONE 'UTC' AS requested_at,
			decided_at AT TIME ZONE 'UTC' AS decided_at,execution_id` +
			reportApprovalWindow + ` ORDER BY created_at DESC,id DESC`,
	},
}

type schedulerReportResponse struct {
	OK               bool                       `json:"ok"`
	Title            string                     `json:"title"`
	ReportType       string                     `json:"report_type"`
	GeneratedAt      time.Time                  `json:"generated_at"`
	GeneratedBy      string                     `json:"generated_by"`
	Classification   string                     `json:"classification"`
	ExecutiveSummary string                     `json:"executive_summary"`
	PeriodStart      *time.Time                 `json:"period_start"`
	KeyMetrics       map[string]json.RawMessage `json:"key_metrics"`
	Columns          []string                   `json:"columns"`
	Rows             [][]any                    `json:"rows"`
	Truncated        bool                       `json:"truncated"`
}

func PostSTEReport(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var input struct {
		ReportType string `json:"report_type"`
		Days       *int   `json:"days"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid scheduler report request"})
		return
	}
	report, ok := schedulerReports[input.ReportType]
	if !ok {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "select a supported scheduler report"})
		return
	}
	if input.ReportType == "audit" && !services.HasPermission(c.GetString("role"), tid, "export_audit_logs") {
		c.JSON(http.StatusForbidden, gin.H{"error": "audit export permission required"})
		return
	}
	days := 30
	if input.Days != nil {
		days = *input.Days
	}
	if !report.currentInventory && days != 7 && days != 30 && days != 90 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "select a report period of 7, 30, or 90 days"})
		return
	}

	ctx := c.Request.Context()
	out := schedulerReportResponse{
		OK: true, ReportType: input.ReportType, Title: report.title,
		GeneratedBy: usernameFromContext(c), Classification: "CONFIDENTIAL",
		ExecutiveSummary: report.summary, Rows: [][]any{},
	}
	c.Header("Cache-Control", "private, no-store")
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		// The detail rows and their totals must describe the same snapshot.
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"); err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRowContext(ctx, "SELECT transaction_timestamp()").Scan(&now); err != nil {
			return err
		}
		out.GeneratedAt = now.UTC()
		args := []any{tid}
		if !report.currentInventory {
			start := out.GeneratedAt.AddDate(0, 0, -days)
			out.PeriodStart = &start
			args = append(args, start, out.GeneratedAt)
		}

		var raw []byte
		if err := tx.QueryRowContext(ctx, report.metrics, args...).Scan(&raw); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &out.KeyMetrics); err != nil {
			return err
		}

		// Fetch one extra row to distinguish a complete list from a preview.
		rows, err := tx.QueryContext(ctx, report.rows+fmt.Sprintf(" LIMIT $%d", len(args)+1),
			append(args, schedulerReportLimit+1)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		out.Columns, err = rows.Columns()
		if err != nil {
			return err
		}
		for rows.Next() {
			if len(out.Rows) == schedulerReportLimit {
				out.Truncated = true
				break
			}
			values := make([]any, len(out.Columns))
			destinations := make([]any, len(values))
			for i := range values {
				destinations[i] = &values[i]
			}
			if err := rows.Scan(destinations...); err != nil {
				return err
			}
			out.Rows = append(out.Rows, values)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(out.Rows) == 0 {
			out.ExecutiveSummary = "No records match this report’s scope."
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ste_audit(tenant_id,action,actor,details)
			VALUES ($1,'report_generated',$2,$3)`, tid, out.GeneratedBy, "Report type: "+out.ReportType)
		return err
	})
	if err != nil {
		writeSTEReadError(c, "report", err)
		return
	}
	c.JSON(http.StatusOK, out)
}
