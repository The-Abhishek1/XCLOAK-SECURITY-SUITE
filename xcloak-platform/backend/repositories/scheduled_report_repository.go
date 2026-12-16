package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

var ErrRPEScheduleRunChanged = errors.New("the selected run has changed or is no longer overdue")

func GetScheduledReports(ctx context.Context, tid int) ([]models.ScheduledReport, error) {
	out := []models.ScheduledReport{}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT s.executive_schedule_id,s.report_name,COALESCE(s.cron_expr,''),COALESCE(s.recipients,'[]'),
			s.status='active',COALESCE(accepted.finished_at,s.executive_last_sent_at),s.executive_created_by,
			s.created_at AT TIME ZONE 'UTC',s.next_run_at AT TIME ZONE 'UTC',
			latest.status,latest.error_message,latest.execution_id,latest.started_at,latest.finished_at,latest.smtp_message_id
			FROM rpe_schedules s
			LEFT JOIN LATERAL (
				SELECT status,error_message,execution_id,started_at,finished_at,smtp_message_id FROM rpe_deliveries
				WHERE tenant_id=s.tenant_id AND schedule_id=s.schedule_id ORDER BY due_at DESC LIMIT 1
			) latest ON true
			LEFT JOIN LATERAL (
				SELECT finished_at FROM rpe_deliveries
				WHERE tenant_id=s.tenant_id AND schedule_id=s.schedule_id AND status='smtp_accepted'
				ORDER BY due_at DESC LIMIT 1
			) accepted ON true
			WHERE s.tenant_id=$1 AND s.executive_schedule_id IS NOT NULL ORDER BY s.created_at DESC,s.id DESC`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r := models.ScheduledReport{TenantID: tid, ReportType: "executive"}
			var recipients []byte
			if err := rows.Scan(&r.ID, &r.Name, &r.Schedule, &recipients, &r.Enabled, &r.LastSentAt, &r.CreatedBy, &r.CreatedAt,
				&r.NextRunAt, &r.DeliveryStatus, &r.DeliveryError, &r.ExecutionID, &r.DeliveryStartedAt, &r.DeliveryFinishedAt, &r.SMTPMessageID); err != nil {
				return err
			}
			if err := json.Unmarshal(recipients, &r.Recipients); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func CreateScheduledReport(ctx context.Context, report models.ScheduledReport, reportID, actor string) (models.ScheduledReport, error) {
	recipients, err := json.Marshal(report.Recipients)
	if err != nil {
		return report, err
	}
	status := "paused"
	if report.Enabled {
		status = "active"
	}
	sid := "EXEC-SCH-" + uuid.NewString()
	err = database.WithTenantTx(ctx, report.TenantID, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `INSERT INTO rpe_schedules
			(tenant_id,schedule_id,report_id,report_name,frequency,cron_expr,delivery_method,recipients,export_format,
			 status,next_run_at,created_by,created_at,executive_schedule_id,executive_created_by)
			VALUES ($1,$2,$3,$4,'cron',$5,'email',$6,'pdf',$7,$8,$9,now() AT TIME ZONE 'UTC',nextval('scheduled_reports_id_seq'),$10)
			RETURNING executive_schedule_id,created_at AT TIME ZONE 'UTC'`,
			report.TenantID, sid, reportID, report.Name, report.Schedule, string(recipients), status, report.NextRunAt, actor, report.CreatedBy).
			Scan(&report.ID, &report.CreatedAt)
		if err != nil {
			return err
		}
		return recordExecutiveScheduleAudit(ctx, tx, report.TenantID, "report_scheduled", sid, report.Name, actor)
	})
	return report, err
}

func UpdateScheduledReport(ctx context.Context, report models.ScheduledReport, actor string) error {
	recipients, err := json.Marshal(report.Recipients)
	if err != nil {
		return err
	}
	status := "paused"
	if report.Enabled {
		status = "active"
	}
	return database.WithTenantTx(ctx, report.TenantID, func(tx *sql.Tx) error {
		var sid string
		err := tx.QueryRowContext(ctx, `UPDATE rpe_schedules SET report_name=$3,cron_expr=$4,recipients=$5,status=$6,
			next_run_at=CASE WHEN $6='active' AND status='active' AND cron_expr=$4 AND next_run_at IS NOT NULL
				THEN next_run_at ELSE $7 END,updated_at=now()
			WHERE tenant_id=$1 AND executive_schedule_id=$2 RETURNING schedule_id`,
			report.TenantID, report.ID, report.Name, report.Schedule, string(recipients), status, report.NextRunAt).Scan(&sid)
		if err != nil {
			return err
		}
		return recordExecutiveScheduleAudit(ctx, tx, report.TenantID, "schedule_modified", sid, report.Name, actor)
	})
}

func ChangeScheduledReportStatus(ctx context.Context, tid, id int, enabled bool, actor string,
	calculateNext func(string, string) (time.Time, error)) error {
	return database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var sid, name, status, schedule, recipients string
		var previous *time.Time
		err := tx.QueryRowContext(ctx, `SELECT schedule_id,report_name,status,COALESCE(cron_expr,''),COALESCE(recipients,'[]'),
			next_run_at AT TIME ZONE 'UTC' FROM rpe_schedules WHERE tenant_id=$1 AND executive_schedule_id=$2 FOR UPDATE`, tid, id).
			Scan(&sid, &name, &status, &schedule, &recipients, &previous)
		if err != nil {
			return err
		}
		var next *time.Time
		if enabled {
			if status == "active" && previous != nil {
				return nil
			}
			newRun, err := calculateNext(schedule, recipients)
			if err != nil {
				return err
			}
			status, next = "active", &newRun
		} else {
			status = "paused"
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rpe_schedules SET status=$3,next_run_at=$4,updated_at=now()
			WHERE tenant_id=$1 AND executive_schedule_id=$2`, tid, id, status, next); err != nil {
			return err
		}
		return recordExecutiveScheduleAudit(ctx, tx, tid, "schedule_modified", sid, name, actor)
	})
}

func DeleteScheduledReport(ctx context.Context, tid, id int, actor string) error {
	return database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var sid, name string
		err := tx.QueryRowContext(ctx, `DELETE FROM rpe_schedules WHERE tenant_id=$1 AND executive_schedule_id=$2
			RETURNING schedule_id,report_name`, tid, id).Scan(&sid, &name)
		if err != nil {
			return err
		}
		return recordExecutiveScheduleAudit(ctx, tx, tid, "schedule_deleted", sid, name, actor)
	})
}

// SkipOverdueRPESchedule advances a recurring schedule or closes a one-time
// schedule without claiming or generating a report.
func SkipOverdueRPESchedule(ctx context.Context, tid, id int, executive bool, expected time.Time, actor string,
	calculateNext func(string, string, time.Time, time.Time) (time.Time, error)) (*time.Time, error) {
	var next *time.Time
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var rowID int
		var sid, name, status, frequency, cron string
		var due *time.Time
		var now time.Time
		err := tx.QueryRowContext(ctx, `SELECT id,schedule_id,report_name,status,frequency,COALESCE(cron_expr,''),
			next_run_at AT TIME ZONE 'UTC',clock_timestamp()
			FROM rpe_schedules WHERE tenant_id=$1
			AND (($3 AND executive_schedule_id=$2) OR (NOT $3 AND id=$2 AND executive_schedule_id IS NULL))
			FOR UPDATE`, tid, id, executive).
			Scan(&rowID, &sid, &name, &status, &frequency, &cron, &due, &now)
		if err != nil {
			return err
		}
		if status != "active" || due == nil || due.After(now) || !due.Equal(expected) {
			return ErrRPEScheduleRunChanged
		}
		details := fmt.Sprintf("Skipped %s.", due.UTC().Format(time.RFC3339))
		if frequency == "one_time" {
			status = "skipped"
		} else {
			run, err := calculateNext(frequency, cron, *due, now)
			if err != nil {
				return err
			}
			run = run.UTC()
			next = &run
			details += fmt.Sprintf(" Next occurrence %s.", run.Format(time.RFC3339))
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rpe_schedules SET status=$3,next_run_at=$4,updated_at=now()
			WHERE tenant_id=$1 AND id=$2`, tid, rowID, status, next); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO rpe_audit (tenant_id,action,object_type,object_id,object_name,actor,details)
			VALUES ($1,'schedule_overdue_skipped','schedule',$2,$3,$4,$5)`, tid, sid, name, actor, details)
		return err
	})
	return next, err
}

func recordExecutiveScheduleAudit(ctx context.Context, tx *sql.Tx, tid int, action, sid, name, actor string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO rpe_audit (tenant_id,action,object_type,object_id,object_name,actor)
		VALUES ($1,$2,'schedule',$3,$4,$5)`, tid, action, sid, name, actor)
	return err
}
