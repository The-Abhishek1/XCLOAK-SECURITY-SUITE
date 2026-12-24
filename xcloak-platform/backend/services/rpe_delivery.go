package services

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/repositories"
)

type rpeDelivery struct {
	attemptID                          int64
	id                                 int
	scheduleID, reportID, method       string
	format, frequency, cron, addresses string
	name                               string
	executive                          bool
	due                                time.Time
}

func rpeCalendarMonths(frequency string) int {
	switch frequency {
	case "monthly":
		return 1
	case "quarterly":
		return 3
	case "yearly":
		return 12
	default:
		return 0
	}
}

func rpeAddMonths(t time.Time, months int) time.Time {
	t = t.UTC()
	year, month, day := t.Date()
	lastDay := time.Date(year, month+time.Month(months)+1, 0, 0, 0, 0, 0, time.UTC).Day()
	return time.Date(year, month+time.Month(months), min(day, lastDay),
		t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

func NextRPESchedule(frequency, expression string, after time.Time) (time.Time, error) {
	if months := rpeCalendarMonths(frequency); months > 0 {
		return rpeAddMonths(after, months), nil
	}
	return NextSTERunTime(frequency, expression, after)
}

// NextRPEOccurrence finds the first future run while retaining the current schedule's cadence.
func NextRPEOccurrence(frequency, expression string, due, now time.Time) (time.Time, error) {
	if months := rpeCalendarMonths(frequency); months > 0 {
		due, now = due.UTC(), now.UTC()
		elapsed := (now.Year()-due.Year())*12 + int(now.Month()-due.Month())
		offset := max(1, elapsed/months) * months
		next := rpeAddMonths(due, offset)
		if !next.After(now) {
			next = rpeAddMonths(due, offset+months)
		}
		return next, nil
	}
	return nextSTEOccurrence(frequency, expression, due, now)
}

func ReportRecipients(raw string) ([]string, error) {
	if len(raw) > 8192 {
		return nil, errors.New("recipient list is too large")
	}
	var values []string
	if json.Unmarshal([]byte(raw), &values) != nil || len(values) == 0 || len(values) > 25 {
		return nil, errors.New("enter between 1 and 25 email addresses")
	}
	var recipients []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		address, err := mail.ParseAddress(value)
		if err != nil || len(value) > 254 || address.Address != value || strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("enter valid email addresses without display names")
		}
		if !slices.Contains(recipients, address.Address) {
			recipients = append(recipients, address.Address)
		}
	}
	return recipients, nil
}

func ValidateRPEDelivery(method, format, raw string) ([]string, error) {
	if !slices.Contains([]string{"pdf", "csv", "json", "txt"}, format) {
		return nil, errors.New("select PDF, CSV, JSON, or text")
	}
	switch method {
	case "download_portal":
		return []string{}, nil
	case "email":
		return ReportRecipients(raw)
	default:
		return nil, errors.New("select email or the download portal")
	}
}

func RPEReportDeliveryEnabled() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("RPE_REPORT_DELIVERY_ENABLED")), "false")
}

func StartRPEReportRunner() {
	if !RPEReportDeliveryEnabled() {
		slog.Info("Report delivery worker disabled")
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	RunDueRPESchedules()
	for range ticker.C {
		RunDueRPESchedules()
	}
}

func RunDueRPESchedules() {
	if !RPEReportDeliveryEnabled() {
		return
	}
	tenants, err := repositories.GetActiveTenantIDs()
	if err != nil {
		slog.Warn("could not list report delivery tenants", "error", err)
		return
	}
	for _, tid := range tenants {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
			// The artifact link is stored with the export, and the message ID
			// is stored before SMTP. Use that evidence without resending.
			rows, err := tx.QueryContext(ctx, `WITH expired AS (
				UPDATE rpe_deliveries SET
					status=CASE
						WHEN delivery_method='download_portal' AND execution_id IS NOT NULL THEN 'available'
						WHEN delivery_method='download_portal' THEN 'failed'
						WHEN delivery_method='email' AND smtp_message_id IS NULL THEN 'failed'
						ELSE 'unconfirmed'
					END,
					finished_at=now(),
					error_message=CASE
						WHEN delivery_method='download_portal' AND execution_id IS NOT NULL THEN NULL
						WHEN delivery_method='download_portal' THEN 'Worker stopped before saving the report'
						WHEN delivery_method='email' AND smtp_message_id IS NULL THEN 'Worker stopped before starting SMTP delivery'
						ELSE 'Worker stopped before recording the result'
					END
				WHERE tenant_id=$1 AND status='running' AND started_at<now()-interval '5 minutes'
				RETURNING id,schedule_id,status
			), counts AS (
				SELECT schedule_id,count(*) FILTER (WHERE status='available') AS successes,
					count(*) FILTER (WHERE status<>'available') AS failures
				FROM expired GROUP BY schedule_id
			), tally AS (
				UPDATE rpe_schedules s SET success_count=COALESCE(s.success_count,0)+counts.successes,
					failure_count=COALESCE(s.failure_count,0)+counts.failures
				FROM counts WHERE s.tenant_id=$1 AND s.schedule_id=counts.schedule_id
			)
			SELECT id FROM expired`, tid)
			if err != nil {
				return err
			}
			defer rows.Close()
			var attemptIDs []int64
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					return err
				}
				attemptIDs = append(attemptIDs, id)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			return recordRPEDeliveryNotifications(ctx, tx, tid, attemptIDs...)
		})
		cancel()
		if err != nil {
			slog.Warn("could not reconcile report deliveries", "tenant_id", tid, "error", err)
			continue
		}
		for range 3 {
			d, err := claimRPEReport(tid)
			if errors.Is(err, sql.ErrNoRows) {
				break
			}
			if err != nil {
				slog.Warn("could not claim report delivery", "tenant_id", tid, "error", err)
				break
			}
			if d.attemptID != 0 {
				processRPEReport(tid, d)
			}
		}
	}
}

func claimRPEReport(tid int) (rpeDelivery, error) {
	var d rpeDelivery
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var now time.Time
		err := tx.QueryRowContext(ctx, `SELECT id,schedule_id,report_id,delivery_method,export_format,frequency,
			COALESCE(cron_expr,''),COALESCE(recipients,'[]'),next_run_at AT TIME ZONE 'UTC',now(),report_name,executive_schedule_id IS NOT NULL
			FROM rpe_schedules WHERE tenant_id=$1 AND status='active' AND next_run_at <= now() AT TIME ZONE 'UTC'
			ORDER BY next_run_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`, tid).Scan(&d.id, &d.scheduleID, &d.reportID, &d.method,
			&d.format, &d.frequency, &d.cron, &d.addresses, &d.due, &now, &d.name, &d.executive)
		if err != nil {
			return err
		}
		next, scheduleErr := NextRPEOccurrence(d.frequency, d.cron, d.due, now)
		_, configErr := ValidateRPEDelivery(d.method, d.format, d.addresses)
		status, attempt, reason := "active", "running", ""
		var nextAt *time.Time
		switch {
		case scheduleErr != nil:
			status, attempt, reason = "paused", "failed", scheduleErr.Error()
		case configErr != nil:
			status, attempt, reason = "paused", "failed", configErr.Error()
		case d.frequency == "one_time":
			status = "completed"
		default:
			nextAt = &next
		}
		err = tx.QueryRowContext(ctx, `INSERT INTO rpe_deliveries (tenant_id,schedule_id,due_at,status,finished_at,error_message,delivery_method,report_name)
			VALUES ($1,$2,$3,$4,CASE WHEN $4='failed' THEN now() END,NULLIF($5,''),$6,$7)
			ON CONFLICT (tenant_id,schedule_id,due_at) DO NOTHING RETURNING id`,
			tid, d.scheduleID, d.due, attempt, reason, d.method, d.name).Scan(&d.attemptID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// On restore or resume, an already recorded occurrence is never repeated.
		_, err = tx.ExecContext(ctx, `UPDATE rpe_schedules SET status=$1,next_run_at=$2,
			last_run_at=CASE WHEN $3::bigint<>0 THEN now() AT TIME ZONE 'UTC' ELSE last_run_at END,
			run_count=COALESCE(run_count,0)+($3::bigint<>0)::int,
			failure_count=COALESCE(failure_count,0)+($3::bigint<>0 AND $4='failed')::int
			WHERE tenant_id=$5 AND id=$6`, status, nextAt, d.attemptID, attempt, tid, d.id)
		if err != nil {
			return err
		}
		if attempt != "running" && d.attemptID != 0 {
			if err := recordRPEDeliveryNotifications(ctx, tx, tid, d.attemptID); err != nil {
				return err
			}
			d.attemptID = 0
		}
		return nil
	})
	return d, err
}

func processRPEReport(tid int, d rpeDelivery) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	var artifact rpeArtifact
	var err error
	if d.executive {
		artifact, err = generateExecutiveArtifact(ctx, tid, d)
	} else {
		artifact, err = generateRPEArtifact(ctx, tid, d.reportID, "scheduler", d.format, "scheduled", d.scheduleID, d.attemptID)
	}
	status, reason := "available", ""
	if err != nil {
		status, reason = "failed", "Could not generate the saved report"
		slog.Warn("scheduled report generation failed", "tenant_id", tid, "schedule", d.scheduleID, "error", err)
	} else if d.method == "email" {
		// Delivery is separate from the download artifact; persist the
		// execution ID even when no SMTP acceptance can be confirmed.
		recipients, _ := ReportRecipients(d.addresses) // #nosec G104 -- error is intentionally ignored at this call site
		cfg, configErr := resolveTenantSMTP(ctx, tid)
		switch {
		case configErr != nil:
			status, reason = "failed", "Could not load the tenant mail configuration"
		case cfg == nil:
			status, reason = "failed", "No SMTP server is configured"
		default:
			messageID := fmt.Sprintf("<%s@xcloak.tech>", artifact.ExecutionID)
			err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
				var id int64
				return tx.QueryRowContext(ctx, `UPDATE rpe_deliveries SET smtp_message_id=$1
					WHERE tenant_id=$2 AND id=$3 AND status='running' AND execution_id=$4 AND smtp_message_id IS NULL
					RETURNING id`, messageID, tid, d.attemptID, artifact.ExecutionID).Scan(&id)
			})
			if err != nil {
				status, reason = "failed", "Could not record the SMTP attempt"
				slog.Warn("scheduled report SMTP attempt could not be recorded", "tenant_id", tid, "schedule", d.scheduleID, "error", err)
			} else if err := sendRPEAttachment(cfg, recipients, artifact, messageID); err != nil {
				status, reason = "failed", "Could not send the report through SMTP"
				if errors.Is(err, errSMTPAcceptanceUnknown) {
					status, reason = "unconfirmed", "SMTP acceptance could not be confirmed"
				}
				slog.Warn("scheduled report email failed", "tenant_id", tid, "schedule", d.scheduleID, "error", err)
			} else {
				status = "smtp_accepted"
			}
		}
	}
	final, cancelFinal := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelFinal()
	err = database.WithTenantTx(final, tid, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(final, `UPDATE rpe_deliveries SET status=$1,finished_at=now(),
			execution_id=NULLIF($2,''),error_message=NULLIF($3,'')
			WHERE tenant_id=$4 AND id=$5 AND status='running'`, status, artifact.ExecutionID, reason, tid, d.attemptID)
		if err != nil {
			return err
		}
		count, err := res.RowsAffected()
		if err != nil || count == 0 {
			return err
		}
		if _, err := tx.ExecContext(final, `UPDATE rpe_schedules SET success_count=COALESCE(success_count,0)+($1 IN ('available','smtp_accepted'))::int,
			failure_count=COALESCE(failure_count,0)+($1 NOT IN ('available','smtp_accepted'))::int
			WHERE tenant_id=$2 AND id=$3`, status, tid, d.id); err != nil {
			return err
		}
		return recordRPEDeliveryNotifications(final, tx, tid, d.attemptID)
	})
	if err != nil {
		slog.Warn("could not save scheduled delivery outcome", "tenant_id", tid, "schedule", d.scheduleID, "error", err)
	}
}

// Record the notification in the same transaction as the terminal attempt status.
func recordRPEDeliveryNotifications(ctx context.Context, tx *sql.Tx, tid int, attemptIDs ...int64) error {
	if len(attemptIDs) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO rpe_notifications (tenant_id,event_type,title,message,severity,report_id,report_name,delivery_attempt_id)
		SELECT d.tenant_id,
		       CASE d.status WHEN 'failed' THEN 'report_failed' WHEN 'unconfirmed' THEN 'report_unconfirmed' ELSE 'scheduled_completed' END,
		       CASE d.status WHEN 'failed' THEN 'Scheduled Report Failed' WHEN 'unconfirmed' THEN 'Report Delivery Unconfirmed'
		                     WHEN 'smtp_accepted' THEN 'Report Accepted by SMTP' ELSE 'Scheduled Report Available' END,
		       CASE d.status WHEN 'smtp_accepted' THEN 'The SMTP relay accepted the report.'
		                     WHEN 'available' THEN 'The scheduled export is available in Compliance History.'
		                     ELSE COALESCE(d.error_message,'The scheduled report could not be delivered.') END,
		       CASE d.status WHEN 'failed' THEN 'high' WHEN 'unconfirmed' THEN 'medium' ELSE 'info' END,
		       s.report_id,COALESCE(d.report_name,s.report_name,d.schedule_id),d.id
		FROM rpe_deliveries d
		LEFT JOIN rpe_schedules s ON s.tenant_id=d.tenant_id AND s.schedule_id=d.schedule_id
		WHERE d.tenant_id=$1 AND d.id=ANY($2) AND d.status IN ('failed','unconfirmed','smtp_accepted','available')
		ON CONFLICT (tenant_id,delivery_attempt_id) DO NOTHING`, tid, pq.Array(attemptIDs))
	return err
}

func sendRPEAttachment(cfg *SMTPConfig, recipients []string, artifact rpeArtifact, messageID string) error {
	from := cfg.From
	if from == "" {
		from = cfg.Username
	}
	addr, err := mail.ParseAddress(from)
	if err != nil {
		return errors.New("invalid SMTP sender address")
	}
	var parts bytes.Buffer
	writer := multipart.NewWriter(&parts)
	text, err := writer.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=UTF-8"}})
	if err != nil {
		return err
	}
	if _, err := text.Write([]byte("XCloak generated the scheduled report attached to this message.\r\n")); err != nil {
		return err
	}
	contentTypes := map[string]string{"pdf": "application/pdf", "json": "application/json", "csv": "text/csv", "txt": "text/plain"}
	part, err := writer.CreatePart(textproto.MIMEHeader{
		"Content-Type":              {contentTypes[artifact.Format]},
		"Content-Disposition":       {mime.FormatMediaType("attachment", map[string]string{"filename": "xcloak-report." + artifact.Format})},
		"Content-Transfer-Encoding": {"base64"},
	})
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(artifact.Content)
	for len(encoded) > 0 {
		n := min(76, len(encoded))
		if _, err := part.Write([]byte(encoded[:n] + "\r\n")); err != nil {
			return err
		}
		encoded = encoded[n:]
	}
	if err := writer.Close(); err != nil {
		return err
	}
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: undisclosed-recipients:;\r\nSubject: %s\r\nMessage-ID: %s\r\nMIME-Version: 1.0\r\nContent-Type: %s\r\n\r\n",
		addr.String(), mime.QEncoding.Encode("UTF-8", "[XCloak] "+strings.NewReplacer("\r", " ", "\n", " ").Replace(artifact.Name)),
		messageID,
		mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": writer.Boundary()}))
	msg.Write(parts.Bytes())
	return transmit(cfg, addr.Address, recipients, msg.Bytes())
}
