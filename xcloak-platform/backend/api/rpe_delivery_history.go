package api

import (
	"database/sql"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
)

func GetRPEDeliveryHistory(c *gin.Context) {
	var before *int64
	if raw, present := c.GetQuery("before_id"); present {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid delivery history cursor"})
			return
		}
		before = &id
	}
	var attemptID *int64
	if raw, present := c.GetQuery("attempt_id"); present {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 || before != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid delivery attempt selection"})
			return
		}
		attemptID = &id
	}
	limit := min(parseLimit(c, 25), 100)
	type attempt struct {
		ID            int64      `json:"id,string"`
		ScheduleID    string     `json:"schedule_id"`
		ReportName    string     `json:"report_name"`
		Method        *string    `json:"delivery_method,omitempty"`
		Status        string     `json:"status"`
		DueAt         time.Time  `json:"due_at"`
		StartedAt     time.Time  `json:"started_at"`
		FinishedAt    *time.Time `json:"finished_at,omitempty"`
		ErrorMessage  *string    `json:"error_message,omitempty"`
		SMTPMessageID *string    `json:"smtp_message_id,omitempty"`
		ExportID      *string    `json:"export_execution_id,omitempty"`
	}
	attempts := make([]attempt, 0, limit+1)
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT d.id,d.schedule_id,COALESCE(e.report_name,d.report_name,s.report_name,d.schedule_id),
			       d.delivery_method,d.status,d.due_at,d.started_at,d.finished_at,d.error_message,d.smtp_message_id,e.execution_id
			FROM rpe_deliveries d
			LEFT JOIN rpe_schedules s ON s.tenant_id=d.tenant_id AND s.schedule_id=d.schedule_id
			LEFT JOIN LATERAL (
				SELECT execution_id,report_name FROM rpe_exports
				WHERE tenant_id=d.tenant_id AND execution_id=d.execution_id
				  AND (octet_length(binary_content)>0 OR COALESCE(content,'')<>'')
				ORDER BY id DESC LIMIT 1
			) e ON true
			WHERE d.tenant_id=$1 AND ($2::bigint IS NULL OR d.id<$2) AND ($3::bigint IS NULL OR d.id=$3)
			ORDER BY d.id DESC LIMIT $4`, tid, before, attemptID, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item attempt
			if err := rows.Scan(&item.ID, &item.ScheduleID, &item.ReportName, &item.Method, &item.Status,
				&item.DueAt, &item.StartedAt, &item.FinishedAt, &item.ErrorMessage, &item.SMTPMessageID, &item.ExportID); err != nil {
				return err
			}
			attempts = append(attempts, item)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load report delivery history"})
		return
	}
	if attemptID != nil && len(attempts) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "report delivery attempt not found"})
		return
	}
	next := ""
	if len(attempts) > limit {
		attempts = attempts[:limit]
		next = strconv.FormatInt(attempts[limit-1].ID, 10)
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{"attempts": attempts, "next_before_id": next})
}
