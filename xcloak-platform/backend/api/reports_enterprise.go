package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"xcloak-platform/database"
	"xcloak-platform/services"
)

// ── helpers ─────────────────────────────────────────────────────────────────

func rpeAudit(tid int, action, objType, objID, objName, actor, details string) {
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(
			`INSERT INTO rpe_audit (tenant_id,action,object_type,object_id,object_name,actor,details)
			 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			tid, action, objType, objID, objName, actor, details,
		)
		return err
	})
}

func rpeNotify(tid int, eventType, title, message, severity, reportID, reportName string) {
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(
			`INSERT INTO rpe_notifications (tenant_id,event_type,title,message,severity,report_id,report_name)
			 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			tid, eventType, title, message, severity, reportID, reportName,
		)
		return err
	})
}

func rpeID(prefix string) string {
	return fmt.Sprintf("%s-%06d", prefix, cryptoRandIntn(999999))
}

// ── dashboard ───────────────────────────────────────────────────────────────

func rpeNullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func GetRPEDashboard(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var totalReports, scheduledReports, generatedToday, failedReports, reportTemplates, sharedReports, exportHistory, storageBytes int64
	var recent, categories, upcoming json.RawMessage

	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			WITH categories AS (
				SELECT category,count(*) AS count FROM rpe_reports
				WHERE tenant_id=$1 AND status='active' GROUP BY category
			), schedules AS (
				SELECT schedule_id,report_name,frequency,next_run_at FROM rpe_schedules
				WHERE tenant_id=$1 AND executive_schedule_id IS NULL AND status='active'
			), upcoming AS (
				SELECT schedule_id,report_name,frequency,next_run_at AT TIME ZONE 'UTC' AS next_run_at
				FROM schedules WHERE next_run_at IS NOT NULL ORDER BY next_run_at,schedule_id LIMIT 5
			), recent AS (
				SELECT execution_id,report_name,status,duration_ms,executed_by,started_at AT TIME ZONE 'UTC' AS started_at
				FROM rpe_executions WHERE tenant_id=$1 ORDER BY started_at DESC NULLS LAST,execution_id LIMIT 8
			), outcomes AS (
				SELECT status FROM rpe_executions WHERE tenant_id=$1 AND status IN ('completed','failed')
				  AND COALESCE(completed_at,started_at) BETWEEN
				      (now() AT TIME ZONE 'UTC') - INTERVAL '24 hours' AND (now() AT TIME ZONE 'UTC')
			), exports AS (
				SELECT COALESCE(NULLIF(octet_length(binary_content),0),octet_length(content),0) AS bytes
				FROM rpe_exports WHERE tenant_id=$1
			)
			SELECT (SELECT COALESCE(sum(count),0) FROM categories), (SELECT count(*) FROM schedules),
			       (SELECT count(*) FROM outcomes WHERE status='completed'),
			       (SELECT count(*) FROM outcomes WHERE status='failed'),
			       (SELECT count(*) FROM rpe_templates WHERE tenant_id=$1),
			       (SELECT count(*) FROM rpe_shared WHERE tenant_id=$1 AND
			          (expires_at IS NULL OR expires_at > (now() AT TIME ZONE 'UTC'))),
			       (SELECT count(*) FROM exports WHERE bytes>0), (SELECT COALESCE(sum(bytes),0) FROM exports),
			       (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.started_at DESC NULLS LAST,r.execution_id),'[]'::jsonb) FROM recent r),
			       (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.count DESC,c.category),'[]'::jsonb) FROM categories c),
			       (SELECT COALESCE(jsonb_agg(to_jsonb(u) ORDER BY u.next_run_at,u.schedule_id),'[]'::jsonb) FROM upcoming u)
		`, tid).Scan(&totalReports, &scheduledReports, &generatedToday, &failedReports, &reportTemplates,
			&sharedReports, &exportHistory, &storageBytes, &recent, &categories, &upcoming)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load the report dashboard"})
		return
	}

	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{
		"total_reports":      totalReports,
		"scheduled_reports":  scheduledReports,
		"generated_today":    generatedToday,
		"failed_reports":     failedReports,
		"report_templates":   reportTemplates,
		"shared_reports":     sharedReports,
		"export_history":     exportHistory,
		"storage_bytes":      storageBytes,
		"recent_executions":  recent,
		"by_category":        categories,
		"upcoming_schedules": upcoming,
		"can_export_audit":   services.HasPermission(c.GetString("role"), tid, "export_audit_logs"),
	})
}

// ── report library ───────────────────────────────────────────────────────────

func GetRPEReports(c *gin.Context) {
	tid := tenantIDFromContext(c)
	search := c.Query("search")
	category := c.Query("category")
	status := c.Query("status")

	q := `SELECT id, report_id, name, description, category, report_type, template_id,
		COALESCE(data_sources,'[]'), COALESCE(filters,'{}'), COALESCE(sections,'[]'), owner, status, COALESCE(tags,'[]'),
		last_generated_at, last_generated_by, COALESCE(generation_count,0), schedule_id, created_at, updated_at, layout
		FROM rpe_reports WHERE tenant_id=$1`
	args := []interface{}{tid}
	idx := 2
	if search != "" {
		q += fmt.Sprintf(` AND (name ILIKE $%d OR report_id ILIKE $%d OR description ILIKE $%d)`, idx, idx, idx)
		args = append(args, "%"+search+"%")
		idx++
	}
	if category != "" {
		q += fmt.Sprintf(` AND category=$%d`, idx)
		args = append(args, category)
		idx++
	}
	if status != "" {
		q += fmt.Sprintf(` AND status=$%d`, idx)
		args = append(args, status)
		idx++
	}
	q += ` ORDER BY updated_at DESC LIMIT 200`

	type Row struct {
		ID              int             `json:"id"`
		ReportID        string          `json:"report_id"`
		Name            string          `json:"name"`
		Description     *string         `json:"description"`
		Category        string          `json:"category"`
		ReportType      string          `json:"report_type"`
		TemplateID      *string         `json:"template_id"`
		DataSources     string          `json:"data_sources"`
		Filters         string          `json:"filters"`
		Sections        string          `json:"sections"`
		Owner           string          `json:"owner"`
		Status          string          `json:"status"`
		Tags            string          `json:"tags"`
		LastGeneratedAt *time.Time      `json:"last_generated_at"`
		LastGeneratedBy *string         `json:"last_generated_by"`
		GenerationCount int             `json:"generation_count"`
		ScheduleID      *string         `json:"schedule_id"`
		CreatedAt       *time.Time      `json:"created_at"`
		UpdatedAt       *time.Time      `json:"updated_at"`
		Layout          json.RawMessage `json:"layout"`
	}
	results := []Row{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			var layout []byte
			if err := rows.Scan(&r.ID, &r.ReportID, &r.Name, &r.Description, &r.Category, &r.ReportType, &r.TemplateID,
				&r.DataSources, &r.Filters, &r.Sections, &r.Owner, &r.Status, &r.Tags,
				&r.LastGeneratedAt, &r.LastGeneratedBy, &r.GenerationCount, &r.ScheduleID, &r.CreatedAt, &r.UpdatedAt, &layout); err != nil {
				return err
			}
			r.Layout = layout
			results = append(results, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load saved reports"})
		return
	}
	c.JSON(http.StatusOK, results)
}

func GetRPEBuilderOptions(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"can_manage": services.HasPermission(c.GetString("role"), tenantIDFromContext(c), "manage_compliance")})
}

func PostRPEPreview(c *gin.Context) {
	var body struct {
		Name   string              `json:"name"`
		Layout *services.RPELayout `json:"layout"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid report preview"})
		return
	}
	if err := body.Layout.Validate(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	title := strings.TrimSpace(body.Name)
	if title == "" {
		title = "Security report"
	}
	if len(title) > 480 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the report name is too long"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	snapshot, err := services.PreviewRPEReport(ctx, tenantIDFromContext(c), title, usernameFromContext(c), body.Layout)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not preview the report"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, snapshot)
}

func rpeLayoutJSON(layout *services.RPELayout) (any, error) {
	if layout == nil {
		return nil, nil
	}
	if err := layout.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(layout)
	return string(raw), err
}

func PostRPEReport(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)

	var body struct {
		Name        string              `json:"name"`
		Description string              `json:"description"`
		Category    string              `json:"category"`
		ReportType  string              `json:"report_type"`
		TemplateID  string              `json:"template_id"`
		DataSources string              `json:"data_sources"`
		Filters     string              `json:"filters"`
		Sections    string              `json:"sections"`
		Owner       string              `json:"owner"`
		Tags        string              `json:"tags"`
		Layout      *services.RPELayout `json:"layout"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Name) == "" || len(body.Name) > 480 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name required"})
		return
	}
	if body.Category == "" {
		body.Category = "security"
	}
	if body.ReportType == "" {
		body.ReportType = "custom"
	}
	if body.DataSources == "" {
		body.DataSources = "[]"
	}
	if body.Filters == "" {
		body.Filters = "{}"
	}
	if body.Sections == "" {
		body.Sections = "[]"
	}
	if body.Tags == "" {
		body.Tags = "[]"
	}
	if body.Owner == "" {
		body.Owner = actor
	}

	body.Name = strings.TrimSpace(body.Name)
	layout, err := rpeLayoutJSON(body.Layout)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	rid := "RPT-" + uuid.NewString()
	var id int
	ctx := c.Request.Context()
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if body.TemplateID != "" {
			var templateLayout sql.NullString
			if err := tx.QueryRowContext(ctx, `UPDATE rpe_templates SET use_count=COALESCE(use_count,0)+1
				WHERE tenant_id=$1 AND template_id=$2 RETURNING layout::text`, tid, body.TemplateID).Scan(&templateLayout); err != nil {
				return err
			}
			if layout == nil && templateLayout.Valid {
				layout = templateLayout.String
			}
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO rpe_reports
			(tenant_id,report_id,name,description,category,report_type,template_id,data_sources,filters,sections,owner,tags,layout)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb) RETURNING id`,
			tid, rid, body.Name, body.Description, body.Category, body.ReportType, rpeNullStr(body.TemplateID),
			body.DataSources, body.Filters, body.Sections, body.Owner, body.Tags, layout).Scan(&id); err != nil {
			return err
		}
		return writeRPEAudit(ctx, tx, tid, "report_created", "report", rid, body.Name, actor)
	})
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "report template not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create the report"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "report_id": rid})
}

func PatchRPEReport(c *gin.Context) {
	id, idErr := strconv.Atoi(c.Param("id"))
	var body map[string]json.RawMessage
	if idErr != nil || id < 1 || c.ShouldBindJSON(&body) != nil || len(body) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid report update"})
		return
	}
	sets := []string{"updated_at=now()"}
	args := []any{tenantIDFromContext(c), id}
	for _, field := range []string{"name", "description", "status", "owner", "tags", "data_sources", "filters", "sections", "category", "report_type"} {
		raw, ok := body[field]
		if !ok {
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil || string(raw) == "null" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid " + field})
			return
		}
		if field == "name" {
			value = strings.TrimSpace(value)
			if value == "" || len(value) > 480 {
				c.JSON(http.StatusBadRequest, gin.H{"error": "provide a report name"})
				return
			}
		}
		if field == "status" && value != "active" && value != "inactive" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid report status"})
			return
		}
		args = append(args, value)
		sets = append(sets, fmt.Sprintf("%s=$%d", field, len(args)))
	}
	if raw, ok := body["layout"]; ok {
		var layout *services.RPELayout
		if json.Unmarshal(raw, &layout) != nil || layout == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid report layout"})
			return
		}
		value, err := rpeLayoutJSON(layout)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		args = append(args, value)
		sets = append(sets, fmt.Sprintf("layout=$%d::jsonb", len(args)))
	}
	if len(args) == 2 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no supported report settings supplied"})
		return
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var name, rid string
		if err := tx.QueryRowContext(ctx, `UPDATE rpe_reports SET `+strings.Join(sets, ",")+ // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
			` WHERE tenant_id=$1 AND id=$2 RETURNING report_id,name`, args...).Scan(&rid, &name); err != nil {
			return err
		}
		return writeRPEAudit(ctx, tx, tid, "report_modified", "report", rid, name, usernameFromContext(c))
	})
	respondRPEChange(c, err, "report")
}

func DeleteRPEReport(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid report ID"})
		return
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var name, rid string
		if err := tx.QueryRowContext(ctx, `DELETE FROM rpe_reports WHERE tenant_id=$1 AND id=$2 RETURNING report_id,name`,
			tid, id).Scan(&rid, &name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rpe_schedules SET status='paused',updated_at=now()
			WHERE tenant_id=$1 AND report_id=$2 AND status='active'`, tid, rid); err != nil {
			return err
		}
		return writeRPEAudit(ctx, tx, tid, "report_deleted", "report", rid, name, usernameFromContext(c))
	})
	respondRPEChange(c, err, "report")
}

func writeRPEAudit(ctx context.Context, tx *sql.Tx, tid int, action, objectType, id, name, actor string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO rpe_audit (tenant_id,action,object_type,object_id,object_name,actor)
		VALUES ($1,$2,$3,$4,$5,$6)`, tid, action, objectType, id, name, actor)
	return err
}

func respondRPEChange(c *gin.Context, err error, object string) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": object + " not found"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not change the " + object})
	default:
		c.JSON(http.StatusOK, gin.H{"ok": true})
	}
}

// ── templates ────────────────────────────────────────────────────────────────

func GetRPETemplates(c *gin.Context) {
	type row struct {
		ID          int             `json:"id"`
		TemplateID  string          `json:"template_id"`
		Name        string          `json:"name"`
		Description *string         `json:"description"`
		Category    string          `json:"category"`
		IsBuiltin   bool            `json:"is_builtin"`
		Sections    string          `json:"sections"`
		DataSources string          `json:"default_data_sources"`
		Owner       *string         `json:"owner"`
		UseCount    int             `json:"use_count"`
		CreatedAt   *time.Time      `json:"created_at"`
		Layout      json.RawMessage `json:"layout"`
	}
	result := []row{}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,template_id,name,description,category,COALESCE(is_builtin,false),
			COALESCE(sections,'[]'),COALESCE(default_data_sources,'[]'),owner,COALESCE(use_count,0),created_at,layout
			FROM rpe_templates WHERE tenant_id=$1 ORDER BY is_builtin DESC NULLS LAST, use_count DESC NULLS LAST,id`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r row
			var layout []byte
			if err := rows.Scan(&r.ID, &r.TemplateID, &r.Name, &r.Description, &r.Category, &r.IsBuiltin, &r.Sections, &r.DataSources,
				&r.Owner, &r.UseCount, &r.CreatedAt, &layout); err != nil {
				return err
			}
			r.Layout = layout
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load report templates"})
		return
	}
	c.JSON(http.StatusOK, result)
}

func PostRPETemplate(c *gin.Context) {
	var body struct {
		Name        string              `json:"name"`
		Description string              `json:"description"`
		Category    string              `json:"category"`
		Sections    string              `json:"sections"`
		DataSources string              `json:"default_data_sources"`
		Layout      *services.RPELayout `json:"layout"`
	}
	if c.ShouldBindJSON(&body) != nil || strings.TrimSpace(body.Name) == "" || len(body.Name) > 480 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a template name and valid settings"})
		return
	}
	layout, err := rpeLayoutJSON(body.Layout)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Category == "" {
		body.Category = "security"
	}
	if body.Sections == "" {
		body.Sections = "[]"
	}
	if body.DataSources == "" {
		body.DataSources = "[]"
	}
	tmplID := "TPL-" + uuid.NewString()
	var id int
	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `INSERT INTO rpe_templates
			(tenant_id,template_id,name,description,category,sections,default_data_sources,owner,layout)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb) RETURNING id`, tid, tmplID, body.Name, body.Description,
			body.Category, body.Sections, body.DataSources, actor, layout).Scan(&id); err != nil {
			return err
		}
		return writeRPEAudit(ctx, tx, tid, "template_created", "template", tmplID, body.Name, actor)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not save the template"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "template_id": tmplID})
}

func DeleteRPETemplate(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid template ID"})
		return
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var templateID, name string
		if err := tx.QueryRowContext(ctx, `DELETE FROM rpe_templates WHERE tenant_id=$1 AND id=$2 AND is_builtin IS NOT TRUE
			RETURNING template_id,name`, tid, id).Scan(&templateID, &name); err != nil {
			return err
		}
		return writeRPEAudit(ctx, tx, tid, "template_deleted", "template", templateID, name, usernameFromContext(c))
	})
	respondRPEChange(c, err, "template")
}

// ── schedules ────────────────────────────────────────────────────────────────

func GetRPEScheduleOptions(c *gin.Context) {
	tid := tenantIDFromContext(c)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{
		"can_manage":     services.HasPermission(c.GetString("role"), tid, "manage_notifications"),
		"worker_enabled": services.RPEReportDeliveryEnabled(),
		"smtp_status":    services.ReportSMTPStatus(ctx, tid),
	})
}

func GetRPESchedules(c *gin.Context) {
	type row struct {
		ID                 int        `json:"id"`
		ScheduleID         string     `json:"schedule_id"`
		ReportID           string     `json:"report_id"`
		ReportName         string     `json:"report_name"`
		Frequency          string     `json:"frequency"`
		CronExpr           *string    `json:"cron_expr"`
		DeliveryMethod     string     `json:"delivery_method"`
		Recipients         string     `json:"recipients"`
		WebhookURL         *string    `json:"webhook_url"`
		ExportFormat       string     `json:"export_format"`
		Status             string     `json:"status"`
		LastRunAt          *time.Time `json:"last_run_at"`
		NextRunAt          *time.Time `json:"next_run_at"`
		RunCount           int        `json:"run_count"`
		SuccessCount       int        `json:"success_count"`
		FailureCount       int        `json:"failure_count"`
		CreatedBy          string     `json:"created_by"`
		CreatedAt          *time.Time `json:"created_at"`
		DeliveryStatus     *string    `json:"last_delivery_status"`
		DeliveryError      *string    `json:"last_delivery_error"`
		ExecutionID        *string    `json:"last_execution_id"`
		DeliveryStartedAt  *time.Time `json:"last_delivery_started_at,omitempty"`
		DeliveryFinishedAt *time.Time `json:"last_delivery_finished_at,omitempty"`
		SMTPMessageID      *string    `json:"last_smtp_message_id,omitempty"`
	}
	result := []row{}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	canManage := services.HasPermission(c.GetString("role"), tid, "manage_notifications")
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT s.id,s.schedule_id,s.report_id,COALESCE(r.name,s.report_name),s.frequency,s.cron_expr,s.delivery_method,
			CASE WHEN $2 THEN COALESCE(s.recipients,'[]') ELSE '[]' END,
			CASE WHEN $2 THEN s.webhook_url END,s.export_format,s.status,s.last_run_at AT TIME ZONE 'UTC',
			s.next_run_at AT TIME ZONE 'UTC',COALESCE(s.run_count,0),COALESCE(s.success_count,0),COALESCE(s.failure_count,0),
			s.created_by,s.created_at,d.status,d.error_message,d.execution_id,d.started_at,d.finished_at,d.smtp_message_id
			FROM rpe_schedules s LEFT JOIN rpe_reports r ON r.tenant_id=s.tenant_id AND r.report_id=s.report_id
			LEFT JOIN LATERAL (
				SELECT status,error_message,execution_id,started_at,finished_at,smtp_message_id FROM rpe_deliveries
				WHERE tenant_id=s.tenant_id AND schedule_id=s.schedule_id ORDER BY due_at DESC LIMIT 1
			) d ON true WHERE s.tenant_id=$1 AND s.executive_schedule_id IS NULL ORDER BY s.next_run_at NULLS LAST,s.id`, tid, canManage)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.ID, &r.ScheduleID, &r.ReportID, &r.ReportName, &r.Frequency, &r.CronExpr, &r.DeliveryMethod, &r.Recipients,
				&r.WebhookURL, &r.ExportFormat, &r.Status, &r.LastRunAt, &r.NextRunAt, &r.RunCount, &r.SuccessCount, &r.FailureCount,
				&r.CreatedBy, &r.CreatedAt, &r.DeliveryStatus, &r.DeliveryError, &r.ExecutionID,
				&r.DeliveryStartedAt, &r.DeliveryFinishedAt, &r.SMTPMessageID); err != nil {
				return err
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load report schedules"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, result)
}

type rpeScheduleConfig struct {
	Frequency string `json:"frequency"`
	Cron      string `json:"cron_expr"`
	Method    string `json:"delivery_method"`
	Addresses string `json:"recipients"`
	Format    string `json:"export_format"`
}

func (s *rpeScheduleConfig) validate() error {
	if _, err := services.NextRPESchedule(s.Frequency, s.Cron, time.Now()); err != nil {
		return err
	}
	recipients, err := services.ValidateRPEDelivery(s.Method, s.Format, s.Addresses)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(recipients)
	s.Addresses = string(raw)
	return err
}

func PostRPESchedule(c *gin.Context) {
	body := struct {
		rpeScheduleConfig
		ReportID string     `json:"report_id"`
		RunAt    *time.Time `json:"run_at"`
		Status   string     `json:"status"`
	}{rpeScheduleConfig: rpeScheduleConfig{Frequency: "weekly", Method: "email", Format: "pdf"}, Status: "active"}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.ReportID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a saved report ID and valid schedule settings"})
		return
	}
	if body.Status != "active" && body.Status != "paused" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be active or paused"})
		return
	}
	if err := body.validate(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	now := time.Now().UTC()
	next, _ := services.NextRPESchedule(body.Frequency, body.Cron, now) // #nosec G104 -- error is intentionally ignored at this call site
	if body.RunAt != nil {
		if body.Frequency != "one_time" || !body.RunAt.After(now) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "a custom run time must be in the future and use the one-time frequency"})
			return
		}
		next = body.RunAt.UTC()
	}
	ctx, tid, actor := c.Request.Context(), tenantIDFromContext(c), usernameFromContext(c)
	sid, id := "SCH-"+uuid.NewString(), 0
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM rpe_reports WHERE tenant_id=$1 AND report_id=$2 FOR SHARE`, tid, body.ReportID).Scan(&name); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO rpe_schedules
			(tenant_id,schedule_id,report_id,report_name,frequency,cron_expr,delivery_method,recipients,export_format,next_run_at,created_by,status)
			VALUES ($1,$2,$3,$4,$5,NULLIF($6,''),$7,$8,$9,$10,$11,$12) RETURNING id`, tid, sid, body.ReportID, name,
			body.Frequency, body.Cron, body.Method, body.Addresses, body.Format, next, actor, body.Status).Scan(&id); err != nil {
			return err
		}
		if err := writeRPEAudit(ctx, tx, tid, "report_scheduled", "schedule", sid, name, actor); err != nil {
			return err
		}
		message := "Scheduled: " + name
		if body.Status == "paused" {
			message = "Created paused: " + name
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO rpe_notifications (tenant_id,event_type,title,message,report_id,report_name)
			VALUES ($1,'report_scheduled','Report Schedule Created',$2,$3,$4)`, tid, message, body.ReportID, name)
		return err
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "saved report not found"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create report schedule"})
	default:
		c.JSON(http.StatusOK, gin.H{"id": id, "schedule_id": sid, "status": body.Status})
	}
}

func PatchRPESchedule(c *gin.Context) {
	id, parseErr := strconv.Atoi(c.Param("id"))
	var body struct {
		Frequency *string    `json:"frequency"`
		Cron      *string    `json:"cron_expr"`
		Method    *string    `json:"delivery_method"`
		Addresses *string    `json:"recipients"`
		Format    *string    `json:"export_format"`
		Status    *string    `json:"status"`
		RunAt     *time.Time `json:"run_at"`
	}
	if parseErr != nil || id < 1 || c.ShouldBindJSON(&body) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid schedule update"})
		return
	}
	if body.Status != nil && *body.Status != "active" && *body.Status != "paused" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be active or paused"})
		return
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var invalid string
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var settings rpeScheduleConfig
		var sid, name, status, reportID string
		var next *time.Time
		if err := tx.QueryRowContext(ctx, `SELECT schedule_id,report_name,status,report_id,frequency,COALESCE(cron_expr,''),delivery_method,
			COALESCE(recipients,'[]'),export_format,next_run_at AT TIME ZONE 'UTC'
			FROM rpe_schedules WHERE tenant_id=$1 AND id=$2 AND executive_schedule_id IS NULL FOR UPDATE`, tid, id).
			Scan(&sid, &name, &status, &reportID, &settings.Frequency, &settings.Cron, &settings.Method, &settings.Addresses, &settings.Format, &next); err != nil {
			return err
		}
		if status == "completed" {
			invalid = "completed schedules cannot be changed"
			return errors.New(invalid)
		}
		if status == "skipped" {
			invalid = "skipped one-time schedules cannot be changed"
			return errors.New(invalid)
		}
		if body.Status != nil {
			status = *body.Status
		}
		if status == "active" {
			var present bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM rpe_reports WHERE tenant_id=$1 AND report_id=$2)`, tid, reportID).Scan(&present); err != nil {
				return err
			}
			if !present {
				invalid = "the saved report was deleted"
				return errors.New(invalid)
			}
		}
		for _, field := range []struct{ value, target *string }{
			{body.Frequency, &settings.Frequency}, {body.Cron, &settings.Cron}, {body.Method, &settings.Method},
			{body.Addresses, &settings.Addresses}, {body.Format, &settings.Format},
		} {
			if field.value != nil {
				*field.target = *field.value
			}
		}
		ruleChanged := body.Frequency != nil || body.Cron != nil
		if status == "active" || ruleChanged || body.Method != nil || body.Addresses != nil || body.Format != nil || body.RunAt != nil {
			if err := settings.validate(); err != nil {
				invalid = err.Error()
				return err
			}
		}
		now := time.Now().UTC()
		switch {
		case body.RunAt != nil:
			if settings.Frequency != "one_time" || !body.RunAt.After(now) {
				invalid = "a custom run time must be in the future and use the one-time frequency"
				return errors.New(invalid)
			}
			run := body.RunAt.UTC()
			next = &run
		case ruleChanged || (status == "active" && body.Status != nil && (next == nil || !next.After(now))):
			run, err := services.NextRPESchedule(settings.Frequency, settings.Cron, now)
			if err != nil {
				invalid = err.Error()
				return err
			}
			next = &run
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rpe_schedules SET status=$3,frequency=$4,cron_expr=NULLIF($5,''),delivery_method=$6,
			recipients=$7,export_format=$8,next_run_at=$9,updated_at=now() WHERE tenant_id=$1 AND id=$2`,
			tid, id, status, settings.Frequency, settings.Cron, settings.Method, settings.Addresses, settings.Format, next); err != nil {
			return err
		}
		return writeRPEAudit(ctx, tx, tid, "schedule_modified", "schedule", sid, name, usernameFromContext(c))
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "report schedule not found"})
	case invalid != "":
		c.JSON(http.StatusBadRequest, gin.H{"error": invalid})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not update report schedule"})
	default:
		c.JSON(http.StatusOK, gin.H{"ok": true})
	}
}

func DeleteRPESchedule(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid report schedule ID"})
		return
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var sid, name string
		if err := tx.QueryRowContext(ctx, `DELETE FROM rpe_schedules WHERE tenant_id=$1 AND id=$2 AND executive_schedule_id IS NULL RETURNING schedule_id,report_name`,
			tid, id).Scan(&sid, &name); err != nil {
			return err
		}
		return writeRPEAudit(ctx, tx, tid, "schedule_deleted", "schedule", sid, name, usernameFromContext(c))
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "report schedule not found"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not delete report schedule"})
	default:
		c.JSON(http.StatusOK, gin.H{"ok": true})
	}
}

func PostRPEGenerate(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	body := struct {
		Format string `json:"format"`
	}{Format: "pdf"}
	_ = c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.Format == "" {
		body.Format = "pdf"
	}
	execID, err := services.GenerateRPEReport(ctx, tid, c.Param("id"), usernameFromContext(c), body.Format)
	if errors.Is(err, services.ErrRPEReportNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "saved report not found"})
		return
	}
	var duration int
	var size int64
	var url string
	if err == nil {
		err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT duration_ms,file_size_bytes,download_url FROM rpe_executions
				WHERE tenant_id=$1 AND execution_id=$2`, tid, execID).Scan(&duration, &size, &url)
		})
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not generate the report"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"execution_id": execID, "status": "completed", "duration_ms": duration, "file_size": size, "download_url": url})
}

func GetRPEDownload(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var legacy, format, reportName string
	var content []byte
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT COALESCE(content,''),binary_content,format,report_name
			FROM rpe_exports WHERE tenant_id=$1 AND execution_id=$2`, tid, c.Param("execution_id")).Scan(&legacy, &content, &format, &reportName)
	})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && len(content) == 0 && legacy == "") {
		c.JSON(http.StatusNotFound, gin.H{"error": "export not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load the report export"})
		return
	}
	if len(content) == 0 {
		content = []byte(legacy)
		if format == "pdf" && !strings.HasPrefix(legacy, "%PDF-") {
			format = "txt"
		}
	}
	contentType := "text/plain; charset=utf-8"
	switch format {
	case "pdf":
		contentType = "application/pdf"
	case "csv":
		contentType = "text/csv; charset=utf-8"
	case "json":
		contentType = "application/json"
	default:
		format = "txt"
	}
	name := strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '/' || r == '\\' {
			return '_'
		}
		return r
	}, reportName)
	c.Header("Cache-Control", "private, no-store")
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + "." + format}))
	c.Data(http.StatusOK, contentType, content)
}

// ── executions ───────────────────────────────────────────────────────────────

func GetRPEExecutions(c *gin.Context) {
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	type Row struct {
		ID            int        `json:"id"`
		ExecutionID   string     `json:"execution_id"`
		ReportID      string     `json:"report_id"`
		ReportName    string     `json:"report_name"`
		ScheduleID    *string    `json:"schedule_id"`
		StartedAt     *time.Time `json:"started_at"`
		CompletedAt   *time.Time `json:"completed_at"`
		DurationMs    *int       `json:"duration_ms"`
		Status        string     `json:"status"`
		Format        string     `json:"export_format"`
		TriggeredBy   string     `json:"triggered_by"`
		ExecutedBy    string     `json:"executed_by"`
		FileSizeBytes int64      `json:"file_size_bytes"`
		ErrorMessage  *string    `json:"error_message"`
		DownloadURL   *string    `json:"download_url"`
	}
	result := []Row{}
	ctx := c.Request.Context()
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT e.id,e.execution_id,e.report_id,e.report_name,e.schedule_id,e.started_at AT TIME ZONE 'UTC',
			       e.completed_at AT TIME ZONE 'UTC',e.duration_ms,e.status,COALESCE(e.export_format,''),
			       COALESCE(e.triggered_by,''),COALESCE(e.executed_by,''),COALESCE(e.file_size_bytes,0),e.error_message,
			       EXISTS (SELECT 1 FROM rpe_exports x WHERE x.tenant_id=e.tenant_id AND x.execution_id=e.execution_id
			               AND (octet_length(x.binary_content)>0 OR COALESCE(x.content,'')<>''))
			FROM rpe_executions e WHERE e.tenant_id=$1 ORDER BY e.started_at DESC NULLS LAST,e.id DESC LIMIT $2
		`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			var hasExport bool
			if err := rows.Scan(&r.ID, &r.ExecutionID, &r.ReportID, &r.ReportName, &r.ScheduleID,
				&r.StartedAt, &r.CompletedAt, &r.DurationMs, &r.Status, &r.Format,
				&r.TriggeredBy, &r.ExecutedBy, &r.FileSizeBytes, &r.ErrorMessage, &hasExport); err != nil {
				return err
			}
			if hasExport {
				download := "/api/rpe/download/" + url.PathEscape(r.ExecutionID)
				r.DownloadURL = &download
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load report execution history"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, result)
}

// ── exports ──────────────────────────────────────────────────────────────────

func GetRPEExports(c *gin.Context) {
	tid := tenantIDFromContext(c)
	type Row struct {
		ID          int       `json:"id"`
		ExportID    string    `json:"export_id"`
		ReportID    string    `json:"report_id"`
		ReportName  string    `json:"report_name"`
		ExecutionID *string   `json:"execution_id"`
		Format      string    `json:"format"`
		FileSize    int64     `json:"file_size_bytes"`
		ExportedBy  string    `json:"exported_by"`
		DownloadURL *string   `json:"download_url"`
		CreatedAt   time.Time `json:"created_at"`
	}
	result := []Row{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query( // #nosec G104 -- error is intentionally ignored at this call site
			`SELECT id, export_id, report_id, report_name, execution_id, format, file_size_bytes, exported_by, download_url, created_at
			 FROM rpe_exports WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 100`, tid)
		if rows == nil {
			return nil
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			rows.Scan(&r.ID, &r.ExportID, &r.ReportID, &r.ReportName, &r.ExecutionID, // #nosec G104 -- error is intentionally ignored at this call site
				&r.Format, &r.FileSize, &r.ExportedBy, &r.DownloadURL, &r.CreatedAt)
			result = append(result, r)
		}
		return nil
	})
	c.JSON(http.StatusOK, result)
}

// ── versions ─────────────────────────────────────────────────────────────────

func GetRPEVersions(c *gin.Context) {
	tid := tenantIDFromContext(c)
	reportID := c.Param("id")
	type Row struct {
		ID          int        `json:"id"`
		Version     int        `json:"version"`
		Author      string     `json:"author"`
		Changes     *string    `json:"changes"`
		GeneratedAt *time.Time `json:"generated_at"`
		CreatedAt   time.Time  `json:"created_at"`
	}
	result := []Row{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query( // #nosec G104 -- error is intentionally ignored at this call site
			`SELECT id, version, author, changes, generated_at, created_at
			 FROM rpe_versions WHERE tenant_id=$1 AND report_id=$2 ORDER BY version DESC`, tid, reportID)
		if rows == nil {
			return nil
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			rows.Scan(&r.ID, &r.Version, &r.Author, &r.Changes, &r.GeneratedAt, &r.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			result = append(result, r)
		}
		return nil
	})
	c.JSON(http.StatusOK, result)
}

// ── sharing ──────────────────────────────────────────────────────────────────

func GetRPEShared(c *gin.Context) {
	tid := tenantIDFromContext(c)
	type Row struct {
		ID         int        `json:"id"`
		ShareID    string     `json:"share_id"`
		ReportID   string     `json:"report_id"`
		ReportName string     `json:"report_name"`
		SharedBy   string     `json:"shared_by"`
		ShareType  string     `json:"share_type"`
		ViewCount  int        `json:"view_count"`
		ExpiresAt  *time.Time `json:"expires_at"`
		CreatedAt  time.Time  `json:"created_at"`
	}
	result := []Row{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query( // #nosec G104 -- error is intentionally ignored at this call site
			`SELECT id, share_id, report_id, report_name, shared_by, share_type, view_count, expires_at, created_at
			 FROM rpe_shared WHERE tenant_id=$1 ORDER BY created_at DESC`, tid)
		if rows == nil {
			return nil
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			rows.Scan(&r.ID, &r.ShareID, &r.ReportID, &r.ReportName, &r.SharedBy, &r.ShareType, &r.ViewCount, &r.ExpiresAt, &r.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			result = append(result, r)
		}
		return nil
	})
	c.JSON(http.StatusOK, result)
}

func PostRPEShare(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	reportID := c.Param("id")

	var body struct {
		ReportName   string `json:"report_name"`
		ShareType    string `json:"share_type"`
		ExpiresHours int    `json:"expires_hours"`
		Password     string `json:"password"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.ShareType == "" {
		body.ShareType = "internal"
	}

	var expAt *time.Time
	if body.ExpiresHours > 0 {
		t := time.Now().Add(time.Duration(body.ExpiresHours) * time.Hour)
		expAt = &t
	}
	shareID := rpeID("SHR")
	var id int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(
			`INSERT INTO rpe_shared (tenant_id, share_id, report_id, report_name, shared_by, share_type, expires_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			tid, shareID, reportID, body.ReportName, actor, body.ShareType, expAt,
		).Scan(&id)
	})
	rpeAudit(tid, "report_shared", "report", reportID, body.ReportName, actor, fmt.Sprintf("Share type: %s", body.ShareType))
	rpeNotify(tid, "report_shared", "Report Shared", fmt.Sprintf("'%s' shared (%s) by %s", body.ReportName, body.ShareType, actor), "info", reportID, body.ReportName)
	c.JSON(http.StatusOK, gin.H{"id": id, "share_id": shareID, "share_url": fmt.Sprintf("/reports/shared/%s", shareID)})
}

// ── notifications ────────────────────────────────────────────────────────────

func GetRPENotifications(c *gin.Context) {
	ctx, tid, uid := c.Request.Context(), tenantIDFromContext(c), userIDFromContext(c)
	type Row struct {
		ID                int        `json:"id"`
		EventType         string     `json:"event_type"`
		Title             string     `json:"title"`
		Message           string     `json:"message"`
		Severity          string     `json:"severity"`
		ReportID          *string    `json:"report_id"`
		ReportName        *string    `json:"report_name"`
		Read              bool       `json:"read"`
		CreatedAt         *time.Time `json:"created_at"`
		DeliveryAttemptID *int64     `json:"delivery_attempt_id,string,omitempty"`
	}
	result := []Row{}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('app.rpe_notification_user_id',$1,true)`, strconv.Itoa(uid)); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT n.id,n.event_type,n.title,n.message,n.severity,n.report_id,n.report_name,
			       COALESCE(n.read,false) OR r.notification_id IS NOT NULL,n.created_at AT TIME ZONE 'UTC',n.delivery_attempt_id
			FROM rpe_notifications n LEFT JOIN rpe_notification_receipts r
			  ON r.tenant_id=n.tenant_id AND r.notification_id=n.id AND r.user_id=$2
			WHERE n.tenant_id=$1 ORDER BY n.created_at DESC NULLS LAST,n.id DESC LIMIT 100`, tid, uid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			if err := rows.Scan(&r.ID, &r.EventType, &r.Title, &r.Message, &r.Severity, &r.ReportID, &r.ReportName,
				&r.Read, &r.CreatedAt, &r.DeliveryAttemptID); err != nil {
				return err
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load report notifications"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, result)
}

func PatchRPENotificationsRead(c *gin.Context) {
	ctx, tid, uid := c.Request.Context(), tenantIDFromContext(c), userIDFromContext(c)
	if uid <= 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "a user account is required to mark notifications read"})
		return
	}
	var body struct {
		IDs []int `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); (err != nil && !errors.Is(err, io.EOF)) || len(body.IDs) > 100 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide up to 100 notification IDs"})
		return
	}
	for _, id := range body.IDs {
		if id <= 0 || id > math.MaxInt32 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid notification ID"})
			return
		}
	}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('app.rpe_notification_user_id',$1,true)`, strconv.Itoa(uid)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO rpe_notification_receipts (tenant_id,user_id,notification_id)
			SELECT tenant_id,$2,id FROM rpe_notifications
			WHERE tenant_id=$1 AND read IS NOT TRUE AND ($3::int[] IS NULL OR id=ANY($3))
			ON CONFLICT DO NOTHING`, tid, uid, pq.Array(body.IDs))
		return err
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not mark report notifications read"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── analytics ────────────────────────────────────────────────────────────────

func GetRPEAnalytics(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var mostGenerated, byFormat json.RawMessage
	var totalExecs, successExecs, failedExecs, retainedExports int64
	var avgDurationMs *float64
	var storageBytes int64

	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			WITH generated AS (
				SELECT report_id, count(*) AS count, max(id) AS latest_id
				FROM rpe_executions WHERE tenant_id=$1 AND status='completed'
				GROUP BY report_id ORDER BY count DESC, report_id LIMIT 8
			), retained AS (
				SELECT COALESCE(NULLIF(format,''),'unknown') AS format,
				       COALESCE(NULLIF(octet_length(binary_content),0),octet_length(content),0) AS bytes
				FROM rpe_exports WHERE tenant_id=$1
			), formats AS (
				SELECT format,count(*) AS count,sum(bytes) AS bytes
				FROM retained WHERE bytes>0 GROUP BY format
			)
			SELECT count(*),count(*) FILTER (WHERE status='completed'),count(*) FILTER (WHERE status='failed'),
			       avg(duration_ms) FILTER (WHERE status='completed' AND duration_ms>=0),
			       (SELECT COALESCE(sum(count),0) FROM formats),
			       (SELECT COALESCE(sum(bytes),0) FROM formats),
			       (SELECT COALESCE(jsonb_agg(jsonb_build_object('report_id',g.report_id,'report_name',e.report_name,'count',g.count)
			                        ORDER BY g.count DESC,g.report_id),'[]'::jsonb)
			        FROM generated g JOIN rpe_executions e ON e.id=g.latest_id AND e.tenant_id=$1),
			       (SELECT COALESCE(jsonb_agg(jsonb_build_object('format',format,'count',count)
			                        ORDER BY count DESC,format),'[]'::jsonb) FROM formats)
			FROM rpe_executions WHERE tenant_id=$1
		`, tid).Scan(&totalExecs, &successExecs, &failedExecs, &avgDurationMs,
			&retainedExports, &storageBytes, &mostGenerated, &byFormat)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load report analytics"})
		return
	}

	var successRate *string
	if terminal := successExecs + failedExecs; terminal > 0 {
		formatted := fmt.Sprintf("%.1f", float64(successExecs)/float64(terminal)*100)
		successRate = &formatted
	}

	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{
		"total_executions":   totalExecs,
		"success_executions": successExecs,
		"failed_executions":  failedExecs,
		"other_executions":   totalExecs - successExecs - failedExecs,
		"success_rate":       successRate,
		"avg_duration_ms":    avgDurationMs,
		"retained_exports":   retainedExports,
		"storage_bytes":      storageBytes,
		"most_generated":     mostGenerated,
		"by_export_format":   byFormat,
	})
}

// ── audit ────────────────────────────────────────────────────────────────────

func GetRPEAudit(c *gin.Context) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	limit := min(parseLimit(c, 100), 100)
	query := strings.TrimSpace(c.Query("q"))
	if utf8.RuneCountInString(query) > 200 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "audit search is too long"})
		return
	}
	var before *int
	if raw, present := c.GetQuery("before_id"); present {
		id, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || id <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid report audit cursor"})
			return
		}
		value := int(id)
		before = &value
	}
	type Row struct {
		ID         int        `json:"id"`
		Action     string     `json:"action"`
		ObjectType string     `json:"object_type"`
		ObjectID   *string    `json:"object_id"`
		ObjectName *string    `json:"object_name"`
		Actor      string     `json:"actor"`
		Details    *string    `json:"details"`
		CreatedAt  *time.Time `json:"created_at"`
	}
	result := []Row{}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT a.id,a.action,a.object_type,a.object_id,a.object_name,a.actor,a.details,a.created_at AT TIME ZONE 'UTC'
			FROM rpe_audit a LEFT JOIN rpe_audit anchor ON anchor.tenant_id=a.tenant_id AND anchor.id=$3
			WHERE a.tenant_id=$1
			  AND ($2='' OR strpos(lower(concat_ws(' ',a.action,replace(a.action,'_',' '),a.object_type,
			           a.object_id,a.object_name,a.actor,a.details)),lower($2))>0)
			  AND ($3::int IS NULL OR (anchor.id IS NOT NULL AND (
			       (a.created_at,a.id)<(anchor.created_at,anchor.id)
			       OR (a.created_at IS NULL AND (anchor.created_at IS NOT NULL OR a.id<anchor.id))
			  )))
			ORDER BY a.created_at DESC NULLS LAST,a.id DESC LIMIT $4
		`, tid, query, before, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Row
			if err := rows.Scan(&r.ID, &r.Action, &r.ObjectType, &r.ObjectID, &r.ObjectName, &r.Actor, &r.Details, &r.CreatedAt); err != nil {
				return err
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load report audit history"})
		return
	}
	if len(result) > limit {
		result = result[:limit]
		c.Header("X-Next-Audit-ID", strconv.Itoa(result[limit-1].ID))
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, result)
}

// ── AI ───────────────────────────────────────────────────────────────────────

func PostRPEAI(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Action  string `json:"action"`
		Context string `json:"context"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	// ── Gather real cross-cutting security data for this tenant ─────────────
	var ctx strings.Builder
	var totalAlerts, critAlerts, highAlerts int
	var openIncidents, closedIncidents int
	var openVulns, criticalVulns int

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=$1 AND created_at>=NOW()-INTERVAL '30 days'`, tid).Scan(&totalAlerts)                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=$1 AND created_at>=NOW()-INTERVAL '30 days' AND severity='critical'`, tid).Scan(&critAlerts) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=$1 AND created_at>=NOW()-INTERVAL '30 days' AND severity='high'`, tid).Scan(&highAlerts)     // #nosec G104 -- error is intentionally ignored at this call site
		fmt.Fprintf(&ctx, "Alerts (last 30 days): %d total, %d critical, %d high\n", totalAlerts, critAlerts, highAlerts)

		tx.QueryRow(`SELECT COUNT(*) FROM incidents WHERE tenant_id=$1 AND status='open'`, tid).Scan(&openIncidents)                                              // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM incidents WHERE tenant_id=$1 AND status='closed' AND updated_at>=NOW()-INTERVAL '30 days'`, tid).Scan(&closedIncidents) // #nosec G104 -- error is intentionally ignored at this call site
		fmt.Fprintf(&ctx, "Incidents: %d open, %d closed in last 30 days\n", openIncidents, closedIncidents)

		tx.QueryRow(`SELECT COUNT(*) FROM vulnerabilities WHERE tenant_id=$1 AND patch_status IN ('open','in_progress')`, tid).Scan(&openVulns)                             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM vulnerabilities WHERE tenant_id=$1 AND patch_status IN ('open','in_progress') AND severity='critical'`, tid).Scan(&criticalVulns) // #nosec G104 -- error is intentionally ignored at this call site
		fmt.Fprintf(&ctx, "Vulnerabilities: %d open (%d critical)\n", openVulns, criticalVulns)

		// #nosec G104 -- error is intentionally ignored at this call site
		frows, _ := tx.Query(`SELECT name, overall_score, compliance_status FROM fce_frameworks
			WHERE tenant_id=$1 AND is_active=TRUE ORDER BY overall_score ASC LIMIT 6`, tid)
		if frows != nil {
			ctx.WriteString("Compliance frameworks:\n")
			for frows.Next() {
				var name, status string
				var score int
				frows.Scan(&name, &score, &status) // #nosec G104 -- error is intentionally ignored at this call site
				fmt.Fprintf(&ctx, "- %s: %d%% (%s)\n", name, score, status)
			}
			frows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		arows, _ := tx.Query(`SELECT rule_name, severity, COUNT(*) FROM alerts WHERE tenant_id=$1
			AND created_at>=NOW()-INTERVAL '7 days' GROUP BY rule_name, severity ORDER BY COUNT(*) DESC LIMIT 8`, tid)
		if arows != nil {
			ctx.WriteString("Top alert rules (last 7 days):\n")
			for arows.Next() {
				var rule, sev string
				var cnt int
				arows.Scan(&rule, &sev, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
				fmt.Fprintf(&ctx, "- %s (%s): %d occurrences\n", rule, sev, cnt)
			}
			arows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}
		return nil
	})

	if body.Context != "" {
		fmt.Fprintf(&ctx, "\nAdditional context: %s\n", body.Context)
	}
	reportctx := ctx.String()

	var task string
	switch body.Action {
	case "generate_report":
		task = "Recommend what security report to generate right now, based on what the data shows is most notable, and what sections it should cover."
	case "summarize_findings":
		task = "Write a concise security posture summary covering alerts, incidents, vulnerabilities, and compliance."
	case "highlight_risks":
		task = "List the risks requiring executive attention, ranked by severity, based on the data."
	case "explain_trends":
		task = "Explain what the alert/incident/vulnerability data suggests about trends and notable patterns. If there isn't enough data for a trend, say so."
	case "recommend_actions":
		task = "Write prioritized recommended actions based on the current data."
	case "executive_summary":
		task = "Write an executive security briefing: overall posture, key metrics, top business risks, and recommended board actions."
	default:
		c.JSON(400, gin.H{"error": "unknown action"})
		return
	}

	prompt := fmt.Sprintf(`You are a SOC reporting analyst reviewing this organization's real security data.

%s

Task: %s

Base your answer strictly on the data above — do not invent specific CVE numbers, IP addresses, or asset names not present in the data. If a metric is zero, treat that as a genuinely quiet period rather than fabricating an issue. Respond in plain text (no markdown headers), suitable for direct display to the user.`, reportctx, task)

	if resp, err := callTenantLLM(tid, prompt); err == nil && strings.TrimSpace(resp) != "" {
		c.JSON(http.StatusOK, gin.H{"response": strings.TrimSpace(resp), "action": body.Action})
		return
	}
	fallback := fmt.Sprintf(
		"Compliance & Reporting Telemetry Summary (%s)\n\n%s\nRecommended Next Steps:\n- Export PDF/CSV summaries from Report Library or schedule recurring deliveries under Scheduled.\n- Configure an LLM provider in Settings → AI → Models for narrative report commentary.",
		strings.ReplaceAll(body.Action, "_", " "),
		strings.TrimSpace(reportctx),
	)
	c.JSON(http.StatusOK, gin.H{"response": fallback, "action": body.Action})
}
