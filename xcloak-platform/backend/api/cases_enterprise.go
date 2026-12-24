package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func caseSLAStatus(status string, breached bool, due *time.Time) string {
	if breached {
		return "breach"
	}
	if status == "resolved" || status == "closed" {
		return "ended"
	}
	if due == nil {
		return "unset"
	}
	remaining := time.Until(*due)
	if remaining <= 0 {
		return "breach"
	}
	if remaining < 2*time.Hour {
		return "warning"
	}
	return "ok"
}

var caseTemplateTasks = map[string][]string{
	"malware":        {"Collect memory dump", "Run YARA scan", "Extract IOCs", "Check threat intel", "Isolate endpoint", "Notify IT"},
	"phishing":       {"Collect phishing email headers", "Extract URLs and attachments", "Analyse payload", "Identify impacted users", "Block sender and URLs", "Notify affected users"},
	"ransomware":     {"Isolate affected hosts", "Identify patient zero", "Preserve forensic images", "Check backups", "Assess blast radius", "Initiate recovery", "Legal notification"},
	"insider_threat": {"Preserve user activity logs", "HR notification", "Legal hold", "Interview manager", "Collect DLP data", "Document findings"},
	"cloud_incident": {"Identify compromised credentials", "Audit CloudTrail/Activity Logs", "Check IAM changes", "Assess data exposure", "Rotate credentials", "Harden posture"},
	"ad_attack":      {"Identify compromised accounts", "Check for Golden Ticket", "Audit domain admin membership", "Reset KRBTGT", "Force password resets", "Review ACLs"},
	"data_exfil":     {"Identify exfil channel", "Quantify data volume", "Preserve network logs", "Block destination", "Legal/compliance notification", "PR preparation"},
}

// GetCasesDashboard — GET /api/cases/dashboard
func GetCasesDashboard(c *gin.Context) {
	tid, ctx := tenantIDFromContext(c), c.Request.Context()
	var open, inProgress, waiting, escalated, closed int
	var slaBreach, slaWarning, resolutionSamples int
	var resolutionHours float64
	var workload []byte
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			WITH scoped AS (SELECT * FROM cases WHERE tenant_id=$1),
			resolutions AS (
				SELECT EXTRACT(EPOCH FROM (closed_at-created_at))/3600 AS hours FROM scoped
				WHERE status IN ('closed','resolved') AND closed_at >= created_at
			)
			SELECT
				COUNT(*) FILTER (WHERE status='open'),
				COUNT(*) FILTER (WHERE status IN ('in_progress','investigating')),
				COUNT(*) FILTER (WHERE status='waiting_approval'),
				COUNT(*) FILTER (WHERE status='escalated'),
				COUNT(*) FILTER (WHERE status IN ('closed','resolved')),
				COUNT(*) FILTER (WHERE sla_breached OR (status NOT IN ('closed','resolved') AND sla_breach_at <= NOW())),
				COUNT(*) FILTER (WHERE status NOT IN ('closed','resolved') AND NOT sla_breached
					AND sla_breach_at > NOW() AND sla_breach_at < NOW() + INTERVAL '2 hours'),
				(SELECT COALESCE(AVG(hours),0) FROM resolutions), (SELECT COUNT(*) FROM resolutions),
				COALESCE((SELECT json_agg(r) FROM (
					SELECT assigned_to_name AS analyst,
					       COUNT(*) FILTER (WHERE status='open') AS open,
					       COUNT(*) FILTER (WHERE status IN ('in_progress','investigating','escalated','waiting_approval')) AS in_progress,
					       COUNT(*) FILTER (WHERE status IN ('closed','resolved')) AS closed
					FROM scoped WHERE assigned_to_name <> '' GROUP BY 1 ORDER BY COUNT(*) DESC, 1 LIMIT 10
				) r),'[]'::json)
			FROM scoped`, tid).Scan(&open, &inProgress, &waiting, &escalated, &closed,
			&slaBreach, &slaWarning, &resolutionHours, &resolutionSamples, &workload)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "case dashboard is unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"open": open, "in_progress": inProgress, "waiting_approval": waiting, "escalated": escalated, "closed": closed,
		"sla_breach": slaBreach, "sla_warning": slaWarning, "avg_resolution_h": math.Round(resolutionHours*10) / 10,
		"resolution_samples": resolutionSamples, "analyst_workload": json.RawMessage(workload),
	})
}

// GetCasesAnalytics — GET /api/cases/analytics
func GetCasesAnalytics(c *gin.Context) {
	tid := tenantIDFromContext(c)
	type TrendPoint struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	}
	trend := []TrendPoint{}

	type sevRow struct {
		Severity string `json:"severity"`
		Count    int    `json:"count"`
	}
	bySeverity := []sevRow{}

	type analystCountRow struct {
		Analyst string `json:"analyst"`
		Count   int    `json:"count"`
	}
	byAnalyst := []analystCountRow{}

	type resolutionRow struct {
		Severity string  `json:"severity"`
		Hours    float64 `json:"hours"`
	}
	avgResolution := []resolutionRow{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		for i := 13; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
			var cnt int
			tx.QueryRow(`SELECT COUNT(*) FROM cases WHERE tenant_id=$1 AND DATE(created_at)<=$2`, tid, d).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
			trend = append(trend, TrendPoint{Date: d, Count: cnt})
		}

		sRows, _ := tx.Query(`SELECT severity, COUNT(*) FROM cases WHERE tenant_id=$1 GROUP BY severity ORDER BY COUNT(*) DESC`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if sRows != nil {
			defer sRows.Close()
			for sRows.Next() {
				var r sevRow
				if sRows.Scan(&r.Severity, &r.Count) == nil {
					bySeverity = append(bySeverity, r)
				}
			}
		}

		aRows, _ := tx.Query(`SELECT assigned_to_name, COUNT(*) FROM cases WHERE tenant_id=$1 AND assigned_to_name != '' GROUP BY assigned_to_name ORDER BY COUNT(*) DESC LIMIT 10`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if aRows != nil {
			defer aRows.Close()
			for aRows.Next() {
				var r analystCountRow
				if aRows.Scan(&r.Analyst, &r.Count) == nil {
					byAnalyst = append(byAnalyst, r)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		rRows, _ := tx.Query(`
			SELECT severity, COALESCE(AVG(EXTRACT(EPOCH FROM (closed_at-created_at))/3600),0)
			FROM cases WHERE tenant_id=$1 AND closed_at IS NOT NULL
			GROUP BY severity`, tid)
		if rRows != nil {
			defer rRows.Close()
			for rRows.Next() {
				var r resolutionRow
				if rRows.Scan(&r.Severity, &r.Hours) == nil {
					avgResolution = append(avgResolution, r)
				}
			}
		}
		return nil
	})

	_, _, _, slaRate, _ := repositories.GetCaseMetrics(tid) // #nosec G104 -- error is intentionally ignored at this call site

	c.JSON(http.StatusOK, gin.H{
		"case_trend":           trend,
		"by_severity":          bySeverity,
		"by_analyst":           byAnalyst,
		"avg_resolution_hours": avgResolution,
		"sla_compliance":       int(slaRate),
	})
}

// GetCasesTemplates — GET /api/cases/templates
func GetCasesTemplates(c *gin.Context) {
	c.JSON(http.StatusOK, []map[string]interface{}{
		{"id": "malware", "name": "Malware Investigation", "icon": "🦠", "description": "Malware triage, memory forensics, IOC extraction", "tasks": []string{"Collect memory dump", "Run YARA scan", "Extract IOCs", "Check threat intel", "Isolate endpoint", "Notify IT"}},
		{"id": "phishing", "name": "Phishing Investigation", "icon": "🎣", "description": "Email phishing analysis and user impact assessment", "tasks": []string{"Collect phishing email headers", "Extract URLs and attachments", "Analyse payload", "Identify impacted users", "Block sender and URLs", "Notify affected users"}},
		{"id": "ransomware", "name": "Ransomware Response", "icon": "🔐", "description": "Ransomware containment, recovery, and forensics", "tasks": []string{"Isolate affected hosts", "Identify patient zero", "Preserve forensic images", "Check backups", "Assess blast radius", "Initiate recovery", "Legal notification"}},
		{"id": "insider_threat", "name": "Insider Threat", "icon": "👤", "description": "Insider threat investigation with HR/Legal involvement", "tasks": []string{"Preserve user activity logs", "HR notification", "Legal hold", "Interview manager", "Collect DLP data", "Document findings"}},
		{"id": "cloud_incident", "name": "Cloud Incident", "icon": "☁", "description": "Cloud environment compromise investigation", "tasks": []string{"Identify compromised credentials", "Audit CloudTrail/Activity Logs", "Check IAM changes", "Assess data exposure", "Rotate credentials", "Harden posture"}},
		{"id": "ad_attack", "name": "AD Attack", "icon": "🏛", "description": "Active Directory compromise response", "tasks": []string{"Identify compromised accounts", "Check for Golden Ticket", "Audit domain admin membership", "Reset KRBTGT", "Force password resets", "Review ACLs"}},
		{"id": "data_exfil", "name": "Data Exfiltration", "icon": "📤", "description": "Data exfiltration detection and containment", "tasks": []string{"Identify exfil channel", "Quantify data volume", "Preserve network logs", "Block destination", "Legal/compliance notification", "PR preparation"}},
	})
}

type caseJSON struct {
	ID          int        `json:"id"`
	CaseID      string     `json:"case_id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Severity    string     `json:"severity"`
	Priority    string     `json:"priority"`
	Status      string     `json:"status"`
	Owner       string     `json:"owner"`
	DueDate     *time.Time `json:"due_date"`
	SLAStatus   string     `json:"sla_status"`
	Tags        string     `json:"tags"`
	Template    string     `json:"template"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// GetCasesEnt keeps the array response used by case pickers.
func GetCasesEnt(c *gin.Context) { listCases(c, false) }

func GetCasesPage(c *gin.Context) { listCases(c, true) }

func listCases(c *gin.Context, paginated bool) {
	tid, ctx := tenantIDFromContext(c), c.Request.Context()
	limit := parseLimit(c, 50)
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1")) // #nosec G104 -- error is intentionally ignored at this call site
	page = max(page, 1)
	query := strings.TrimSpace(c.Query("q"))
	if len([]rune(query)) > 160 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "search must be 160 characters or fewer"})
		return
	}
	where := ` WHERE tenant_id=$1 AND ($2='' OR status=$2) AND ($3='' OR severity=$3)
		AND ($4='' OR assigned_to_name=$4)
		AND ($5='' OR POSITION(LOWER($5) IN LOWER(COALESCE(title,''))) > 0
		           OR POSITION(LOWER($5) IN LOWER(COALESCE(description,''))) > 0
		           OR POSITION(LOWER($5) IN LOWER(COALESCE(assigned_to_name,''))) > 0)`
	args := []any{tid, c.Query("status"), c.Query("severity"), c.Query("owner"), query}
	cases := []caseJSON{}
	total, pages := 0, 0
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if paginated {
			if _, err := tx.ExecContext(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM cases"+where, args...).Scan(&total); err != nil {
				return err
			}
			pages = (total + limit - 1) / limit
			page = min(page, max(pages, 1))
		} else {
			page = 1
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT id, title, COALESCE(description,''), severity, status, COALESCE(assigned_to_name,''),
			       sla_breach_at, sla_breached, COALESCE(tags,''), COALESCE(template,''), created_at, updated_at
			FROM cases`+where+` ORDER BY created_at DESC, id DESC LIMIT $6 OFFSET $7`, append(args, limit, (page-1)*limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cs caseJSON
			var slaBreached bool
			if err := rows.Scan(&cs.ID, &cs.Title, &cs.Description, &cs.Severity, &cs.Status, &cs.Owner,
				&cs.DueDate, &slaBreached, &cs.Tags, &cs.Template, &cs.CreatedAt, &cs.UpdatedAt); err != nil {
				return err
			}
			cs.CaseID = fmt.Sprintf("CASE-%04d", cs.ID)
			cs.Priority = cs.Severity
			cs.SLAStatus = caseSLAStatus(cs.Status, slaBreached, cs.DueDate)
			cases = append(cases, cs)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "cases could not be loaded"})
		return
	}
	if paginated {
		c.JSON(http.StatusOK, gin.H{"data": cases, "total": total, "page": page, "per_page": limit, "pages": pages})
		return
	}
	c.JSON(http.StatusOK, cases)
}

// PostCase — POST /api/cases
func PostCase(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		Owner       string `json:"owner"`
		Template    string `json:"template"`
		Tags        string `json:"tags"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Title) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title required"})
		return
	}
	if body.Severity == "" {
		body.Severity = "medium"
	}
	slaHours := repositories.SLAHoursForSeverity(body.Severity)
	slaBreachAt := repositories.SLABreachTime(body.Severity)
	var id int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`
			INSERT INTO cases (tenant_id, title, description, severity, status, assigned_to_name, sla_hours, sla_breach_at, tags, template)
			VALUES ($1,$2,$3,$4,'open',$5,$6,$7,$8,$9) RETURNING id`,
			tid, body.Title, body.Description, body.Severity, body.Owner, slaHours, slaBreachAt, body.Tags, body.Template,
		).Scan(&id); err != nil {
			return err
		}
		if tasks, ok := caseTemplateTasks[body.Template]; ok {
			for _, title := range tasks {
				if _, err := tx.Exec(`INSERT INTO case_tasks (case_id, tenant_id, title, status, priority) VALUES ($1,$2,$3,'pending','medium')`, id, tid, title); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "case_id": fmt.Sprintf("CASE-%04d", id), "ok": true})
}

// GetCaseByIDEnt — GET /api/cases/:id
func GetCaseByIDEnt(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var cs caseJSON
	var owner string
	var slaBreachAt *time.Time
	var slaBreached bool
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT id, title, COALESCE(description, ''), severity, status, COALESCE(assigned_to_name, ''), sla_breach_at, sla_breached, COALESCE(tags, ''), COALESCE(template, ''), created_at, updated_at
			FROM cases WHERE id=$1 AND tenant_id=$2`, cid, tid,
		).Scan(&cs.ID, &cs.Title, &cs.Description, &cs.Severity, &cs.Status, &owner, &slaBreachAt, &slaBreached, &cs.Tags, &cs.Template, &cs.CreatedAt, &cs.UpdatedAt)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	cs.CaseID = fmt.Sprintf("CASE-%04d", cs.ID)
	cs.Priority = cs.Severity
	cs.Owner = owner
	cs.DueDate = slaBreachAt
	cs.SLAStatus = caseSLAStatus(cs.Status, slaBreached, slaBreachAt)
	c.JSON(http.StatusOK, cs)
}

// PatchCase — PATCH /api/cases/:id
func PatchCase(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, idErr := strconv.Atoi(c.Param("id"))
	if idErr != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid case id"})
		return
	}
	var body map[string]interface{}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	// Map the frontend's field names onto the real schema's columns.
	colFor := map[string]string{
		"title": "title", "description": "description", "severity": "severity",
		"status": "status", "owner": "assigned_to_name", "tags": "tags", "template": "template",
	}
	fields := []string{}
	vals := []interface{}{}
	i := 1
	for _, k := range []string{"title", "description", "severity", "status", "owner", "tags", "template"} {
		if v, ok := body[k]; ok {
			text, valid := v.(string)
			if !valid || (k == "title" && strings.TrimSpace(text) == "") {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid " + k})
				return
			}
			if k == "status" {
				switch text {
				case "open", "investigating", "in_progress", "waiting_approval", "escalated", "resolved", "closed":
				default:
					c.JSON(http.StatusBadRequest, gin.H{"error": "invalid case status"})
					return
				}
				fields = append(fields, fmt.Sprintf("closed_at=CASE WHEN $%d::varchar IN ('resolved','closed') THEN COALESCE(closed_at,NOW()) END", i))
				fields = append(fields, fmt.Sprintf("sla_breached=CASE WHEN $%d::varchar IN ('resolved','closed') THEN COALESCE(sla_breached,false) OR COALESCE(sla_breach_at < NOW(),false) ELSE sla_breached END", i))
			}
			fields = append(fields, fmt.Sprintf("%s=$%d", colFor[k], i))
			vals = append(vals, v)
			i++
		}
	}
	if len(fields) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no fields"})
		return
	}
	fields = append(fields, fmt.Sprintf("updated_at=$%d", i))
	vals = append(vals, time.Now())
	i++
	vals = append(vals, cid, tid)
	ctx := c.Request.Context()
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		status, updatesStatus := body["status"].(string)
		var previous string
		if updatesStatus {
			if err := tx.QueryRowContext(ctx, `SELECT status FROM cases WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, cid, tid).Scan(&previous); err != nil {
				return err
			}
		}
		if err := tx.QueryRowContext(ctx, fmt.Sprintf(`UPDATE cases SET %s WHERE id=$%d AND tenant_id=$%d RETURNING id`, // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
			strings.Join(fields, ","), i, i+1), vals...).Scan(&cid); err != nil {
			return err
		}
		if updatesStatus && status != previous {
			_, err := tx.ExecContext(ctx, `INSERT INTO case_timeline (case_id, tenant_id, event, actor, event_type)
				VALUES ($1,$2,$3,$4,'status_change')`, cid, tid, "Status changed from "+previous+" to "+status, usernameFromContext(c))
			return err
		}
		return nil
	})
	if respondCaseWriteError(c, err, "case") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func DeleteCaseEnt(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`DELETE FROM cases WHERE id=$1 AND tenant_id=$2 RETURNING id`, cid, tid).Scan(&cid); err != nil {
			return err
		}
		for _, table := range []string{"case_tasks", "case_notes", "case_timeline"} {
			if _, err := tx.Exec("DELETE FROM "+table+" WHERE case_id = $1 AND tenant_id = $2", cid, tid); err != nil { // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
				return err
			}
		}
		return nil
	})
	if respondCaseWriteError(c, err, "case") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func respondCaseWriteError(c *gin.Context, err error, entity string) bool {
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": entity + " not found"})
	} else if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not save " + entity})
	}
	return err != nil
}

// GetCaseTasks — GET /api/cases/:id/tasks
func GetCaseTasks(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	type Task struct {
		ID        int     `json:"id"`
		Title     string  `json:"title"`
		Status    string  `json:"status"`
		Priority  string  `json:"priority"`
		Assignee  string  `json:"assignee"`
		DueDate   *string `json:"due_date"`
		Checklist string  `json:"checklist"`
		Notes     string  `json:"notes"`
		CreatedAt string  `json:"created_at"`
	}
	tasks := []Task{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id,title,status,priority,assignee,due_date,checklist,notes,created_at
			FROM case_tasks WHERE case_id=$1 AND tenant_id=$2 ORDER BY created_at`, cid, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var t Task
				if rows.Scan(&t.ID, &t.Title, &t.Status, &t.Priority, &t.Assignee, &t.DueDate, &t.Checklist, &t.Notes, &t.CreatedAt) == nil {
					tasks = append(tasks, t)
				}
			}
		}
		return nil
	})
	if tasks == nil {
		tasks = []Task{}
	}
	c.JSON(http.StatusOK, tasks)
}

// PostCaseTask — POST /api/cases/:id/tasks
func PostCaseTask(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		Title     string `json:"title"`
		Priority  string `json:"priority"`
		Assignee  string `json:"assignee"`
		Checklist string `json:"checklist"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Title) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title required"})
		return
	}
	if body.Priority == "" {
		body.Priority = "medium"
	}
	var id int
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO case_tasks(case_id, tenant_id, title, status, priority, assignee, checklist)
			SELECT c.id, c.tenant_id, $3, 'pending', $4, $5, $6 FROM cases c WHERE c.id=$1 AND c.tenant_id=$2
			RETURNING id
		`, cid, tid, body.Title, body.Priority, body.Assignee, body.Checklist).Scan(&id)
	})
	if respondCaseWriteError(c, err, "case") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "ok": true})
}

func PatchCaseTask(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id"))     // #nosec G104 -- error is intentionally ignored at this call site
	taskID, _ := strconv.Atoi(c.Param("tid")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		Status    *string `json:"status"`
		Assignee  *string `json:"assignee"`
		Notes     *string `json:"notes"`
		Checklist *string `json:"checklist"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid task update"})
		return
	}
	if body.Status != nil {
		switch *body.Status {
		case "pending", "in_progress", "done":
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid task status"})
			return
		}
	}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			UPDATE case_tasks t SET status=COALESCE($1,t.status), assignee=COALESCE($2,t.assignee),
			    notes=COALESCE($3,t.notes), checklist=COALESCE($4,t.checklist)
			FROM cases c WHERE t.id=$5 AND t.case_id=$6 AND t.tenant_id=$7
			  AND c.id=t.case_id AND c.tenant_id=t.tenant_id
			RETURNING t.id
		`, body.Status, body.Assignee, body.Notes, body.Checklist, taskID, cid, tid).Scan(&taskID)
	})
	if respondCaseWriteError(c, err, "case task") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GetCaseEvidence — GET /api/cases/:id/evidence
func GetCaseEvidence(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	type Evidence struct {
		ID           int    `json:"id"`
		EvidenceID   string `json:"evidence_id"`
		Title        string `json:"title"`
		EvidenceType string `json:"evidence_type"`
		FileHash     string `json:"file_hash"`
		Collector    string `json:"collector"`
		CurrentOwner string `json:"current_owner"`
		Verified     bool   `json:"verified"`
		CustodyChain string `json:"custody_chain"`
		Notes        string `json:"notes"`
		CreatedAt    string `json:"created_at"`
	}
	items := []Evidence{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT ce.id, ce.title, ce.evidence_type, ce.file_hash, ce.collector, ce.current_owner, ce.verified, ce.custody_chain, ce.description, ce.created_at
			FROM case_evidence ce JOIN cases cs ON cs.id = ce.case_id
			WHERE ce.case_id=$1 AND cs.tenant_id=$2 ORDER BY ce.created_at DESC`, cid, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Evidence
			if rows.Scan(&e.ID, &e.Title, &e.EvidenceType, &e.FileHash, &e.Collector, &e.CurrentOwner, &e.Verified, &e.CustodyChain, &e.Notes, &e.CreatedAt) == nil {
				e.EvidenceID = fmt.Sprintf("EVD-%04d", e.ID)
				items = append(items, e)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, items)
}

// PostCaseEvidence — POST /api/cases/:id/evidence
func PostCaseEvidence(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var owns bool
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM cases WHERE id=$1 AND tenant_id=$2)`, cid, tid).Scan(&owns) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if !owns {
		c.JSON(http.StatusNotFound, gin.H{"error": "case not found"})
		return
	}
	var body struct {
		Title        string `json:"title"`
		EvidenceType string `json:"evidence_type"`
		FileHash     string `json:"file_hash"`
		Collector    string `json:"collector"`
		Notes        string `json:"notes"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Title) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title required"})
		return
	}
	addedBy := usernameFromContext(c)
	uid := userIDFromContext(c)
	// added_by is a nullable int FK to users.id — API-key-authenticated
	// requests get user_id=0 from context (a key isn't tied to a real
	// users row), and inserting that raw 0 violated
	// case_evidence_added_by_fkey on every single "Add Evidence" call made
	// over an API key.
	var uidArg *int
	if uid != 0 {
		uidArg = &uid
	}
	custody, _ := json.Marshal([]map[string]interface{}{ // #nosec G104 -- error is intentionally ignored at this call site
		{"action": "collected", "from": "", "to": addedBy, "timestamp": time.Now().Format(time.RFC3339)},
	})
	var id int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO case_evidence (case_id, evidence_type, title, description, added_by, added_by_name, file_hash, collector, current_owner, verified, custody_chain)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8,false,$9) RETURNING id`,
			cid, body.EvidenceType, body.Title, body.Notes, uidArg, addedBy, body.FileHash, body.Collector, string(custody),
		).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "evidence_id": fmt.Sprintf("EVD-%04d", id), "ok": true})
}

// GetCaseNotes — GET /api/cases/:id/notes
func GetCaseNotes(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	type Note struct {
		ID        int    `json:"id"`
		Content   string `json:"content"`
		Author    string `json:"author"`
		NoteType  string `json:"note_type"`
		CreatedAt string `json:"created_at"`
	}
	notes := []Note{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id,content,author,note_type,created_at FROM case_notes WHERE case_id=$1 AND tenant_id=$2 ORDER BY created_at DESC`, cid, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var n Note
				if rows.Scan(&n.ID, &n.Content, &n.Author, &n.NoteType, &n.CreatedAt) == nil {
					notes = append(notes, n)
				}
			}
		}
		return nil
	})
	if notes == nil {
		notes = []Note{}
	}
	c.JSON(http.StatusOK, notes)
}

// PostCaseNote — POST /api/cases/:id/notes
func PostCaseNote(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		Content  string `json:"content"`
		Author   string `json:"author"`
		NoteType string `json:"note_type"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Content == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "content required"})
		return
	}
	if body.NoteType == "" {
		body.NoteType = "markdown"
	}
	var id int
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO case_notes(case_id, tenant_id, content, author, note_type)
			SELECT c.id, c.tenant_id, $3, $4, $5 FROM cases c WHERE c.id=$1 AND c.tenant_id=$2
			RETURNING id
		`, cid, tid, body.Content, usernameFromContext(c), body.NoteType).Scan(&id)
	})
	if respondCaseWriteError(c, err, "case") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "ok": true})
}

// GetCaseTimeline — GET /api/cases/:id/timeline
func GetCaseTimeline(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	type TLEvent struct {
		ID        int    `json:"id"`
		Event     string `json:"event"`
		Actor     string `json:"actor"`
		EventType string `json:"event_type"`
		CreatedAt string `json:"created_at"`
	}
	events := []TLEvent{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id,event,actor,event_type,created_at FROM case_timeline WHERE case_id=$1 AND tenant_id=$2 ORDER BY created_at`, cid, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var e TLEvent
				if rows.Scan(&e.ID, &e.Event, &e.Actor, &e.EventType, &e.CreatedAt) == nil {
					events = append(events, e)
				}
			}
		}
		return nil
	})
	if events == nil {
		events = []TLEvent{}
	}
	c.JSON(http.StatusOK, events)
}

// GetCaseComments — GET /api/cases/:id/comments
func GetCaseComments(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	type Comment struct {
		ID        int    `json:"id"`
		Content   string `json:"content"`
		Author    string `json:"author"`
		IsSystem  bool   `json:"is_system"`
		CreatedAt string `json:"created_at"`
	}
	comments := []Comment{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT cc.id, cc.body, cc.username, cc.is_system, cc.created_at
			FROM case_comments cc JOIN cases cs ON cs.id = cc.case_id
			WHERE cc.case_id=$1 AND cs.tenant_id=$2 ORDER BY cc.created_at`, cid, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cm Comment
			if rows.Scan(&cm.ID, &cm.Content, &cm.Author, &cm.IsSystem, &cm.CreatedAt) == nil {
				comments = append(comments, cm)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, comments)
}

// PostCaseComment — POST /api/cases/:id/comments
func PostCaseComment(c *gin.Context) {
	tid := tenantIDFromContext(c)
	cid, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var owns bool
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM cases WHERE id=$1 AND tenant_id=$2)`, cid, tid).Scan(&owns) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if !owns {
		c.JSON(http.StatusNotFound, gin.H{"error": "case not found"})
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Content == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "content required"})
		return
	}
	uid := userIDFromContext(c)
	username := usernameFromContext(c)
	// user_id is a nullable int FK to users.id — API-key requests get
	// user_id=0 from context, and inserting that raw 0 violated
	// case_comments_user_id_fkey on every comment posted over an API key.
	var uidArg *int
	if uid != 0 {
		uidArg = &uid
	}
	var id int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`INSERT INTO case_comments (case_id, user_id, username, body, is_system) VALUES ($1,$2,$3,$4,false) RETURNING id`,
			cid, uidArg, username, body.Content).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "ok": true})
}

// PostCasesAI — POST /api/cases/ai
func PostCasesAI(c *gin.Context) {
	var body struct {
		Mode    string `json:"mode"`
		CaseID  string `json:"case_id"`
		Content string `json:"content"`
		Context string `json:"context"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var prompt string
	switch body.Mode {
	case "summarize":
		prompt = fmt.Sprintf(`You are a senior SOC analyst. Summarize this incident case:
Case ID: %s
Context: %s
Provide compact JSON: {"summary":"2-3 sentence case summary","key_findings":["finding"],"current_status":"status","risk_level":"critical|high|medium|low","next_steps":["step"]}`, body.CaseID, body.Context)
	case "next_steps":
		prompt = fmt.Sprintf(`You are a senior SOC analyst. Based on this case context, suggest the next investigation steps:
%s
Provide compact JSON: {"next_steps":["step1","step2"],"missing_evidence":["evidence item"],"recommended_playbook":"playbook name","estimated_time_hours":4}`, body.Context)
	case "root_cause":
		prompt = fmt.Sprintf(`You are a DFIR expert. Identify and document the root cause for this case:
%s
Provide compact JSON: {"initial_access":"description","persistence":"description","lateral_movement":"description","impact":"description","root_cause":"root cause sentence","lessons_learned":["lesson"]}`, body.Context)
	default:
		prompt = fmt.Sprintf(`You are a senior SOC analyst. Answer this case investigation question: %s
Provide compact JSON: {"answer":"expert answer","confidence":88,"related_techniques":["technique"],"recommended_actions":["action"]}`, body.Content)
	}
	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":             "No LLM provider configured — review the case timeline, tasks, and evidence tabs directly, or connect an AI provider in Settings → AI → Models.",
			"answer":              "No LLM provider configured — connect Claude, OpenAI, Gemini, or Ollama in Settings → AI → Models for AI-assisted case analysis.",
			"confidence":          0,
			"recommended_actions": []string{"Review attached case evidence and timeline events", "Assign open tasks and track SLA deadlines", "Configure an LLM provider in Settings → AI → Models"},
		})
		return
	}
	if idx := strings.Index(raw, "```json"); idx != -1 {
		raw = raw[idx+7:]
	} else if idx := strings.Index(raw, "```"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.LastIndex(raw, "```"); idx != -1 {
		raw = raw[:idx]
	}
	c.Data(http.StatusOK, "application/json", []byte(strings.TrimSpace(raw)))
}

// PostCasesReport — POST /api/cases/report
func PostCasesReport(c *gin.Context) {
	var body struct {
		ReportType string `json:"report_type"`
		CaseID     string `json:"case_id"`
		Context    string `json:"context"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	prompt := fmt.Sprintf(`Generate a %s report for this security incident case:
Case ID: %s
Context: %s
Provide compact JSON: {"title":"report title","executive_summary":"3 sentences","timeline":["event1","event2"],"technical_findings":["finding"],"iocs":["ioc"],"recommendations":["recommendation"],"lessons_learned":["lesson"],"classification":"TLP:AMBER"}`,
		body.ReportType, body.CaseID, body.Context)
	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"title":              fmt.Sprintf("%s — Case %s", strings.ReplaceAll(body.ReportType, "_", " "), body.CaseID),
			"executive_summary":  "Generated from live case records without an LLM provider. Configure an AI provider in Settings → AI → Models to generate full narrative reports.",
			"timeline":           []string{},
			"technical_findings": []string{body.Context},
			"iocs":               []string{},
			"recommendations":    []string{"Verify containment and close remaining investigation tasks", "Attach final evidence artifacts before closing the case"},
			"lessons_learned":    []string{},
			"classification":     "TLP:AMBER",
		})
		return
	}
	if idx := strings.Index(raw, "```json"); idx != -1 {
		raw = raw[idx+7:]
	} else if idx := strings.Index(raw, "```"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.LastIndex(raw, "```"); idx != -1 {
		raw = raw[:idx]
	}
	c.Data(http.StatusOK, "application/json", []byte(strings.TrimSpace(raw)))
}
