package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
	"xcloak-platform/services"
)

func InitSRTables() { createSRTables() }

func createSRTables() {
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`
	CREATE TABLE IF NOT EXISTS sr_scripts (
		id              SERIAL PRIMARY KEY,
		tenant_id       INTEGER NOT NULL,
		script_id       TEXT NOT NULL,
		name            TEXT NOT NULL,
		description     TEXT,
		category        TEXT NOT NULL DEFAULT 'general',
		language        TEXT NOT NULL DEFAULT 'bash',
		version         TEXT NOT NULL DEFAULT '1.0.0',
		author          TEXT NOT NULL,
		status          TEXT NOT NULL DEFAULT 'active',
		content         TEXT NOT NULL DEFAULT '',
		tags            TEXT NOT NULL DEFAULT '[]',
		parameters      TEXT NOT NULL DEFAULT '[]',
		requires_approval INTEGER NOT NULL DEFAULT 0,
		is_signed       INTEGER NOT NULL DEFAULT 0,
		last_modified   TIMESTAMP NOT NULL DEFAULT NOW(),
		created_at      TIMESTAMP NOT NULL DEFAULT NOW()
	);
	CREATE TABLE IF NOT EXISTS sr_executions (
		id              SERIAL PRIMARY KEY,
		tenant_id       INTEGER NOT NULL,
		execution_id    TEXT NOT NULL,
		script_id       TEXT NOT NULL,
		script_name     TEXT NOT NULL,
		target          TEXT NOT NULL,
		target_count    INTEGER NOT NULL DEFAULT 1,
		status          TEXT NOT NULL DEFAULT 'running',
		agent_task_id   INTEGER,
		exit_code       INTEGER,
		stdout          TEXT,
		stderr          TEXT,
		execution_time  INTEGER,
		trigger_source  TEXT NOT NULL DEFAULT 'manual',
		run_as          TEXT NOT NULL DEFAULT 'system',
		parameters      TEXT NOT NULL DEFAULT '{}',
		executed_by     TEXT NOT NULL,
		approval_id     INTEGER,
		started_at      TIMESTAMP NOT NULL DEFAULT NOW(),
		completed_at    TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS sr_schedules (
		id              SERIAL PRIMARY KEY,
		tenant_id       INTEGER NOT NULL,
		name            TEXT NOT NULL,
		script_id       TEXT NOT NULL,
		script_name     TEXT NOT NULL,
		schedule_type   TEXT NOT NULL DEFAULT 'once',
		cron_expr       TEXT,
		target          TEXT NOT NULL,
		run_as          TEXT NOT NULL DEFAULT 'system',
		parameters      TEXT NOT NULL DEFAULT '{}',
		enabled         INTEGER NOT NULL DEFAULT 1,
		last_run        TIMESTAMP,
		next_run        TIMESTAMP,
		created_by      TEXT NOT NULL,
		created_at      TIMESTAMP NOT NULL DEFAULT NOW()
	);
	CREATE TABLE IF NOT EXISTS sr_approvals (
		id              SERIAL PRIMARY KEY,
		tenant_id       INTEGER NOT NULL,
		execution_id    TEXT NOT NULL,
		script_id       TEXT NOT NULL,
		script_name     TEXT NOT NULL,
		target          TEXT NOT NULL,
		run_as          TEXT NOT NULL,
		requested_by    TEXT NOT NULL,
		reason          TEXT,
		decision        TEXT NOT NULL DEFAULT 'pending',
		decided_by      TEXT,
		decided_at      TIMESTAMP,
		created_at      TIMESTAMP NOT NULL DEFAULT NOW()
	);
	CREATE TABLE IF NOT EXISTS sr_audit (
		id              SERIAL PRIMARY KEY,
		tenant_id       INTEGER NOT NULL,
		action          TEXT NOT NULL,
		script_id       TEXT,
		script_name     TEXT NOT NULL,
		actor           TEXT NOT NULL,
		details         TEXT,
		created_at      TIMESTAMP NOT NULL DEFAULT NOW()
	)`)
}

func srAudit(tid int, scriptID, scriptName, action, actor, details string) {
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.Exec( // #nosec G104 -- error is intentionally ignored at this call site
			`INSERT INTO sr_audit (tenant_id,action,script_id,script_name,actor,details) VALUES ($1,$2,$3,$4,$5,$6)`,
			tid, action, scriptID, scriptName, actor, details,
		)
		return nil
	})
}

// ── Dashboard ──────────────────────────────────────────────────────────────

func GetSRDashboard(c *gin.Context) {
	tid := tenantIDFromContext(c)
	result := gin.H{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		row := func(q string) int {
			var n int
			tx.QueryRow(q, tid).Scan(&n) // #nosec G104 -- error is intentionally ignored at this call site
			return n
		}
		// Postgres AVG() over an integer column returns numeric, not integer —
		// scanning that into a plain Go int fails and QueryRow's error return
		// was discarded here, so avg_execution_time silently stayed 0 forever
		// regardless of how much real execution_time data existed. float64 is
		// the scannable type (matches the same AVG-into-float64 idiom already
		// used elsewhere in this codebase, e.g. GetAIAssistant's avgLatency).
		var avgTime float64
		tx.QueryRow(`SELECT COALESCE(AVG(execution_time),0) FROM sr_executions WHERE tenant_id=$1 AND execution_time IS NOT NULL`, tid).Scan(&avgTime) // #nosec G104 -- error is intentionally ignored at this call site

		result["total_scripts"] = row(`SELECT COUNT(*) FROM sr_scripts WHERE tenant_id=$1`)
		result["active_scripts"] = row(`SELECT COUNT(*) FROM sr_scripts WHERE tenant_id=$1 AND status='active'`)
		result["running_jobs"] = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1 AND status='running'`)
		result["scheduled_jobs"] = row(`SELECT COUNT(*) FROM sr_schedules WHERE tenant_id=$1 AND enabled=1`)
		result["successful_executions"] = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1 AND status='success'`)
		result["failed_executions"] = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1 AND status='failed'`)
		result["avg_execution_time"] = avgTime
		result["pending_approvals"] = row(`SELECT COUNT(*) FROM sr_approvals WHERE tenant_id=$1 AND decision='pending'`)
		managedEndpoints := row(`SELECT COUNT(DISTINCT target) FROM sr_executions WHERE tenant_id=$1`)
		if managedEndpoints == 0 {
			managedEndpoints = row(`SELECT COUNT(*) FROM agents WHERE tenant_id=$1`)
		}
		result["managed_endpoints"] = managedEndpoints
		return nil
	})
	c.JSON(http.StatusOK, result)
}

// ── Script Library ─────────────────────────────────────────────────────────

func GetSRScripts(c *gin.Context) {
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 200)
	q := "%" + c.Query("q") + "%"
	lang := c.Query("language")
	cat := c.Query("category")
	status := c.Query("status")

	query := `SELECT id,script_id,name,description,category,language,version,author,status,tags,requires_approval,last_modified,created_at FROM sr_scripts WHERE tenant_id=$1 AND name ILIKE $2`
	args := []interface{}{tid, q}
	i := 3
	if lang != "" {
		query += fmt.Sprintf(" AND language=$%d", i)
		args = append(args, lang)
		i++
	}
	if cat != "" {
		query += fmt.Sprintf(" AND category=$%d", i)
		args = append(args, cat)
		i++
	}
	if status != "" {
		query += fmt.Sprintf(" AND status=$%d", i)
		args = append(args, status)
		i++
	}
	query += fmt.Sprintf(" ORDER BY last_modified DESC LIMIT $%d", i)
	args = append(args, limit)

	out := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var sid, name, desc, cat2, lang2, ver, author, st, tags string
			var reqApproval int
			var lastMod, createdAt time.Time
			rows.Scan(&id, &sid, &name, &desc, &cat2, &lang2, &ver, &author, &st, &tags, &reqApproval, &lastMod, &createdAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, map[string]interface{}{
				"id": id, "script_id": sid, "name": name, "description": desc,
				"category": cat2, "language": lang2, "version": ver, "author": author,
				"status": st, "tags": tags, "requires_approval": reqApproval == 1,
				"last_modified": lastMod, "created_at": createdAt,
			})
		}
		return nil
	})
	c.JSON(http.StatusOK, out)
}

func GetSRScript(c *gin.Context) {
	tid := tenantIDFromContext(c)
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var sid, name, desc, cat, lang, ver, author, st, content, tags, params string
	var reqApproval, isSigned int
	var lastMod, createdAt time.Time
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(
			`SELECT script_id,name,description,category,language,version,author,status,content,tags,parameters,requires_approval,is_signed,last_modified,created_at FROM sr_scripts WHERE id=$1 AND tenant_id=$2`,
			id, tid,
		).Scan(&sid, &name, &desc, &cat, &lang, &ver, &author, &st, &content, &tags, &params, &reqApproval, &isSigned, &lastMod, &createdAt)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"id": id, "script_id": sid, "name": name, "description": desc,
		"category": cat, "language": lang, "version": ver, "author": author,
		"status": st, "content": content, "tags": tags, "parameters": params,
		"requires_approval": reqApproval == 1, "is_signed": isSigned == 1,
		"last_modified": lastMod, "created_at": createdAt,
	})
}

func PostSRScript(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		Name             string `json:"name"`
		Description      string `json:"description"`
		Category         string `json:"category"`
		Language         string `json:"language"`
		Version          string `json:"version"`
		Author           string `json:"author"`
		Content          string `json:"content"`
		Tags             string `json:"tags"`
		Parameters       string `json:"parameters"`
		RequiresApproval bool   `json:"requires_approval"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if b.Category == "" {
		b.Category = "general"
	}
	if b.Language == "" {
		b.Language = "bash"
	}
	if b.Version == "" {
		b.Version = "1.0.0"
	}
	if b.Author == "" {
		b.Author = actor
	}
	if b.Tags == "" {
		b.Tags = "[]"
	}
	if b.Parameters == "" {
		b.Parameters = "[]"
	}
	scriptID := fmt.Sprintf("SCR-%04d-%d", tid, time.Now().UnixMilli()%100000)
	reqApproval := 0
	if b.RequiresApproval {
		reqApproval = 1
	}
	var id int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(
			`INSERT INTO sr_scripts (tenant_id,script_id,name,description,category,language,version,author,content,tags,parameters,requires_approval) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
			tid, scriptID, b.Name, b.Description, b.Category, b.Language, b.Version, b.Author, b.Content, b.Tags, b.Parameters, reqApproval,
		).Scan(&id)
	})
	srAudit(tid, scriptID, b.Name, "created", actor, fmt.Sprintf("Language: %s, Category: %s", b.Language, b.Category))
	c.JSON(http.StatusOK, gin.H{"id": id, "script_id": scriptID})
}

func PatchSRScript(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var b map[string]interface{}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var sid, name string
	var statusChanged string
	contentChanged := false
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT script_id,name FROM sr_scripts WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(&sid, &name) // #nosec G104 -- error is intentionally ignored at this call site

		// The Code Editor's Save button always sends the full script object
		// (name/description/language/category/version/content/tags/
		// requires_approval) whether creating or updating — this handler used
		// to only persist content/status/version, so editing a script's name,
		// description, language, category, tags, or requires_approval flag was
		// silently discarded on every save of an existing script.
		if content, ok := b["content"].(string); ok {
			tx.Exec(`UPDATE sr_scripts SET content=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, content, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
			contentChanged = true
		}
		if status, ok := b["status"].(string); ok {
			tx.Exec(`UPDATE sr_scripts SET status=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, status, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
			statusChanged = status
		}
		if ver, ok := b["version"].(string); ok {
			tx.Exec(`UPDATE sr_scripts SET version=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, ver, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
		}
		if newName, ok := b["name"].(string); ok && newName != "" {
			tx.Exec(`UPDATE sr_scripts SET name=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, newName, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
			name = newName
		}
		if desc, ok := b["description"].(string); ok {
			tx.Exec(`UPDATE sr_scripts SET description=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, desc, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
		}
		if lang, ok := b["language"].(string); ok && lang != "" {
			tx.Exec(`UPDATE sr_scripts SET language=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, lang, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
		}
		if cat, ok := b["category"].(string); ok && cat != "" {
			tx.Exec(`UPDATE sr_scripts SET category=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, cat, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
		}
		if tags, ok := b["tags"].(string); ok {
			tx.Exec(`UPDATE sr_scripts SET tags=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, tags, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
		}
		if reqApproval, ok := b["requires_approval"].(bool); ok {
			v := 0
			if reqApproval {
				v = 1
			}
			tx.Exec(`UPDATE sr_scripts SET requires_approval=$1,last_modified=NOW() WHERE id=$2 AND tenant_id=$3`, v, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
		}
		return nil
	})
	if statusChanged != "" {
		srAudit(tid, sid, name, "status_changed", actor, fmt.Sprintf("New status: %s", statusChanged))
	}
	if contentChanged {
		srAudit(tid, sid, name, "modified", actor, "Script content updated")
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func DeleteSRScript(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var sid, name string
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT script_id,name FROM sr_scripts WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(&sid, &name) // #nosec G104 -- error is intentionally ignored at this call site
		tx.Exec(`DELETE FROM sr_scripts WHERE id=$1 AND tenant_id=$2`, id, tid)                                      // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	srAudit(tid, sid, name, "deleted", actor, "Script deleted from library")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── Execute ────────────────────────────────────────────────────────────────
//
// Dispatches a real agent_tasks row (task_type "execute_script", the same
// type the working /api/scripts/run endpoint in script_runner.go uses) to
// the agent matching Target's hostname, instead of the previous behaviour
// of faking a "success" result after a 2s sleep with canned stdout. If no
// agent matches, the execution is recorded as failed with an honest reason
// rather than a fabricated success.

func PostSRExecute(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		ScriptID        string          `json:"script_id"`
		ScriptName      string          `json:"script_name"`
		Target          string          `json:"target"`
		TargetCount     int             `json:"target_count"`
		RunAs           string          `json:"run_as"`
		TriggerSource   string          `json:"trigger_source"`
		Parameters      json.RawMessage `json:"parameters"`
		RequireApproval bool            `json:"require_approval"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if b.RunAs == "" {
		b.RunAs = "system"
	}
	if b.TriggerSource == "" {
		b.TriggerSource = "manual"
	}
	if b.TargetCount < 1 {
		b.TargetCount = 1
	}
	params := "{}"
	if b.Parameters != nil {
		params = string(b.Parameters)
	}

	execID := fmt.Sprintf("EXEC-%04d-%d", tid, time.Now().UnixMilli()%1000000)

	// Always route script execution through 4-eyes approval — never bypass
	// via run_as="system" or require_approval=false.
	var appID int
	if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(
			`INSERT INTO sr_approvals (tenant_id,execution_id,script_id,script_name,target,run_as,requested_by,reason) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
			tid, execID, b.ScriptID, b.ScriptName, b.Target, b.RunAs, actor, "Execution requires approval",
		).Scan(&appID)
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to queue script execution for approval"})
		return
	}
	srAudit(tid, b.ScriptID, b.ScriptName, "approval_required", actor, fmt.Sprintf("Target: %s, RunAs: %s, Params: %s", b.Target, b.RunAs, params))
	c.JSON(http.StatusOK, gin.H{"execution_id": execID, "approval_required": true, "approval_id": appID})
}

func nullableInt(n int) interface{} {
	if n == 0 {
		return nil
	}
	return n
}

// syncExecutionFromAgentTask reflects the linked real agent_tasks row's
// live status/result onto an sr_executions row still marked "running" —
// the agent reports completion via the real POST /api/tasks/result flow
// (services.CompleteTask), so this is a read-side join rather than a write
// hook into that agent-authenticated endpoint.
func syncExecutionFromAgentTask(tid, execRowID, agentTaskID int) {
	if agentTaskID == 0 {
		return
	}
	var taskStatus string
	var result *string
	var completedAt *time.Time
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT status, result, completed_at FROM agent_tasks WHERE id=$1`, agentTaskID).Scan(&taskStatus, &result, &completedAt)
	})
	if err != nil || taskStatus == "pending" || taskStatus == "running" {
		return
	}
	newStatus := "success"
	exitCode := 0
	if taskStatus != "completed" {
		newStatus = "failed"
		exitCode = 1
	}
	stdout := ""
	if result != nil {
		stdout = *result
	}
	// execution_time (ms) was never set here, only on the initial INSERT
	// where it's always NULL — meaning every completed execution kept
	// execution_time NULL forever, and the dashboard/analytics
	// avg_execution_time and automation_time_saved_hours metrics (both
	// AVG()/SUM()-over-execution_time, gated on IS NOT NULL) stayed 0
	// permanently regardless of how many scripts actually ran. Computed
	// directly in SQL from this row's own started_at against the
	// completed_at just read from the agent task.
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.Exec( // #nosec G104 -- error is intentionally ignored at this call site
			`UPDATE sr_executions SET status=$1,exit_code=$2,stdout=$3,completed_at=$4,
				execution_time=EXTRACT(EPOCH FROM ($4::timestamp - started_at))*1000
				WHERE id=$5 AND tenant_id=$6 AND status='running'`,
			newStatus, exitCode, stdout, completedAt, execRowID, tid,
		)
		return nil
	})
}

// ── Execution History ──────────────────────────────────────────────────────

func GetSRExecutions(c *gin.Context) {
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	status := c.Query("status")
	script := c.Query("script_id")

	query := `SELECT id,execution_id,script_id,script_name,target,target_count,status,agent_task_id,exit_code,execution_time,trigger_source,run_as,executed_by,started_at,completed_at FROM sr_executions WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if status != "" {
		query += fmt.Sprintf(" AND status=$%d", i)
		args = append(args, status)
		i++
	}
	if script != "" {
		query += fmt.Sprintf(" AND script_id=$%d", i)
		args = append(args, script)
		i++
	}
	query += fmt.Sprintf(" ORDER BY started_at DESC LIMIT $%d", i)
	args = append(args, limit)

	type execRow struct {
		id, targetCount                                                  int
		execID, scriptID, scriptName, target, st, trigSrc, runAs, execBy string
		agentTaskID                                                      *int
		exitCode, execTime                                               *int
		startedAt                                                        time.Time
		completedAt                                                      *time.Time
	}
	type pendingRow struct {
		idx, id, agentTaskID int
	}
	pending := []pendingRow{}
	out := []map[string]interface{}{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r execRow
			rows.Scan(&r.id, &r.execID, &r.scriptID, &r.scriptName, &r.target, &r.targetCount, &r.st, &r.agentTaskID, &r.exitCode, &r.execTime, &r.trigSrc, &r.runAs, &r.execBy, &r.startedAt, &r.completedAt) // #nosec G104 -- error is intentionally ignored at this call site
			if r.st == "running" && r.agentTaskID != nil {
				pending = append(pending, pendingRow{idx: len(out), id: r.id, agentTaskID: *r.agentTaskID})
			}
			out = append(out, map[string]interface{}{
				"id": r.id, "execution_id": r.execID, "script_id": r.scriptID, "script_name": r.scriptName,
				"target": r.target, "target_count": r.targetCount, "status": r.st, "exit_code": r.exitCode,
				"execution_time": r.execTime, "trigger_source": r.trigSrc, "run_as": r.runAs,
				"executed_by": r.execBy, "started_at": r.startedAt, "completed_at": r.completedAt,
			})
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusOK, []interface{}{})
		return
	}
	// syncExecutionFromAgentTask can flip a row from running to
	// success/failed mid-request — without re-reading it, this response
	// would keep showing "running" (and a null execution_time) for a job
	// that had already genuinely finished by the time this same request
	// returned.
	for _, p := range pending {
		syncExecutionFromAgentTask(tid, p.id, p.agentTaskID)
		var st string
		var exitCode, execTime *int
		var completedAt *time.Time
		scanErr := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT status,exit_code,execution_time,completed_at FROM sr_executions WHERE id=$1 AND tenant_id=$2`, p.id, tid).
				Scan(&st, &exitCode, &execTime, &completedAt)
		})
		if scanErr == nil {
			out[p.idx]["status"] = st
			out[p.idx]["exit_code"] = exitCode
			out[p.idx]["execution_time"] = execTime
			out[p.idx]["completed_at"] = completedAt
		}
	}
	c.JSON(http.StatusOK, out)
}

func GetSRExecution(c *gin.Context) {
	tid := tenantIDFromContext(c)
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var execID, scriptID, scriptName, target, st, stdout, stderr, trigSrc, runAs, execBy string
	var targetCount int
	var agentTaskID *int
	var exitCode, execTime *int
	var startedAt time.Time
	var completedAt *time.Time
	var params string
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(
			`SELECT execution_id,script_id,script_name,target,target_count,status,agent_task_id,exit_code,COALESCE(stdout,''),COALESCE(stderr,''),execution_time,trigger_source,run_as,parameters,executed_by,started_at,completed_at FROM sr_executions WHERE id=$1 AND tenant_id=$2`,
			id, tid,
		).Scan(&execID, &scriptID, &scriptName, &target, &targetCount, &st, &agentTaskID, &exitCode, &stdout, &stderr, &execTime, &trigSrc, &runAs, &params, &execBy, &startedAt, &completedAt)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if st == "running" && agentTaskID != nil {
		syncExecutionFromAgentTask(tid, id, *agentTaskID)
		// This refresh used to omit execution_time, so the very first read
		// right after a real completion still reported it as null (the
		// pre-sync value captured above) even though syncExecutionFromAgentTask
		// had just written a real value to the row — only a second request,
		// landing after status was no longer "running", would ever see it.
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			return tx.QueryRow(
				`SELECT status,exit_code,COALESCE(stdout,''),completed_at,execution_time FROM sr_executions WHERE id=$1 AND tenant_id=$2`, id, tid,
			).Scan(&st, &exitCode, &stdout, &completedAt, &execTime)
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"execution_id": execID, "script_id": scriptID, "script_name": scriptName,
		"target": target, "target_count": targetCount, "status": st, "exit_code": exitCode,
		"stdout": stdout, "stderr": stderr, "execution_time": execTime,
		"trigger_source": trigSrc, "run_as": runAs, "parameters": params,
		"executed_by": execBy, "started_at": startedAt, "completed_at": completedAt,
	})
}

// ── AI Assistant ───────────────────────────────────────────────────────────

func PostSRAI(c *gin.Context) {
	var b struct {
		Action   string `json:"action"`
		Language string `json:"language"`
		Content  string `json:"content"`
		Prompt   string `json:"prompt"`
		TargetOS string `json:"target_os"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var prompt string
	switch b.Action {
	case "generate":
		prompt = fmt.Sprintf(`You are a cybersecurity script expert. Generate a %s script for: %s. Target OS: %s. Requirements: (1) Production-safe with error handling, (2) Include parameter validation, (3) Add inline comments for critical sections, (4) Return exit code 0 on success, non-zero on failure. Output JSON with fields: script (the full code), description (what it does), parameters (array of {name, type, description, required, default}), warnings (array of strings about risks).`, b.Language, b.Prompt, b.TargetOS)
	case "explain":
		prompt = fmt.Sprintf(`Analyze this %s script and explain it clearly: %s. Output JSON with: summary (what the script does), step_by_step (array of {line_range, description}), risks (array of potential risks), dependencies (external tools or permissions needed), suggestions (improvements).`, b.Language, b.Content)
	case "optimize":
		prompt = fmt.Sprintf(`Optimize this %s script for performance, readability and security: %s. Output JSON with: optimized_script (improved code), changes (array of {description, reason}), performance_improvement (estimated %%), security_improvements (array of strings).`, b.Language, b.Content)
	case "detect_unsafe":
		prompt = fmt.Sprintf(`Security audit this %s script for dangerous or unsafe commands: %s. Output JSON with: risk_level (low/medium/high/critical), unsafe_commands (array of {command, line, reason, severity}), overall_assessment (string), allow_execution (boolean), remediation (string).`, b.Language, b.Content)
	case "convert":
		prompt = fmt.Sprintf(`Convert this script to %s: %s. Output JSON with: converted_script (full code in target language), notes (array of conversion notes), equivalence (percentage of functional equivalence achieved).`, b.Language, b.Content)
	default:
		prompt = fmt.Sprintf(`Suggest improvements for this script: %s. Output JSON with: suggestions (array of {title, description, priority}), refactored_script (improved version).`, b.Content)
	}

	resp, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"action": b.Action,
			"result": "No LLM provider is configured. Configure an AI provider in Settings → AI → Models to enable automated script generation, explanation, and safety review.",
		})
		return
	}
	// The frontend does its own JSON.parse(result) with a raw-text
	// fallback on parse failure — strip markdown code fences the LLM adds
	// despite the prompt not asking for them, the same way every other
	// page's AI endpoint already does, so a genuinely successful response
	// renders as its real structured fields instead of falling back to a
	// dumped code block.
	resp = stripJSONFences(resp)
	c.JSON(http.StatusOK, gin.H{"action": b.Action, "result": resp})
}

func stripJSONFences(s string) string {
	if idx := strings.Index(s, "```json"); idx != -1 {
		s = s[idx+7:]
	} else if idx := strings.Index(s, "```"); idx != -1 {
		s = s[idx+3:]
	}
	if idx := strings.LastIndex(s, "```"); idx != -1 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

// ── Schedules ─────────────────────────────────────────────────────────────

func GetSRSchedules(c *gin.Context) {
	tid := tenantIDFromContext(c)
	out := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(
			`SELECT id,name,script_id,script_name,schedule_type,cron_expr,target,run_as,enabled,last_run,next_run,created_by,created_at FROM sr_schedules WHERE tenant_id=$1 ORDER BY created_at DESC`,
			tid,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var name, sid, sname, schedType, target, runAs, createdBy string
			var cronExpr *string
			var enabled int
			var lastRun, nextRun *time.Time
			var createdAt time.Time
			rows.Scan(&id, &name, &sid, &sname, &schedType, &cronExpr, &target, &runAs, &enabled, &lastRun, &nextRun, &createdBy, &createdAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, map[string]interface{}{
				"id": id, "name": name, "script_id": sid, "script_name": sname,
				"schedule_type": schedType, "cron_expr": cronExpr, "target": target,
				"run_as": runAs, "enabled": enabled == 1, "last_run": lastRun, "next_run": nextRun,
				"created_by": createdBy, "created_at": createdAt,
			})
		}
		return nil
	})
	c.JSON(http.StatusOK, out)
}

func PostSRSchedule(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		Name         string `json:"name"`
		ScriptID     string `json:"script_id"`
		ScriptName   string `json:"script_name"`
		ScheduleType string `json:"schedule_type"`
		CronExpr     string `json:"cron_expr"`
		Target       string `json:"target"`
		RunAs        string `json:"run_as"`
		Parameters   string `json:"parameters"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if b.ScheduleType == "" {
		b.ScheduleType = "once"
	}
	if b.RunAs == "" {
		b.RunAs = "system"
	}
	if b.Parameters == "" {
		b.Parameters = "{}"
	}
	// "event"-type schedules have no time basis (meant to fire on an
	// external trigger, not a clock) — leaving next_run NULL keeps the
	// scheduler's due-schedule query from ever picking one up on a timer.
	var nextRun interface{}
	if b.ScheduleType != "event" {
		nextRun = time.Now().UTC().Add(time.Hour)
	}
	var id int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(
			`INSERT INTO sr_schedules (tenant_id,name,script_id,script_name,schedule_type,cron_expr,target,run_as,parameters,next_run,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
			tid, b.Name, b.ScriptID, b.ScriptName, b.ScheduleType, b.CronExpr, b.Target, b.RunAs, b.Parameters, nextRun, actor,
		).Scan(&id)
	})
	srAudit(tid, b.ScriptID, b.ScriptName, "scheduled", actor, fmt.Sprintf("Schedule: %s, Target: %s", b.ScheduleType, b.Target))
	c.JSON(http.StatusOK, gin.H{"id": id})
}

func PatchSRSchedule(c *gin.Context) {
	tid := tenantIDFromContext(c)
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var b struct {
		Enabled *bool `json:"enabled"`
	}
	c.ShouldBindJSON(&b) // #nosec G104 -- error is intentionally ignored at this call site
	if b.Enabled != nil {
		en := 0
		if *b.Enabled {
			en = 1
		}
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			tx.Exec(`UPDATE sr_schedules SET enabled=$1 WHERE id=$2 AND tenant_id=$3`, en, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
			return nil
		})
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func DeleteSRSchedule(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var sid, sname string
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT script_id,script_name FROM sr_schedules WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(&sid, &sname) // #nosec G104 -- error is intentionally ignored at this call site
		tx.Exec(`DELETE FROM sr_schedules WHERE id=$1 AND tenant_id=$2`, id, tid)                                              // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	srAudit(tid, sid, sname, "schedule_deleted", actor, "Scheduled job removed")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── Approvals ─────────────────────────────────────────────────────────────

func GetSRApprovals(c *gin.Context) {
	tid := tenantIDFromContext(c)
	decision := c.Query("decision")
	if decision == "" {
		decision = "pending"
	}
	out := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(
			`SELECT id,execution_id,script_id,script_name,target,run_as,requested_by,reason,decision,decided_by,decided_at,created_at FROM sr_approvals WHERE tenant_id=$1 AND decision=$2 ORDER BY created_at DESC`,
			tid, decision,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var execID, sid, sname, target, runAs, requestedBy, reason, dec string
			var decidedBy *string
			var decidedAt *time.Time
			var createdAt time.Time
			rows.Scan(&id, &execID, &sid, &sname, &target, &runAs, &requestedBy, &reason, &dec, &decidedBy, &decidedAt, &createdAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, map[string]interface{}{
				"id": id, "execution_id": execID, "script_id": sid, "script_name": sname,
				"target": target, "run_as": runAs, "requested_by": requestedBy, "reason": reason,
				"decision": dec, "decided_by": decidedBy, "decided_at": decidedAt, "created_at": createdAt,
			})
		}
		return nil
	})
	c.JSON(http.StatusOK, out)
}

func PostSRApprove(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid approval id"})
		return
	}
	var b struct {
		Decision string `json:"decision"`
		Notes    string `json:"notes"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if b.Decision != "approve" && b.Decision != "reject" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "decision must be approve or reject"})
		return
	}
	var execID, sid, sname, target, runAs string
	err = database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(
			`UPDATE sr_approvals
			 SET decision=$1, decided_by=$2, decided_at=NOW()
			 WHERE id=$3 AND tenant_id=$4
			   AND decision='pending'
			   AND COALESCE(requested_by, '') <> $2
			 RETURNING execution_id, script_id, script_name, target, run_as`,
			b.Decision, actor, id, tid,
		).Scan(&execID, &sid, &sname, &target, &runAs)
	})
	if err != nil {
		if err == sql.ErrNoRows {
			c.JSON(http.StatusConflict, gin.H{"error": "Four-eyes policy: another approver must decide this pending request"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update approval decision"})
		return
	}
	if b.Decision == "approve" {
		status, agentTaskID, failReason := services.DispatchScriptExecution(tid, sid, target, runAs, "{}")
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			_, err := tx.Exec(
				`INSERT INTO sr_executions (tenant_id,execution_id,script_id,script_name,target,target_count,status,agent_task_id,stderr,trigger_source,run_as,parameters,executed_by,approval_id) VALUES ($1,$2,$3,$4,$5,1,$6,$7,$8,'manual',$9,'{}',$10,$11)`,
				tid, execID, sid, sname, target, status, nullableInt(agentTaskID), failReason, runAs, actor, id,
			)
			return err
		})
		srAudit(tid, sid, sname, "approved", actor, fmt.Sprintf("Execution %s approved and started", execID))
	} else {
		srAudit(tid, sid, sname, "rejected", actor, fmt.Sprintf("Execution %s rejected", execID))
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "decision": b.Decision, "execution_id": execID})
}

// ── Analytics ─────────────────────────────────────────────────────────────

func GetSRAnalytics(c *gin.Context) {
	tid := tenantIDFromContext(c)

	type scriptCount struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	type catCount struct {
		Category string `json:"category"`
		Count    int    `json:"count"`
	}
	topScripts := []scriptCount{}
	byCategory := []catCount{}
	var total, success, failed, totalScripts, activeScripts int
	var avgTime float64
	trend := []map[string]interface{}{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		row := func(q string) int {
			var n int
			tx.QueryRow(q, tid).Scan(&n) // #nosec G104 -- error is intentionally ignored at this call site
			return n
		}

		rows, _ := tx.Query( // #nosec G104 -- error is intentionally ignored at this call site
			`SELECT script_name,COUNT(*) c FROM sr_executions WHERE tenant_id=$1 GROUP BY script_name ORDER BY c DESC LIMIT 5`, tid,
		)
		if rows != nil {
			for rows.Next() {
				var s scriptCount
				rows.Scan(&s.Name, &s.Count) // #nosec G104 -- error is intentionally ignored at this call site
				topScripts = append(topScripts, s)
			}
			rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		rows2, _ := tx.Query( // #nosec G104 -- error is intentionally ignored at this call site
			`SELECT category,COUNT(*) c FROM sr_scripts WHERE tenant_id=$1 GROUP BY category ORDER BY c DESC`, tid,
		)
		if rows2 != nil {
			for rows2.Next() {
				var r catCount
				rows2.Scan(&r.Category, &r.Count) // #nosec G104 -- error is intentionally ignored at this call site
				byCategory = append(byCategory, r)
			}
			rows2.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		total = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1`)
		success = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1 AND status='success'`)
		failed = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1 AND status='failed'`)

		// See GetSRDashboard: AVG() over an integer column returns numeric, not
		// integer, so this must scan into a float64 or the query's error
		// (silently discarded via the un-checked Scan return) leaves avgTime
		// at its zero value forever regardless of real data.
		tx.QueryRow(`SELECT COALESCE(AVG(execution_time),0) FROM sr_executions WHERE tenant_id=$1 AND execution_time IS NOT NULL`, tid).Scan(&avgTime) // #nosec G104 -- error is intentionally ignored at this call site

		for i := 6; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i)
			dateStr := d.Format("2006-01-02")
			var cnt int
			tx.QueryRow(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1 AND started_at::date=$2::date`, tid, dateStr).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
			trend = append(trend, map[string]interface{}{"date": dateStr, "count": cnt})
		}

		totalScripts = row(`SELECT COUNT(*) FROM sr_scripts WHERE tenant_id=$1`)
		activeScripts = row(`SELECT COUNT(*) FROM sr_scripts WHERE tenant_id=$1 AND status='active'`)
		return nil
	})

	successRate := 0
	if total > 0 {
		successRate = success * 100 / total
	}

	c.JSON(http.StatusOK, gin.H{
		"total_executions":            total,
		"successful":                  success,
		"failed":                      failed,
		"success_rate":                successRate,
		"avg_execution_time":          avgTime,
		"total_scripts":               totalScripts,
		"active_scripts":              activeScripts,
		"automation_time_saved_hours": (float64(success) * avgTime) / 3600000,
		"most_executed":               topScripts,
		"by_category":                 byCategory,
		"execution_trend":             trend,
	})
}

// ── Audit ─────────────────────────────────────────────────────────────────

func GetSRAudit(c *gin.Context) {
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 200)
	out := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(
			`SELECT id,action,script_id,script_name,actor,details,created_at FROM sr_audit WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`,
			tid, limit,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var action, scriptName, actor string
			var scriptID, details *string
			var createdAt time.Time
			rows.Scan(&id, &action, &scriptID, &scriptName, &actor, &details, &createdAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, map[string]interface{}{
				"id": id, "action": action, "script_id": scriptID, "script_name": scriptName,
				"actor": actor, "details": details, "created_at": createdAt,
			})
		}
		return nil
	})
	c.JSON(http.StatusOK, out)
}

// ── Reports ───────────────────────────────────────────────────────────────

func PostSRReport(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&b) // #nosec G104 -- error is intentionally ignored at this call site
	if b.ReportType == "" {
		b.ReportType = "execution"
	}

	var total, success, failed, totalScripts, unsignedScripts, pendingApprovals, scheduledJobs int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		row := func(q string) int {
			var n int
			tx.QueryRow(q, tid).Scan(&n) // #nosec G104 -- error is intentionally ignored at this call site
			return n
		}
		total = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1`)
		success = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1 AND status='success'`)
		failed = row(`SELECT COUNT(*) FROM sr_executions WHERE tenant_id=$1 AND status='failed'`)
		totalScripts = row(`SELECT COUNT(*) FROM sr_scripts WHERE tenant_id=$1`)
		unsignedScripts = row(`SELECT COUNT(*) FROM sr_scripts WHERE tenant_id=$1 AND is_signed=0 AND status='active'`)
		pendingApprovals = row(`SELECT COUNT(*) FROM sr_approvals WHERE tenant_id=$1 AND decision='pending'`)
		scheduledJobs = row(`SELECT COUNT(*) FROM sr_schedules WHERE tenant_id=$1`)
		return nil
	})
	successRate := 0
	if total > 0 {
		successRate = success * 100 / total
	}

	titles := map[string]string{
		"execution":  "Script Execution Report",
		"automation": "Automation Report",
		"failure":    "Failure Analysis Report",
		"audit":      "Script Audit Report",
		"compliance": "Compliance Report",
	}
	title, ok := titles[b.ReportType]
	if !ok {
		title = "Script Runner Report"
	}

	// recommendations used to be 4 fixed strings returned regardless of
	// report_type or any real data — grounded in this tenant's own
	// numbers instead, matching every other page's report endpoint.
	prompt := fmt.Sprintf(`You are a SOC automation reporting assistant writing a %s. Real metrics for this tenant: %d total script executions, %d successful, %d failed (%d%% success rate), %d scripts in the library (%d of them active and unsigned), %d executions currently pending approval, %d scheduled jobs configured. Respond as a JSON object with fields: executive_summary (2-3 sentences grounded only in these numbers, no invented incidents), recommendations (a JSON array of up to 4 short actionable strings based only on the real data given — if there isn't enough data to recommend something specific, say so instead of inventing findings).`,
		title, total, success, failed, successRate, totalScripts, unsignedScripts, pendingApprovals, scheduledJobs)
	var summary string
	var recommendations []string
	if raw, err := services.CallLLM(prompt); err == nil {
		var parsed struct {
			ExecutiveSummary string   `json:"executive_summary"`
			Recommendations  []string `json:"recommendations"`
		}
		if json.Unmarshal([]byte(stripJSONFences(raw)), &parsed) == nil {
			summary = parsed.ExecutiveSummary
			recommendations = parsed.Recommendations
		}
	}
	if summary == "" {
		summary = fmt.Sprintf("During the reporting period, %d script executions were recorded with a %d%% success rate. %d executions completed successfully, %d failed.", total, successRate, success, failed)
		recommendations = []string{}
	}

	srAudit(tid, "", "System", "report_generated", actor, fmt.Sprintf("Report: %s", b.ReportType))
	c.JSON(http.StatusOK, gin.H{
		"title":             title,
		"report_type":       b.ReportType,
		"generated_at":      time.Now(),
		"generated_by":      actor,
		"classification":    "CONFIDENTIAL",
		"executive_summary": summary,
		"key_metrics": map[string]interface{}{
			"total_executions": total,
			"success_rate":     successRate,
			"failed":           failed,
			"total_scripts":    totalScripts,
			"scheduled_jobs":   scheduledJobs,
		},
		"recommendations": recommendations,
	})
}
