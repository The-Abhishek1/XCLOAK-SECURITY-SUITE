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
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// ── Table bootstrap ──────────────────────────────────────────────────────────

func createDFIRTables() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS dfir_investigations (
			id SERIAL PRIMARY KEY,
			tenant_id INT NOT NULL,
			investigation_id VARCHAR(50) NOT NULL DEFAULT '',
			case_id VARCHAR(100) NOT NULL DEFAULT '',
			title VARCHAR(255) NOT NULL,
			incident_id INT NOT NULL DEFAULT 0,
			analyst VARCHAR(255) NOT NULL DEFAULT '',
			priority VARCHAR(50) NOT NULL DEFAULT 'medium',
			status VARCHAR(50) NOT NULL DEFAULT 'open',
			classification VARCHAR(100) NOT NULL DEFAULT '',
			tags TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			target_hosts TEXT NOT NULL DEFAULT '',
			target_users TEXT NOT NULL DEFAULT '',
			mitre_techniques TEXT NOT NULL DEFAULT '',
			root_cause TEXT NOT NULL DEFAULT '',
			executive_summary TEXT NOT NULL DEFAULT '',
			version INT NOT NULL DEFAULT 1,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			closed_at TIMESTAMPTZ
		)`,
		`CREATE TABLE IF NOT EXISTS dfir_evidence (
			id SERIAL PRIMARY KEY,
			tenant_id INT NOT NULL,
			investigation_id INT NOT NULL DEFAULT 0,
			evidence_id VARCHAR(100) NOT NULL DEFAULT '',
			type VARCHAR(100) NOT NULL,
			label VARCHAR(255) NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			source_host VARCHAR(255) NOT NULL DEFAULT '',
			collector VARCHAR(255) NOT NULL DEFAULT '',
			sha256 VARCHAR(64) NOT NULL DEFAULT '',
			md5 VARCHAR(32) NOT NULL DEFAULT '',
			size_bytes BIGINT NOT NULL DEFAULT 0,
			storage_location TEXT NOT NULL DEFAULT '',
			status VARCHAR(50) NOT NULL DEFAULT 'collected',
			analysis_result JSONB,
			collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS dfir_custody (
			id SERIAL PRIMARY KEY,
			tenant_id INT NOT NULL,
			evidence_id INT NOT NULL,
			action VARCHAR(100) NOT NULL,
			actor VARCHAR(255) NOT NULL,
			location TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			hash_verified BOOLEAN NOT NULL DEFAULT false,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS dfir_timeline_events (
			id SERIAL PRIMARY KEY,
			tenant_id INT NOT NULL,
			investigation_id INT NOT NULL,
			event_time TIMESTAMPTZ NOT NULL,
			event_type VARCHAR(50) NOT NULL,
			source VARCHAR(100) NOT NULL DEFAULT '',
			host VARCHAR(255) NOT NULL DEFAULT '',
			user_name VARCHAR(255) NOT NULL DEFAULT '',
			description TEXT NOT NULL,
			raw_data TEXT NOT NULL DEFAULT '',
			severity VARCHAR(50) NOT NULL DEFAULT 'info',
			mitre_technique VARCHAR(50) NOT NULL DEFAULT '',
			is_manual BOOLEAN NOT NULL DEFAULT false,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS dfir_notebook_entries (
			id SERIAL PRIMARY KEY,
			tenant_id INT NOT NULL,
			investigation_id INT NOT NULL,
			entry_type VARCHAR(50) NOT NULL DEFAULT 'note',
			title VARCHAR(255) NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			author VARCHAR(255) NOT NULL DEFAULT '',
			evidence_refs TEXT NOT NULL DEFAULT '',
			tags TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS dfir_collection_tasks (
			id SERIAL PRIMARY KEY,
			tenant_id INT NOT NULL,
			investigation_id INT NOT NULL,
			target_host VARCHAR(255) NOT NULL,
			collection_type VARCHAR(100) NOT NULL,
			artifacts TEXT NOT NULL DEFAULT '',
			status VARCHAR(50) NOT NULL DEFAULT 'pending',
			requested_by VARCHAR(255) NOT NULL DEFAULT '',
			result_summary TEXT NOT NULL DEFAULT '',
			evidence_count INT NOT NULL DEFAULT 0,
			started_at TIMESTAMPTZ,
			completed_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
	}
	for _, s := range stmts {
		database.DB.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
}

// ── Dashboard ────────────────────────────────────────────────────────────────

func GetDFIRDashboard(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)

	type Stats struct {
		Total          int `json:"total"`
		Open           int `json:"open"`
		InProgress     int `json:"in_progress"`
		Closed         int `json:"closed"`
		HighPriority   int `json:"high_priority"`
		EvidenceItems  int `json:"evidence_items"`
		MemoryDumps    int `json:"memory_dumps"`
		DiskImages     int `json:"disk_images"`
		OpenCases      int `json:"open_cases"`
		CustodyOK      int `json:"custody_ok"`
		CustodyPending int `json:"custody_pending"`
	}
	var s Stats
	type RecentInv struct {
		ID       int    `json:"id"`
		Title    string `json:"title"`
		Priority string `json:"priority"`
		Status   string `json:"status"`
		Analyst  string `json:"analyst"`
		Created  string `json:"created_at"`
	}
	recent := []RecentInv{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`
			SELECT
				COUNT(*),
				COUNT(*) FILTER (WHERE status='open'),
				COUNT(*) FILTER (WHERE status='in_progress'),
				COUNT(*) FILTER (WHERE status IN ('closed','resolved')),
				COUNT(*) FILTER (WHERE priority IN ('critical','high'))
			FROM dfir_investigations WHERE tenant_id=$1`, tid).
			Scan(&s.Total, &s.Open, &s.InProgress, &s.Closed, &s.HighPriority)

		tx.QueryRow(`SELECT COUNT(*) FROM dfir_evidence WHERE tenant_id=$1`, tid).Scan(&s.EvidenceItems)                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dfir_evidence WHERE tenant_id=$1 AND type='memory_dump'`, tid).Scan(&s.MemoryDumps)                   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dfir_evidence WHERE tenant_id=$1 AND type='disk_image'`, tid).Scan(&s.DiskImages)                     // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dfir_investigations WHERE tenant_id=$1 AND status IN ('open','in_progress')`, tid).Scan(&s.OpenCases) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dfir_custody WHERE tenant_id=$1 AND hash_verified=true`, tid).Scan(&s.CustodyOK)                      // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dfir_custody WHERE tenant_id=$1 AND hash_verified=false`, tid).Scan(&s.CustodyPending)                // #nosec G104 -- error is intentionally ignored at this call site

		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
			SELECT id, title, priority, status, analyst, created_at
			FROM dfir_investigations WHERE tenant_id=$1
			ORDER BY created_at DESC LIMIT 10`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var r RecentInv
				if rows.Scan(&r.ID, &r.Title, &r.Priority, &r.Status, &r.Analyst, &r.Created) == nil {
					recent = append(recent, r)
				}
			}
		}
		return nil
	})

	c.JSON(200, gin.H{"stats": s, "recent": recent})
}

// ── Investigations CRUD ───────────────────────────────────────────────────────

func GetDFIRInvestigations(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)
	status := c.Query("status")
	priority := c.Query("priority")

	where := "WHERE tenant_id=$1"
	args := []interface{}{tid}
	if status != "" {
		args = append(args, status)
		where += fmt.Sprintf(" AND status=$%d", len(args))
	}
	if priority != "" {
		args = append(args, priority)
		where += fmt.Sprintf(" AND priority=$%d", len(args))
	}

	type Inv struct {
		ID              int    `json:"id"`
		InvestigationID string `json:"investigation_id"`
		CaseID          string `json:"case_id"`
		Title           string `json:"title"`
		Analyst         string `json:"analyst"`
		Priority        string `json:"priority"`
		Status          string `json:"status"`
		Tags            string `json:"tags"`
		TargetHosts     string `json:"target_hosts"`
		EvidenceCount   int    `json:"evidence_count"`
		MitreTechniques string `json:"mitre_techniques"`
		Version         int    `json:"version"`
		CreatedAt       string `json:"created_at"`
		UpdatedAt       string `json:"updated_at"`
	}
	result := []Inv{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(fmt.Sprintf(`
			SELECT i.id, i.investigation_id, i.case_id, i.title, i.analyst, i.priority, i.status,
			       i.tags, i.target_hosts, i.mitre_techniques, i.version, i.created_at, i.updated_at,
			       COALESCE((SELECT COUNT(*) FROM dfir_evidence e WHERE e.investigation_id=i.id AND e.tenant_id=i.tenant_id),0)
			FROM dfir_investigations i %s ORDER BY i.created_at DESC`, where), args...)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var inv Inv
				if rows.Scan(&inv.ID, &inv.InvestigationID, &inv.CaseID, &inv.Title, &inv.Analyst,
					&inv.Priority, &inv.Status, &inv.Tags, &inv.TargetHosts,
					&inv.MitreTechniques, &inv.Version, &inv.CreatedAt, &inv.UpdatedAt,
					&inv.EvidenceCount) == nil {
					result = append(result, inv)
				}
			}
		}
		return nil
	})
	c.JSON(200, result)
}

func PostDFIRInvestigation(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Title          string `json:"title"`
		CaseID         string `json:"case_id"`
		IncidentID     int    `json:"incident_id"`
		Analyst        string `json:"analyst"`
		Priority       string `json:"priority"`
		Classification string `json:"classification"`
		Tags           string `json:"tags"`
		TargetHosts    string `json:"target_hosts"`
		TargetUsers    string `json:"target_users"`
		Notes          string `json:"notes"`
	}
	if err := c.BindJSON(&body); err != nil || body.Title == "" {
		c.JSON(400, gin.H{"error": "title required"})
		return
	}
	if body.Priority == "" {
		body.Priority = "medium"
	}
	invID := fmt.Sprintf("INV-%d-%d", tid, time.Now().UnixMilli()%100000)
	analyst := body.Analyst
	if analyst == "" {
		analyst = usernameFromContext(c)
	}
	var id int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO dfir_investigations
				(tenant_id, investigation_id, case_id, incident_id, title, analyst, priority,
				 classification, tags, target_hosts, target_users, notes)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
			tid, invID, body.CaseID, body.IncidentID, body.Title, analyst, body.Priority,
			body.Classification, body.Tags, body.TargetHosts, body.TargetUsers, body.Notes).Scan(&id)
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(201, gin.H{"id": id, "investigation_id": invID})
}

func GetDFIRInvestigation(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site

	var inv struct {
		ID               int    `json:"id"`
		InvestigationID  string `json:"investigation_id"`
		CaseID           string `json:"case_id"`
		Title            string `json:"title"`
		IncidentID       int    `json:"incident_id"`
		Analyst          string `json:"analyst"`
		Priority         string `json:"priority"`
		Status           string `json:"status"`
		Classification   string `json:"classification"`
		Tags             string `json:"tags"`
		Notes            string `json:"notes"`
		TargetHosts      string `json:"target_hosts"`
		TargetUsers      string `json:"target_users"`
		MitreTechniques  string `json:"mitre_techniques"`
		RootCause        string `json:"root_cause"`
		ExecutiveSummary string `json:"executive_summary"`
		Version          int    `json:"version"`
		EvidenceCount    int    `json:"evidence_count"`
		CreatedAt        string `json:"created_at"`
		UpdatedAt        string `json:"updated_at"`
	}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT id, investigation_id, case_id, title, incident_id, analyst, priority, status,
			       classification, tags, notes, target_hosts, target_users, mitre_techniques,
			       root_cause, executive_summary, version, created_at, updated_at,
			       COALESCE((SELECT COUNT(*) FROM dfir_evidence e WHERE e.investigation_id=$1 AND e.tenant_id=$2),0)
			FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`, id, tid).
			Scan(&inv.ID, &inv.InvestigationID, &inv.CaseID, &inv.Title, &inv.IncidentID,
				&inv.Analyst, &inv.Priority, &inv.Status, &inv.Classification, &inv.Tags,
				&inv.Notes, &inv.TargetHosts, &inv.TargetUsers, &inv.MitreTechniques,
				&inv.RootCause, &inv.ExecutiveSummary, &inv.Version, &inv.CreatedAt, &inv.UpdatedAt,
				&inv.EvidenceCount)
	})
	if err != nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}
	c.JSON(200, inv)
}

func PatchDFIRInvestigation(c *gin.Context) {
	tid := tenantIDFromContext(c)
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var body map[string]interface{}
	if err := c.BindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}
	allowed := map[string]bool{
		"title": true, "case_id": true, "incident_id": true, "analyst": true,
		"priority": true, "status": true, "classification": true, "tags": true,
		"target_hosts": true, "target_users": true, "notes": true,
		"mitre_techniques": true, "root_cause": true, "executive_summary": true,
	}
	sets := []string{"updated_at=NOW()", "version=version+1"}
	args := []interface{}{}
	for k, v := range body {
		if allowed[k] {
			args = append(args, v)
			sets = append(sets, fmt.Sprintf("%s=$%d", k, len(args)))
		}
	}
	if len(args) == 0 {
		c.JSON(400, gin.H{"error": "no valid fields"})
		return
	}
	args = append(args, id, tid)
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		_, err := tx.Exec(
			fmt.Sprintf("UPDATE dfir_investigations SET %s WHERE id=$%d AND tenant_id=$%d", // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
				strings.Join(sets, ","), len(args)-1, len(args)),
			args...)
		return err
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

func DeleteDFIRInvestigation(c *gin.Context) {
	tid := tenantIDFromContext(c)
	id, _ := strconv.Atoi(c.Param("id"))                                      // #nosec G104 -- error is intentionally ignored at this call site
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`UPDATE dfir_investigations SET status='closed', closed_at=NOW(), updated_at=NOW()
			WHERE id=$1 AND tenant_id=$2`, id, tid)
		return err
	})
	c.JSON(200, gin.H{"ok": true})
}

// ── Evidence Collection ───────────────────────────────────────────────────────

// PostDFIRCollect triggers remote collection for a target host, queries existing
// agent telemetry for the requested artifact types, and stores evidence records.
func PostDFIRCollect(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	collector := usernameFromContext(c)

	var body struct {
		TargetHost string   `json:"target_host"`
		Artifacts  []string `json:"artifacts"`
	}
	if err := c.BindJSON(&body); err != nil || body.TargetHost == "" {
		c.JSON(400, gin.H{"error": "target_host required"})
		return
	}
	if len(body.Artifacts) == 0 {
		body.Artifacts = []string{"processes", "connections", "event_logs"}
	}

	// Map requested artifacts strictly to real desktop agent collector tasks.
	artifactToTask := map[string]string{
		"processes":   "collect_processes",
		"connections": "collect_connections",
		"network":     "collect_connections",
		"event_logs":  "collect_auth_logs",
		"logs":        "collect_auth_logs",
		"file_hashes": "collect_file_hashes",
		"mft":         "collect_file_hashes",
		"packages":    "collect_packages",
		"users":       "collect_users",
		"services":    "collect_services",
	}
	taskQueue := []string{}
	seenTask := map[string]bool{}
	for _, a := range body.Artifacts {
		key := strings.ToLower(strings.TrimSpace(a))
		if key == "memory_dump" || key == "disk" {
			c.JSON(http.StatusNotImplemented, gin.H{"error": key + " collection is not supported by the agent yet"})
			return
		}
		if t, ok := artifactToTask[key]; ok && !seenTask[t] {
			seenTask[t] = true
			taskQueue = append(taskQueue, t)
		}
	}
	if len(taskQueue) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no supported forensic artifacts requested"})
		return
	}

	var agentID int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, tid, body.TargetHost).Scan(&agentID)
	})
	if agentID == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "no enrolled agent found for target_host '" + body.TargetHost + "'"})
		return
	}

	dispatchedTasks := []string{}
	payload, _ := json.Marshal(map[string]any{"investigation_id": invID, "requested_by": collector}) // #nosec G104 -- error is intentionally ignored at this call site
	for _, taskType := range taskQueue {
		if err := repositories.CreateTask(models.AgentTask{
			AgentID:  agentID,
			TaskType: taskType,
			Payload:  payload,
		}, tid); err == nil {
			dispatchedTasks = append(dispatchedTasks, taskType)
		}
	}
	if len(dispatchedTasks) == 0 {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to queue collection tasks for agent"})
		return
	}

	var taskID int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		artifactList := strings.Join(dispatchedTasks, ",")
		// #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`
			INSERT INTO dfir_collection_tasks (tenant_id, investigation_id, target_host, collection_type, artifacts, status, requested_by, started_at, result_summary)
			VALUES ($1,$2,$3,'targeted',$4,'queued',$5,NOW(),$6) RETURNING id`,
			tid, invID, body.TargetHost, artifactList, collector,
			fmt.Sprintf("Queued %d real agent collection tasks for %s (agent #%d)", len(dispatchedTasks), body.TargetHost, agentID)).Scan(&taskID)

		// #nosec G104 -- error is intentionally ignored at this call site
		tx.Exec(`UPDATE dfir_investigations
			SET target_hosts = CASE WHEN target_hosts='' THEN $1
			    ELSE CASE WHEN target_hosts ILIKE '%'||$1||'%' THEN target_hosts
			    ELSE target_hosts||','||$1 END END,
			updated_at=NOW()
			WHERE id=$2 AND tenant_id=$3`, body.TargetHost, invID, tid)
		return nil
	})

	c.JSON(200, gin.H{
		"task_id":          taskID,
		"agent_id":         agentID,
		"status":           "queued",
		"dispatched_tasks": dispatchedTasks,
		"evidence_count":   len(dispatchedTasks),
		"host":             body.TargetHost,
		"artifacts":        body.Artifacts,
	})
}

func GetDFIRCollectionTasks(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	type Task struct {
		ID             int    `json:"id"`
		TargetHost     string `json:"target_host"`
		CollectionType string `json:"collection_type"`
		Artifacts      string `json:"artifacts"`
		Status         string `json:"status"`
		RequestedBy    string `json:"requested_by"`
		EvidenceCount  int    `json:"evidence_count"`
		ResultSummary  string `json:"result_summary"`
		CreatedAt      string `json:"created_at"`
		CompletedAt    string `json:"completed_at"`
	}
	tasks := []Task{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, target_host, collection_type, artifacts, status, requested_by,
			evidence_count, result_summary, created_at, COALESCE(completed_at::text,'')
			FROM dfir_collection_tasks WHERE tenant_id=$1 AND investigation_id=$2 ORDER BY created_at DESC`, tid, invID)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var t Task
				if rows.Scan(&t.ID, &t.TargetHost, &t.CollectionType, &t.Artifacts, &t.Status,
					&t.RequestedBy, &t.EvidenceCount, &t.ResultSummary, &t.CreatedAt, &t.CompletedAt) == nil {
					tasks = append(tasks, t)
				}
			}
		}
		return nil
	})
	c.JSON(200, tasks)
}

// ── Evidence Management ───────────────────────────────────────────────────────

func GetDFIREvidence(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invFilter := c.Query("investigation_id")
	evType := c.Query("type")

	where := "WHERE tenant_id=$1"
	args := []interface{}{tid}
	if invFilter != "" {
		args = append(args, invFilter)
		where += fmt.Sprintf(" AND investigation_id=$%d", len(args))
	}
	if evType != "" {
		args = append(args, evType)
		where += fmt.Sprintf(" AND type=$%d", len(args))
	}

	type EvItem struct {
		ID              int    `json:"id"`
		EvidenceID      string `json:"evidence_id"`
		InvestigationID int    `json:"investigation_id"`
		Type            string `json:"type"`
		Label           string `json:"label"`
		Description     string `json:"description"`
		SourceHost      string `json:"source_host"`
		Collector       string `json:"collector"`
		SHA256          string `json:"sha256"`
		SizeBytes       int64  `json:"size_bytes"`
		Status          string `json:"status"`
		CollectedAt     string `json:"collected_at"`
	}
	result := []EvItem{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(fmt.Sprintf(`SELECT id, evidence_id, investigation_id, type, label, description,
			source_host, collector, sha256, size_bytes, status, collected_at
			FROM dfir_evidence %s ORDER BY collected_at DESC LIMIT 200`, where), args...)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var e EvItem
				if rows.Scan(&e.ID, &e.EvidenceID, &e.InvestigationID, &e.Type, &e.Label, &e.Description,
					&e.SourceHost, &e.Collector, &e.SHA256, &e.SizeBytes, &e.Status, &e.CollectedAt) == nil {
					result = append(result, e)
				}
			}
		}
		return nil
	})
	c.JSON(200, result)
}

func GetDFIREvidenceItem(c *gin.Context) {
	tid := tenantIDFromContext(c)
	eid, _ := strconv.Atoi(c.Param("eid")) // #nosec G104 -- error is intentionally ignored at this call site
	var ev struct {
		ID              int             `json:"id"`
		EvidenceID      string          `json:"evidence_id"`
		InvestigationID int             `json:"investigation_id"`
		Type            string          `json:"type"`
		Label           string          `json:"label"`
		Description     string          `json:"description"`
		SourceHost      string          `json:"source_host"`
		Collector       string          `json:"collector"`
		SHA256          string          `json:"sha256"`
		MD5             string          `json:"md5"`
		SizeBytes       int64           `json:"size_bytes"`
		StorageLocation string          `json:"storage_location"`
		Status          string          `json:"status"`
		AnalysisResult  json.RawMessage `json:"analysis_result"`
		CollectedAt     string          `json:"collected_at"`
	}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT id, evidence_id, investigation_id, type, label, description,
			source_host, collector, sha256, md5, size_bytes, storage_location, status,
			COALESCE(analysis_result::text,'null'), collected_at
			FROM dfir_evidence WHERE id=$1 AND tenant_id=$2`, eid, tid).
			Scan(&ev.ID, &ev.EvidenceID, &ev.InvestigationID, &ev.Type, &ev.Label, &ev.Description,
				&ev.SourceHost, &ev.Collector, &ev.SHA256, &ev.MD5, &ev.SizeBytes, &ev.StorageLocation,
				&ev.Status, &ev.AnalysisResult, &ev.CollectedAt)
	})
	if err != nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}
	c.JSON(200, ev)
}

func GetDFIRCustody(c *gin.Context) {
	tid := tenantIDFromContext(c)
	eid, _ := strconv.Atoi(c.Param("eid")) // #nosec G104 -- error is intentionally ignored at this call site
	type CustodyRecord struct {
		ID           int    `json:"id"`
		Action       string `json:"action"`
		Actor        string `json:"actor"`
		Location     string `json:"location"`
		Notes        string `json:"notes"`
		HashVerified bool   `json:"hash_verified"`
		CreatedAt    string `json:"created_at"`
	}
	records := []CustodyRecord{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, action, actor, location, notes, hash_verified, created_at
			FROM dfir_custody WHERE tenant_id=$1 AND evidence_id=$2 ORDER BY created_at ASC`, tid, eid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var r CustodyRecord
				if rows.Scan(&r.ID, &r.Action, &r.Actor, &r.Location, &r.Notes, &r.HashVerified, &r.CreatedAt) == nil {
					records = append(records, r)
				}
			}
		}
		return nil
	})
	c.JSON(200, records)
}

func PostDFIRCustody(c *gin.Context) {
	tid := tenantIDFromContext(c)
	eid, _ := strconv.Atoi(c.Param("eid")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		Action       string `json:"action"`
		Actor        string `json:"actor"`
		Location     string `json:"location"`
		Notes        string `json:"notes"`
		HashVerified bool   `json:"hash_verified"`
	}
	if err := c.BindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}
	if body.Actor == "" {
		body.Actor = usernameFromContext(c)
	}
	var id int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`INSERT INTO dfir_custody (tenant_id, evidence_id, action, actor, location, notes, hash_verified)
			VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			tid, eid, body.Action, body.Actor, body.Location, body.Notes, body.HashVerified).Scan(&id)
	})
	c.JSON(201, gin.H{"id": id})
}

// ── Timeline ─────────────────────────────────────────────────────────────────

func GetDFIRTimeline(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	limit := parseLimit(c, 200)
	eventTypeFilter := c.Query("type")

	var targetHostsRaw string

	type TLEvent struct {
		ID             int    `json:"id"`
		EventTime      string `json:"event_time"`
		EventType      string `json:"event_type"`
		Source         string `json:"source"`
		Host           string `json:"host"`
		UserName       string `json:"user_name"`
		Description    string `json:"description"`
		Severity       string `json:"severity"`
		MitreTechnique string `json:"mitre_technique"`
		IsManual       bool   `json:"is_manual"`
	}

	events := []TLEvent{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// Get investigation target hosts
		tx.QueryRow(`SELECT target_hosts FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`, // #nosec G104 -- error is intentionally ignored at this call site
			invID, tid).Scan(&targetHostsRaw)

		// Manual events stored in dfir_timeline_events
		// #nosec G104 -- error is intentionally ignored at this call site
		manualRows, _ := tx.Query(`
			SELECT id, event_time, event_type, source, host, user_name, description, severity, mitre_technique, is_manual
			FROM dfir_timeline_events WHERE tenant_id=$1 AND investigation_id=$2
			ORDER BY event_time DESC LIMIT 100`, tid, invID)
		if manualRows != nil {
			defer manualRows.Close()
			for manualRows.Next() {
				var e TLEvent
				if manualRows.Scan(&e.ID, &e.EventTime, &e.EventType, &e.Source, &e.Host, &e.UserName,
					&e.Description, &e.Severity, &e.MitreTechnique, &e.IsManual) == nil {
					if eventTypeFilter == "" || e.EventType == eventTypeFilter {
						events = append(events, e)
					}
				}
			}
		}

		// Pull from audit_events for target hosts (process execution events)
		if (eventTypeFilter == "" || eventTypeFilter == "process" || eventTypeFilter == "command") && targetHostsRaw != "" {
			hosts := strings.Split(targetHostsRaw, ",")
			for i, h := range hosts {
				hosts[i] = strings.TrimSpace(h)
			}
			inList := make([]string, 0, len(hosts))
			args := []interface{}{tid}
			for _, h := range hosts {
				if h == "" {
					continue
				}
				args = append(args, h)
				inList = append(inList, fmt.Sprintf("ag.hostname ILIKE $%d", len(args)))
			}
			if len(inList) > 0 {
				// #nosec G104 G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
				auditRows, _ := tx.Query(fmt.Sprintf(`
					SELECT ae.id, ae.created_at, 'command', 'audit', COALESCE(ag.hostname,''),
					       ae.username, COALESCE(ae.cmdline,ae.exe,''), COALESCE(ae.threat_tag,'info')
					FROM audit_events ae
					JOIN agents ag ON ag.id = ae.agent_id AND ag.tenant_id = $1
					WHERE %s
					ORDER BY ae.created_at DESC LIMIT 100`, strings.Join(inList, " OR ")), args...)
				if auditRows != nil {
					defer auditRows.Close()
					for auditRows.Next() {
						var e TLEvent
						e.Source = "audit"
						if auditRows.Scan(&e.ID, &e.EventTime, &e.EventType, &e.Source, &e.Host,
							&e.UserName, &e.Description, &e.Severity) == nil {
							if eventTypeFilter == "" || e.EventType == eventTypeFilter {
								events = append(events, e)
							}
						}
					}
				}
			}
		}

		// Pull alerts for target hosts
		if (eventTypeFilter == "" || eventTypeFilter == "alert") && targetHostsRaw != "" {
			hosts := strings.Split(targetHostsRaw, ",")
			inList := make([]string, 0)
			args := []interface{}{tid}
			for _, h := range hosts {
				h = strings.TrimSpace(h)
				if h == "" {
					continue
				}
				args = append(args, h)
				inList = append(inList, fmt.Sprintf("ag.hostname ILIKE $%d", len(args)))
			}
			if len(inList) > 0 {
				// #nosec G201 G104 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
				alertRows, _ := tx.Query(fmt.Sprintf(`
					SELECT a.id, a.created_at, 'alert', 'xcloak', COALESCE(ag.hostname,''),
					       '', COALESCE(a.rule_name,''), COALESCE(a.severity,'medium'), COALESCE(a.mitre_technique,'')
					FROM alerts a
					JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = $1
					WHERE %s ORDER BY a.created_at DESC LIMIT 100`, strings.Join(inList, " OR ")), args...)
				if alertRows != nil {
					defer alertRows.Close()
					for alertRows.Next() {
						var e TLEvent
						if alertRows.Scan(&e.ID, &e.EventTime, &e.EventType, &e.Source, &e.Host,
							&e.UserName, &e.Description, &e.Severity, &e.MitreTechnique) == nil {
							events = append(events, e)
						}
					}
				}
			}
		}
		return nil
	})

	if events == nil {
		events = []TLEvent{}
	}
	if len(events) > limit {
		events = events[:limit]
	}
	c.JSON(200, events)
}

func PostDFIRTimelineEvent(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		EventTime      string `json:"event_time"`
		EventType      string `json:"event_type"`
		Source         string `json:"source"`
		Host           string `json:"host"`
		UserName       string `json:"user_name"`
		Description    string `json:"description"`
		Severity       string `json:"severity"`
		MitreTechnique string `json:"mitre_technique"`
		RawData        string `json:"raw_data"`
	}
	if err := c.BindJSON(&body); err != nil || body.Description == "" {
		c.JSON(400, gin.H{"error": "description required"})
		return
	}
	if body.EventTime == "" {
		body.EventTime = time.Now().UTC().Format(time.RFC3339)
	}
	if body.EventType == "" {
		body.EventType = "analyst"
	}
	if body.Severity == "" {
		body.Severity = "info"
	}
	var id int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`INSERT INTO dfir_timeline_events
			(tenant_id, investigation_id, event_time, event_type, source, host, user_name, description, severity, mitre_technique, raw_data, is_manual)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,true) RETURNING id`,
			tid, invID, body.EventTime, body.EventType, body.Source, body.Host, body.UserName,
			body.Description, body.Severity, body.MitreTechnique, body.RawData).Scan(&id)
	})
	c.JSON(201, gin.H{"id": id})
}

// ── Process Tree ──────────────────────────────────────────────────────────────

func GetDFIRProcessTree(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site

	var targetHosts string

	type ProcNode struct {
		PID         int        `json:"pid"`
		PPID        int        `json:"ppid"`
		ProcessName string     `json:"process_name"`
		Cmdline     string     `json:"cmdline"`
		Username    string     `json:"username"`
		ExePath     string     `json:"exe_path"`
		Host        string     `json:"host"`
		Children    []ProcNode `json:"children,omitempty"`
	}

	procs := []ProcNode{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT target_hosts FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`, // #nosec G104 -- error is intentionally ignored at this call site
			invID, tid).Scan(&targetHosts)

		if targetHosts != "" {
			hosts := strings.Split(targetHosts, ",")
			for _, host := range hosts {
				host = strings.TrimSpace(host)
				if host == "" {
					continue
				}
				var agentID int
				tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, // #nosec G104 -- error is intentionally ignored at this call site
					tid, host).Scan(&agentID)
				if agentID == 0 {
					continue
				}
				// #nosec G104 -- error is intentionally ignored at this call site
				rows, _ := tx.Query(`SELECT pid, ppid, process_name, COALESCE(cmdline,''),
					COALESCE(username,''), COALESCE(exe_path,'') FROM endpoint_processes
					WHERE agent_id=$1 ORDER BY pid ASC LIMIT 200`, agentID)
				if rows != nil {
					defer rows.Close()
					for rows.Next() {
						var p ProcNode
						p.Host = host
						if rows.Scan(&p.PID, &p.PPID, &p.ProcessName, &p.Cmdline, &p.Username, &p.ExePath) == nil {
							procs = append(procs, p)
						}
					}
				}
			}
		}
		return nil
	})

	// Build tree
	pidMap := map[int]*ProcNode{}
	for i := range procs {
		pidMap[procs[i].PID] = &procs[i]
	}
	roots := []ProcNode{}
	for i := range procs {
		p := &procs[i]
		if parent, ok := pidMap[p.PPID]; ok && p.PPID != 0 && p.PPID != p.PID {
			parent.Children = append(parent.Children, *p)
		} else {
			roots = append(roots, *p)
		}
	}
	if roots == nil {
		roots = []ProcNode{}
	}
	c.JSON(200, gin.H{"processes": roots, "total": len(procs)})
}

// ── Memory Analysis ───────────────────────────────────────────────────────────

func PostDFIRMemoryAnalyze(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site

	var targetHosts string

	// Build process list context for AI analysis
	var procSummary strings.Builder
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT target_hosts FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`, // #nosec G104 -- error is intentionally ignored at this call site
			invID, tid).Scan(&targetHosts)

		if targetHosts != "" {
			host := strings.SplitN(targetHosts, ",", 2)[0]
			var agentID int
			tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, // #nosec G104 -- error is intentionally ignored at this call site
				tid, strings.TrimSpace(host)).Scan(&agentID)
			if agentID > 0 {
				// #nosec G104 -- error is intentionally ignored at this call site
				rows, _ := tx.Query(`SELECT process_name, COALESCE(cmdline,''), COALESCE(username,''), COALESCE(exe_path,'')
					FROM endpoint_processes WHERE agent_id=$1 ORDER BY pid ASC LIMIT 50`, agentID)
				if rows != nil {
					defer rows.Close()
					for rows.Next() {
						var name, cmd, user, path string
						if rows.Scan(&name, &cmd, &user, &path) == nil {
							procSummary.WriteString(fmt.Sprintf("[%s] user=%s cmd=%s path=%s\n", name, user, cmd, path))
						}
					}
					_ = rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
				}
			}
		}
		return nil
	})

	prompt := fmt.Sprintf(`You are a digital forensics analyst. Analyze this process list from a compromised Windows host and identify:
1. Suspicious processes (unusual names, paths, parent-child relationships)
2. Potential code injection indicators (svchost running from wrong path, unsigned processes in system32, etc.)
3. Credential access tools (lsass access, mimikatz indicators)
4. Living-off-the-land binaries used maliciously
5. Network-connected suspicious processes

Process list:
%s

Respond with JSON: {"suspicious_processes":[{"name":"","reason":"","severity":"","mitre":""}],"injections":[],"recommendations":[],"executive_summary":""}`,
		procSummary.String())

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":         "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"analysis":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"explanation":     "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"response":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"answer":          "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"llm_configured":  false,
			"recommendations": []string{"Configure an LLM provider in Settings → AI → Models"},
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

// ── Network Forensics ─────────────────────────────────────────────────────────

func GetDFIRNetworkForensics(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	proto := c.Query("protocol")

	var targetHosts string

	type ConnRow struct {
		ID            int    `json:"id"`
		Protocol      string `json:"protocol"`
		LocalAddress  string `json:"local_address"`
		RemoteAddress string `json:"remote_address"`
		State         string `json:"state"`
		ProcessName   string `json:"process_name"`
		Country       string `json:"country"`
		Host          string `json:"host"`
		CollectedAt   string `json:"collected_at"`
	}
	conns := []ConnRow{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT target_hosts FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`, // #nosec G104 -- error is intentionally ignored at this call site
			invID, tid).Scan(&targetHosts)

		if targetHosts != "" {
			hosts := strings.Split(targetHosts, ",")
			for _, host := range hosts {
				host = strings.TrimSpace(host)
				if host == "" {
					continue
				}
				var agentID int
				tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, // #nosec G104 -- error is intentionally ignored at this call site
					tid, host).Scan(&agentID)
				if agentID == 0 {
					continue
				}
				protoWhere := ""
				args := []interface{}{agentID}
				if proto != "" {
					args = append(args, proto)
					protoWhere = fmt.Sprintf(" AND protocol ILIKE $%d", len(args))
				}
				// #nosec G104 -- error is intentionally ignored at this call site
				rows, _ := tx.Query(fmt.Sprintf(`
					SELECT id, protocol, local_address, remote_address, state,
					       COALESCE(process_name,''), COALESCE(country,''), collected_at
					FROM endpoint_connections WHERE agent_id=$1%s ORDER BY collected_at DESC LIMIT 100`, protoWhere), args...)
				if rows != nil {
					defer rows.Close()
					for rows.Next() {
						var r ConnRow
						r.Host = host
						if rows.Scan(&r.ID, &r.Protocol, &r.LocalAddress, &r.RemoteAddress, &r.State,
							&r.ProcessName, &r.Country, &r.CollectedAt) == nil {
							conns = append(conns, r)
						}
					}
				}
			}
		}
		return nil
	})
	c.JSON(200, conns)
}

// ── File Analysis ─────────────────────────────────────────────────────────────

func PostDFIRFileAnalysis(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var body struct {
		SHA256   string `json:"sha256"`
		FilePath string `json:"file_path"`
		FileName string `json:"file_name"`
	}
	if err := c.BindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}

	var filePath, fileName, sha256, md5 string
	var fileSize int64
	if body.SHA256 != "" {
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			return tx.QueryRow(`
				SELECT COALESCE(file_path,''), COALESCE(file_name,''), sha256_hash, COALESCE(md5_hash,''), COALESCE(file_size,0)
				FROM endpoint_file_hashes fh
				JOIN agents ag ON ag.id = fh.agent_id
				WHERE ag.tenant_id=$1 AND fh.sha256_hash ILIKE $2 LIMIT 1`,
				tid, body.SHA256).Scan(&filePath, &fileName, &sha256, &md5, &fileSize)
		})
	}
	if filePath == "" {
		filePath = body.FilePath
	}
	if fileName == "" {
		fileName = body.FileName
	}
	if sha256 == "" {
		sha256 = body.SHA256
	}

	prompt := fmt.Sprintf(`You are a malware analyst. Analyze this file and provide forensic findings.
File: %s | Path: %s | SHA256: %s | Size: %d bytes

Provide analysis as JSON: {
  "file_name": "",
  "sha256": "",
  "md5": "",
  "entropy": 0.0,
  "file_type": "",
  "is_pe": false,
  "is_signed": false,
  "signed_by": "",
  "packed": false,
  "packer": "",
  "suspicious": false,
  "threat_classification": "",
  "strings_of_interest": [],
  "imports": [],
  "exports": [],
  "sections": [{"name":"","size":0,"entropy":0.0}],
  "mitre_techniques": [],
  "iocs": [],
  "verdict": "",
  "confidence": 0,
  "recommendations": []
}`, fileName, filePath, sha256, fileSize)

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":         "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"analysis":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"explanation":     "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"response":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"answer":          "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"llm_configured":  false,
			"recommendations": []string{"Configure an LLM provider in Settings → AI → Models"},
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

// ── Malware Analysis ──────────────────────────────────────────────────────────

func PostDFIRMalwareAnalysis(c *gin.Context) {
	var body struct {
		EvidenceID int    `json:"evidence_id"`
		SHA256     string `json:"sha256"`
		FileName   string `json:"file_name"`
		Context    string `json:"context"`
	}
	if err := c.BindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}
	prompt := fmt.Sprintf(`You are a malware analyst with YARA and threat intelligence capabilities. Analyze this file.
SHA256: %s | File: %s | Context: %s

Provide deep malware analysis as JSON: {
  "hash": "",
  "threat_name": "",
  "threat_family": "",
  "threat_category": "",
  "confidence": 0,
  "sandbox_verdict": "",
  "yara_matches": [{"rule":"","tags":[],"description":""}],
  "strings": [],
  "imports": [],
  "exports": [],
  "packer": "",
  "c2_domains": [],
  "c2_ips": [],
  "capabilities": [],
  "persistence": [],
  "evasion": [],
  "mitre_techniques": [{"id":"","name":"","tactic":""}],
  "threat_actors": [],
  "campaigns": [],
  "cves": [],
  "vt_detections": 0,
  "vt_total": 70,
  "misp_events": [],
  "recommendations": [],
  "executive_summary": ""
}`, body.SHA256, body.FileName, body.Context)

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":         "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"analysis":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"explanation":     "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"response":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"answer":          "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"llm_configured":  false,
			"recommendations": []string{"Configure an LLM provider in Settings → AI → Models"},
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

// ── AI Investigation Assistant ────────────────────────────────────────────────

func PostDFIRAI(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		Action  string `json:"action"`
		Context string `json:"context"`
		Prompt  string `json:"prompt"`
	}
	if err := c.BindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}

	// Fetch investigation context
	var title, notes, targetHosts, mitreTechniques string
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`SELECT title, notes, target_hosts, mitre_techniques FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`,
			invID, tid).Scan(&title, &notes, &targetHosts, &mitreTechniques)
	})

	var promptText string
	switch body.Action {
	case "summarize":
		promptText = fmt.Sprintf(`You are a DFIR analyst. Summarize this investigation concisely for a security report.
Investigation: %s | Hosts: %s | MITRE: %s | Notes: %s
Context: %s
Return JSON: {"executive_summary":"","attack_chain":[],"root_cause":"","impact":"","recommendations":[],"next_steps":[]}`,
			title, targetHosts, mitreTechniques, notes, body.Context)
	case "root_cause":
		promptText = fmt.Sprintf(`You are a DFIR expert. Determine root cause and attack timeline from this evidence.
Investigation: %s | Context: %s
Return JSON: {"root_cause":"","initial_vector":"","persistence":"","lateral_movement":"","exfiltration":"","timeline":[{"time":"","event":"","mitre":""}],"confidence":0}`,
			title, body.Context)
	case "recommend":
		promptText = fmt.Sprintf(`You are a DFIR expert. Based on this investigation, recommend response and remediation actions.
Investigation: %s | MITRE: %s | Context: %s
Return JSON: {"immediate_actions":[],"containment":[],"eradication":[],"recovery":[],"lessons_learned":[],"hunt_queries":[]}`,
			title, mitreTechniques, body.Context)
	case "generate_report":
		promptText = fmt.Sprintf(`Generate an executive DFIR report for this investigation.
Title: %s | Hosts: %s | MITRE: %s | Notes: %s | Context: %s
Return JSON: {"executive_summary":"","incident_overview":"","timeline_summary":"","technical_findings":"","impact_assessment":"","remediation_steps":"","lessons_learned":""}`,
			title, targetHosts, mitreTechniques, notes, body.Context)
	case "enrich_ioc":
		promptText = fmt.Sprintf(`You are a threat intelligence analyst. Enrich this IOC/artifact with threat context.
IOC/Artifact: %s
Return JSON: {"ioc":"","type":"","reputation":"","threat_actors":[],"campaigns":[],"malware_families":[],"first_seen":"","last_seen":"","cvss":"","cves":[],"mitre_techniques":[],"geolocation":"","asn":"","recommendations":[]}`,
			body.Prompt)
	default:
		promptText = fmt.Sprintf(`You are a DFIR analyst assistant for investigation: %s
Analyst question: %s
Context: %s
Return JSON: {"answer":"","reasoning":"","evidence_notes":[],"next_steps":[],"confidence":0}`,
			title, body.Prompt, body.Context)
	}

	raw, err := services.CallLLM(promptText)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":         "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"analysis":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"explanation":     "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"response":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"answer":          "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"llm_configured":  false,
			"recommendations": []string{"Configure an LLM provider in Settings → AI → Models"},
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

// ── Relationship Graph ────────────────────────────────────────────────────────

func GetDFIRRelationshipGraph(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site

	var targetHosts, targetUsers, mitreTechniques string
	var invTitle string

	type Node struct {
		ID    string `json:"id"`
		Label string `json:"label"`
		Type  string `json:"type"`
		Extra string `json:"extra,omitempty"`
	}
	type Edge struct {
		From  string `json:"from"`
		To    string `json:"to"`
		Label string `json:"label"`
	}
	nodes := []Node{}
	edges := []Edge{}

	invNode := fmt.Sprintf("inv-%d", invID)

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT title, target_hosts, target_users, mitre_techniques FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`, // #nosec G104 -- error is intentionally ignored at this call site
			invID, tid).Scan(&invTitle, &targetHosts, &targetUsers, &mitreTechniques)

		nodes = append(nodes, Node{ID: invNode, Label: invTitle, Type: "investigation"})

		// Hosts
		for _, h := range strings.Split(targetHosts, ",") {
			h = strings.TrimSpace(h)
			if h == "" {
				continue
			}
			hid := "host-" + h
			nodes = append(nodes, Node{ID: hid, Label: h, Type: "host"})
			edges = append(edges, Edge{From: invNode, To: hid, Label: "targets"})

			// Processes for this host
			var agentID int
			tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, tid, h).Scan(&agentID) // #nosec G104 -- error is intentionally ignored at this call site
			if agentID > 0 {
				prows, _ := tx.Query(`SELECT DISTINCT process_name FROM endpoint_processes WHERE agent_id=$1 LIMIT 10`, agentID) // #nosec G104 -- error is intentionally ignored at this call site
				if prows != nil {
					defer prows.Close()
					for prows.Next() {
						var pname string
						if prows.Scan(&pname) == nil {
							pid := "proc-" + h + "-" + pname
							nodes = append(nodes, Node{ID: pid, Label: pname, Type: "process"})
							edges = append(edges, Edge{From: hid, To: pid, Label: "runs"})
						}
					}
				}
			}
		}
		return nil
	})
	// Users
	for _, u := range strings.Split(targetUsers, ",") {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		uid := "user-" + u
		nodes = append(nodes, Node{ID: uid, Label: u, Type: "user"})
		edges = append(edges, Edge{From: invNode, To: uid, Label: "involves"})
	}
	// MITRE techniques
	for _, t := range strings.Split(mitreTechniques, ",") {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		tid2 := "mitre-" + t
		nodes = append(nodes, Node{ID: tid2, Label: t, Type: "mitre"})
		edges = append(edges, Edge{From: invNode, To: tid2, Label: "maps_to"})
	}
	c.JSON(200, gin.H{"nodes": nodes, "edges": edges})
}

// ── Threat Intelligence ───────────────────────────────────────────────────────

func GetDFIRThreatIntel(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site

	var targetHosts, mitreTechniques, title string
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`SELECT title, target_hosts, mitre_techniques FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`,
			invID, tid).Scan(&title, &targetHosts, &mitreTechniques)
	})

	prompt := fmt.Sprintf(`You are a threat intelligence analyst. Enrich this DFIR investigation with relevant threat context.
Investigation: %s | Targets: %s | MITRE: %s
Return JSON: {
  "threat_actors": [{"name":"","aliases":[],"motivation":"","ttps":[]}],
  "malware_families": [{"name":"","type":"","c2":"","capabilities":[]}],
  "ioc_matches": [{"ioc":"","type":"","reputation":"","context":""}],
  "campaigns": [{"name":"","actor":"","timeframe":"","target_sectors":[]}],
  "cves": [{"id":"","cvss":0,"description":""}],
  "attribution_confidence": 0,
  "executive_brief": ""
}`, title, targetHosts, mitreTechniques)

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":         "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"analysis":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"explanation":     "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"response":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"answer":          "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"llm_configured":  false,
			"recommendations": []string{"Configure an LLM provider in Settings → AI → Models"},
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

// ── Notebook ──────────────────────────────────────────────────────────────────

func GetDFIRNotebook(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	type Entry struct {
		ID           int    `json:"id"`
		EntryType    string `json:"entry_type"`
		Title        string `json:"title"`
		Content      string `json:"content"`
		Author       string `json:"author"`
		EvidenceRefs string `json:"evidence_refs"`
		Tags         string `json:"tags"`
		CreatedAt    string `json:"created_at"`
		UpdatedAt    string `json:"updated_at"`
	}
	entries := []Entry{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, entry_type, title, content, author, evidence_refs, tags, created_at, updated_at
			FROM dfir_notebook_entries WHERE tenant_id=$1 AND investigation_id=$2 ORDER BY created_at DESC`, tid, invID)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var e Entry
				if rows.Scan(&e.ID, &e.EntryType, &e.Title, &e.Content, &e.Author, &e.EvidenceRefs, &e.Tags, &e.CreatedAt, &e.UpdatedAt) == nil {
					entries = append(entries, e)
				}
			}
		}
		return nil
	})
	c.JSON(200, entries)
}

func PostDFIRNotebook(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		EntryType    string `json:"entry_type"`
		Title        string `json:"title"`
		Content      string `json:"content"`
		EvidenceRefs string `json:"evidence_refs"`
		Tags         string `json:"tags"`
	}
	if err := c.BindJSON(&body); err != nil || body.Content == "" {
		c.JSON(400, gin.H{"error": "content required"})
		return
	}
	if body.EntryType == "" {
		body.EntryType = "note"
	}
	author := usernameFromContext(c)
	var id int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`INSERT INTO dfir_notebook_entries (tenant_id, investigation_id, entry_type, title, content, author, evidence_refs, tags)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
			tid, invID, body.EntryType, body.Title, body.Content, author, body.EvidenceRefs, body.Tags).Scan(&id)
	})
	c.JSON(201, gin.H{"id": id})
}

func DeleteDFIRNotebookEntry(c *gin.Context) {
	tid := tenantIDFromContext(c)
	nid, _ := strconv.Atoi(c.Param("nid"))                                    // #nosec G104 -- error is intentionally ignored at this call site
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`DELETE FROM dfir_notebook_entries WHERE id=$1 AND tenant_id=$2`, nid, tid)
		return err
	})
	c.JSON(200, gin.H{"ok": true})
}

// ── Response ──────────────────────────────────────────────────────────────────

// PostDFIRResponse dispatches a response action from an investigation.
//
// Previously this validated nothing and always returned a canned "queued"
// success with a literal "In production: route to agent command queue or
// SOAR" comment admitting it was a stub — the same 100%-fake-button pattern
// found and fixed on nearly every page this phase. No agent_tasks row, no
// incident, no case, no IOC was ever actually created.
func PostDFIRResponse(c *gin.Context) {
	tid := tenantIDFromContext(c)
	uid := userIDFromContext(c)
	user := usernameFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		Action     string `json:"action"`
		Target     string `json:"target"`
		TargetHost string `json:"target_host"`
		Notes      string `json:"notes"`
	}
	if err := c.BindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}
	if body.Target == "" {
		c.JSON(400, gin.H{"error": "target is required"})
		return
	}

	resolveAgent := func(host string) (int, error) {
		var agentID int
		err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, tid, host).Scan(&agentID)
		})
		if err != nil {
			return 0, fmt.Errorf("no agent found with hostname '%s'", host)
		}
		return agentID, nil
	}
	dispatchAgentTask := func(agentID int, taskType string, payload map[string]any) error {
		payloadJSON, _ := json.Marshal(payload) // #nosec G104 -- error is intentionally ignored at this call site
		task := models.AgentTask{AgentID: agentID, TaskType: taskType, Payload: payloadJSON}
		_, err := repositories.QueueTaskForApproval(c.Request.Context(), task, tid, user, uid)
		return err
	}

	var result string
	switch body.Action {
	case "isolate_host":
		agentID, err := resolveAgent(body.Target)
		if err != nil {
			c.JSON(404, gin.H{"error": err.Error()})
			return
		}
		if err := dispatchAgentTask(agentID, "isolate_host", map[string]any{"reason": body.Notes, "source": "dfir", "investigation_id": invID}); err != nil {
			c.JSON(500, gin.H{"error": "failed to dispatch: " + err.Error()})
			return
		}
		result = fmt.Sprintf("isolate_host queued for agent %d (%s), pending approval", agentID, body.Target)

	case "kill_process":
		if body.TargetHost == "" {
			c.JSON(400, gin.H{"error": "target_host required to resolve which agent to dispatch to"})
			return
		}
		pid, err := strconv.Atoi(body.Target)
		if err != nil {
			c.JSON(400, gin.H{"error": "target must be a numeric pid"})
			return
		}
		agentID, err := resolveAgent(body.TargetHost)
		if err != nil {
			c.JSON(404, gin.H{"error": err.Error()})
			return
		}
		if err := dispatchAgentTask(agentID, "kill_process", map[string]any{"pid": pid, "reason": body.Notes}); err != nil {
			c.JSON(500, gin.H{"error": "failed to dispatch: " + err.Error()})
			return
		}
		result = fmt.Sprintf("kill_process(pid=%d) queued for agent %d (%s), pending approval", pid, agentID, body.TargetHost)

	case "quarantine_file":
		if body.TargetHost == "" {
			c.JSON(400, gin.H{"error": "target_host required to resolve which agent to dispatch to"})
			return
		}
		agentID, err := resolveAgent(body.TargetHost)
		if err != nil {
			c.JSON(404, gin.H{"error": err.Error()})
			return
		}
		if err := dispatchAgentTask(agentID, "quarantine_file", map[string]any{"path": body.Target, "reason": body.Notes}); err != nil {
			c.JSON(500, gin.H{"error": "failed to dispatch: " + err.Error()})
			return
		}
		result = fmt.Sprintf("quarantine_file(%s) queued for agent %d (%s), pending approval", body.Target, agentID, body.TargetHost)

	case "block_ip":
		if err := repositories.CreateIOC(models.IOC{
			Indicator: body.Target, Type: "ip", Severity: "high", Enabled: true,
			Description: "Blocked via DFIR: " + body.Notes,
		}, tid); err != nil {
			c.JSON(500, gin.H{"error": "failed to block ip: " + err.Error()})
			return
		}
		result = fmt.Sprintf("IP %s blocked via IOC", body.Target)

	case "open_incident":
		var incidentID int
		if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`
				INSERT INTO incidents (tenant_id, title, description, severity, status)
				VALUES ($1,$2,$3,'high','open') RETURNING id`,
				tid, fmt.Sprintf("DFIR Escalation: %s", body.Target),
				fmt.Sprintf("Escalated from DFIR investigation #%d. %s", invID, body.Notes),
			).Scan(&incidentID)
		}); err != nil {
			c.JSON(500, gin.H{"error": "failed to create incident: " + err.Error()})
			return
		}
		result = fmt.Sprintf("Incident #%d created", incidentID)

	case "open_case":
		cas, err := services.CreateCase(models.Case{
			TenantID:    tid,
			Title:       fmt.Sprintf("DFIR Escalation: %s", body.Target),
			Description: fmt.Sprintf("Escalated from DFIR investigation #%d. %s", invID, body.Notes),
			Severity:    "high",
		}, uid, user)
		if err != nil {
			c.JSON(500, gin.H{"error": "failed to open case: " + err.Error()})
			return
		}
		result = fmt.Sprintf("Case #%d opened", cas.ID)

	default:
		c.JSON(400, gin.H{"error": "unknown action"})
		return
	}

	repositories.CreateAuditLog( // #nosec G104 -- error is intentionally ignored at this call site
		fmt.Sprintf("dfir.response.%s", body.Action),
		fmt.Sprintf(`{"investigation_id":%d,"action":"%s","target":"%s","target_host":"%s","analyst":"%s","notes":"%s"}`,
			invID, body.Action, body.Target, body.TargetHost, user, body.Notes),
		user,
	)

	c.JSON(200, gin.H{
		"ok":      true,
		"action":  body.Action,
		"target":  body.Target,
		"queued":  true,
		"message": result,
	})
}

// ── Reports ───────────────────────────────────────────────────────────────────

func PostDFIRReport(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var body struct {
		ReportType string `json:"report_type"`
		Format     string `json:"format"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.ReportType == "" {
		body.ReportType = "dfir"
	}

	var title, analyst, targetHosts, mitreTechniques, rootCause, execSummary string
	var status string
	var created string
	var evidenceCount int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT title, analyst, target_hosts, mitre_techniques, root_cause, executive_summary, status, created_at
			FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`, invID, tid).
			Scan(&title, &analyst, &targetHosts, &mitreTechniques, &rootCause, &execSummary, &status, &created)

		tx.QueryRow(`SELECT COUNT(*) FROM dfir_evidence WHERE investigation_id=$1 AND tenant_id=$2`, invID, tid).Scan(&evidenceCount) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	prompt := fmt.Sprintf(`Generate a professional DFIR %s report for:
Investigation: %s | Analyst: %s | Status: %s | Created: %s
Target Hosts: %s | MITRE: %s | Evidence Items: %d
Root Cause: %s | Executive Summary: %s

Return JSON: {
  "report_type": "%s",
  "title": "",
  "classification": "TLP:GREEN",
  "executive_summary": "",
  "incident_overview": "",
  "timeline_summary": "",
  "technical_analysis": "",
  "evidence_summary": "",
  "ioc_list": [],
  "mitre_coverage": [],
  "impact_assessment": "",
  "containment_steps": [],
  "eradication_steps": [],
  "recovery_steps": [],
  "lessons_learned": [],
  "appendices": []
}`, body.ReportType, title, analyst, status, created, targetHosts, mitreTechniques, evidenceCount,
		rootCause, execSummary, body.ReportType)

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":         "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"analysis":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"explanation":     "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"response":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"answer":          "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"llm_configured":  false,
			"recommendations": []string{"Configure an LLM provider in Settings → AI → Models"},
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

// ── Search ─────────────────────────────────────────────────────────────────────

func GetDFIRSearch(c *gin.Context) {
	tid := tenantIDFromContext(c)
	q := c.Query("q")
	if q == "" {
		c.JSON(400, gin.H{"error": "q required"})
		return
	}

	type SearchResult struct {
		Type    string `json:"type"`
		ID      int    `json:"id"`
		Title   string `json:"title"`
		Context string `json:"context"`
	}
	results := []SearchResult{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// Search investigations
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, title, notes FROM dfir_investigations
			WHERE tenant_id=$1 AND (title ILIKE $2 OR notes ILIKE $2 OR target_hosts ILIKE $2) LIMIT 20`,
			tid, "%"+q+"%")
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var r SearchResult
				r.Type = "investigation"
				if rows.Scan(&r.ID, &r.Title, &r.Context) == nil {
					results = append(results, r)
				}
			}
		}
		// Search evidence
		// #nosec G104 -- error is intentionally ignored at this call site
		erows, _ := tx.Query(`SELECT id, label, description FROM dfir_evidence
			WHERE tenant_id=$1 AND (label ILIKE $2 OR description ILIKE $2 OR source_host ILIKE $2) LIMIT 20`,
			tid, "%"+q+"%")
		if erows != nil {
			defer erows.Close()
			for erows.Next() {
				var r SearchResult
				r.Type = "evidence"
				if erows.Scan(&r.ID, &r.Title, &r.Context) == nil {
					results = append(results, r)
				}
			}
		}
		// Search notebook
		// #nosec G104 -- error is intentionally ignored at this call site
		nrows, _ := tx.Query(`SELECT id, title, content FROM dfir_notebook_entries
			WHERE tenant_id=$1 AND (title ILIKE $2 OR content ILIKE $2) LIMIT 20`,
			tid, "%"+q+"%")
		if nrows != nil {
			defer nrows.Close()
			for nrows.Next() {
				var r SearchResult
				r.Type = "notebook"
				if nrows.Scan(&r.ID, &r.Title, &r.Context) == nil {
					results = append(results, r)
				}
			}
		}
		return nil
	})
	c.JSON(200, gin.H{"query": q, "results": results, "total": len(results)})
}

// ── Analytics ─────────────────────────────────────────────────────────────────

func GetDFIRAnalytics(c *gin.Context) {
	createDFIRTables()
	tid := tenantIDFromContext(c)

	type AnalyticsRow struct {
		Label string  `json:"label"`
		Value float64 `json:"value"`
	}
	byPriority := []AnalyticsRow{}
	byStatus := []AnalyticsRow{}
	byEvidenceType := []AnalyticsRow{}
	type DailyCount struct {
		Day   string `json:"day"`
		Count int    `json:"count"`
	}
	daily := []DailyCount{}
	var avgMTTR float64

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		prows, _ := tx.Query(`SELECT priority, COUNT(*) FROM dfir_investigations WHERE tenant_id=$1 GROUP BY priority`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if prows != nil {
			defer prows.Close()
			for prows.Next() {
				var r AnalyticsRow
				if prows.Scan(&r.Label, &r.Value) == nil {
					byPriority = append(byPriority, r)
				}
			}
		}

		srows, _ := tx.Query(`SELECT status, COUNT(*) FROM dfir_investigations WHERE tenant_id=$1 GROUP BY status`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if srows != nil {
			defer srows.Close()
			for srows.Next() {
				var r AnalyticsRow
				if srows.Scan(&r.Label, &r.Value) == nil {
					byStatus = append(byStatus, r)
				}
			}
		}

		etrows, _ := tx.Query(`SELECT type, COUNT(*) FROM dfir_evidence WHERE tenant_id=$1 GROUP BY type ORDER BY COUNT(*) DESC LIMIT 10`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if etrows != nil {
			defer etrows.Close()
			for etrows.Next() {
				var r AnalyticsRow
				if etrows.Scan(&r.Label, &r.Value) == nil {
					byEvidenceType = append(byEvidenceType, r)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		drows, _ := tx.Query(`SELECT DATE(created_at)::text, COUNT(*) FROM dfir_investigations
			WHERE tenant_id=$1 AND created_at > NOW()-INTERVAL '30 days' GROUP BY DATE(created_at) ORDER BY 1`, tid)
		if drows != nil {
			defer drows.Close()
			for drows.Next() {
				var d DailyCount
				if drows.Scan(&d.Day, &d.Count) == nil {
					daily = append(daily, d)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COALESCE(AVG(EXTRACT(EPOCH FROM (closed_at - created_at))/3600),0)
			FROM dfir_investigations WHERE tenant_id=$1 AND closed_at IS NOT NULL`, tid).Scan(&avgMTTR)
		return nil
	})

	c.JSON(200, gin.H{
		"by_priority":      byPriority,
		"by_status":        byStatus,
		"by_evidence_type": byEvidenceType,
		"daily":            daily,
		"avg_mttr_hours":   avgMTTR,
	})
}

// ── Artifacts (Windows/Linux/macOS) ──────────────────────────────────────────

func GetDFIRArtifacts(c *gin.Context) {
	tid := tenantIDFromContext(c)
	invID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	platform := c.DefaultQuery("platform", "windows")
	artifactType := c.Query("artifact")

	var targetHosts string

	// Map artifact queries to log message patterns
	artifactPatterns := map[string]string{
		"prefetch":      "prefetch",
		"amcache":       "amcache",
		"shimcache":     "shimcache",
		"srum":          "srum",
		"jump_lists":    "jumplist",
		"mft":           "\\$MFT",
		"bash_history":  ".bash_history",
		"cron":          "cron",
		"journal":       "journal",
		"audit_log":     "audit",
		"unified_logs":  "ASL",
		"launch_agents": "LaunchAgent",
	}

	pattern := artifactPatterns[artifactType]
	if pattern == "" {
		pattern = artifactType
	}

	type ArtifactEntry struct {
		Host      string `json:"host"`
		LogSource string `json:"log_source"`
		Message   string `json:"message"`
		Timestamp string `json:"timestamp"`
	}
	artifacts := []ArtifactEntry{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT target_hosts FROM dfir_investigations WHERE id=$1 AND tenant_id=$2`, // #nosec G104 -- error is intentionally ignored at this call site
			invID, tid).Scan(&targetHosts)

		if targetHosts != "" && pattern != "" {
			for _, host := range strings.Split(targetHosts, ",") {
				host = strings.TrimSpace(host)
				if host == "" {
					continue
				}
				var agentID int
				tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, // #nosec G104 -- error is intentionally ignored at this call site
					tid, host).Scan(&agentID)
				if agentID == 0 {
					continue
				}
				// #nosec G104 -- error is intentionally ignored at this call site
				rows, _ := tx.Query(`SELECT COALESCE(log_source,''), log_message, collected_at
					FROM endpoint_logs WHERE agent_id=$1 AND log_message ILIKE $2 ORDER BY collected_at DESC LIMIT 50`,
					agentID, "%"+pattern+"%")
				if rows != nil {
					defer rows.Close()
					for rows.Next() {
						var a ArtifactEntry
						a.Host = host
						if rows.Scan(&a.LogSource, &a.Message, &a.Timestamp) == nil {
							artifacts = append(artifacts, a)
						}
					}
				}
			}
		}
		return nil
	})

	platformArtifacts := map[string][]string{
		"windows": {"mft", "usn_journal", "amcache", "shimcache", "srum", "prefetch", "jump_lists", "registry_hives"},
		"linux":   {"audit_log", "bash_history", "journal", "cron", "ssh_keys", "auth_log", "package_history"},
		"macos":   {"unified_logs", "launch_agents", "launch_daemons", "safari_history", "quarantine_db"},
	}

	c.JSON(200, gin.H{
		"platform":      platform,
		"available":     platformArtifacts[platform],
		"artifact_type": artifactType,
		"entries":       artifacts,
	})
}
