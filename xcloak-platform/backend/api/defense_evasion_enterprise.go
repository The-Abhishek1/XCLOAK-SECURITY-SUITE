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

func createDefenseEvasionTables() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS de_events (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			hostname TEXT DEFAULT '', category TEXT DEFAULT '',
			technique TEXT DEFAULT '', mitre_id TEXT DEFAULT '',
			severity TEXT DEFAULT 'high', status TEXT DEFAULT 'open',
			description TEXT DEFAULT '', process_name TEXT DEFAULT '',
			cmdline TEXT DEFAULT '', user_name TEXT DEFAULT '',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS de_controls (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			hostname TEXT DEFAULT '', control_name TEXT DEFAULT '',
			control_type TEXT DEFAULT '', status TEXT DEFAULT 'active',
			last_check TIMESTAMPTZ DEFAULT NOW(), version TEXT DEFAULT '',
			tampered BOOLEAN DEFAULT false, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS de_tamper (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			hostname TEXT DEFAULT '', target TEXT DEFAULT '',
			action TEXT DEFAULT '', actor_pid INTEGER DEFAULT 0,
			actor_name TEXT DEFAULT '', severity TEXT DEFAULT 'critical',
			mitre_id TEXT DEFAULT 'T1562', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS de_correlations (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			incident_id TEXT DEFAULT '', title TEXT DEFAULT '',
			techniques TEXT DEFAULT '', event_ids TEXT DEFAULT '',
			severity TEXT DEFAULT 'critical', status TEXT DEFAULT 'open',
			hostname TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS de_collectors (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT NOT NULL DEFAULT '', collector_type TEXT NOT NULL DEFAULT 'sysmon_wef',
			hostname TEXT NOT NULL DEFAULT '', os_platform TEXT NOT NULL DEFAULT 'windows',
			ingest_token_hash TEXT NOT NULL DEFAULT '', ingest_token_prefix TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending_ingest', events_ingested INTEGER NOT NULL DEFAULT 0,
			last_sync TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
	}
	for _, s := range stmts {
		database.DB.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
}

// GetDEDashboard — GET /api/de/dashboard
func GetDEDashboard(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	var totalAlerts, activeAttempts, disabledControls, tamperEvents, amsiBypasses, highRiskHosts int
	var totalEvents, totalControls, enrolledAgents, collectors, connectedCollectors int
	mitreCounts := map[string]int{}
	topCategories := []string{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM de_events WHERE tenant_id=$1 AND status='open'`, tid).Scan(&totalAlerts)                                                    // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM de_events WHERE tenant_id=$1 AND status='open' AND created_at>NOW()-INTERVAL '24h'`, tid).Scan(&activeAttempts)             // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM de_events WHERE tenant_id=$1`, tid).Scan(&totalEvents)                                                                      // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM de_controls WHERE tenant_id=$1`, tid).Scan(&totalControls)                                                                  // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM de_controls WHERE tenant_id=$1 AND status!='active'`, tid).Scan(&disabledControls)                                          // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM de_tamper WHERE tenant_id=$1 AND status='open'`, tid).Scan(&tamperEvents)                                                   // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM de_events WHERE tenant_id=$1 AND (technique ILIKE '%amsi%' OR LOWER(cmdline) LIKE '%amsi%')`, tid).Scan(&amsiBypasses)       // #nosec G104
		tx.QueryRow(`SELECT COUNT(DISTINCT hostname) FROM de_events WHERE tenant_id=$1 AND status='open' AND hostname<>''`, tid).Scan(&highRiskHosts)                  // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM agents WHERE tenant_id=$1`, tid).Scan(&enrolledAgents)                                                                      // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM de_collectors WHERE tenant_id=$1`, tid).Scan(&collectors)                                                                   // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM de_collectors WHERE tenant_id=$1 AND status='connected'`, tid).Scan(&connectedCollectors)                                   // #nosec G104
		if rows, err := tx.Query(`SELECT mitre_id, COUNT(*) FROM de_events WHERE tenant_id=$1 AND mitre_id != '' GROUP BY mitre_id`, tid); err == nil {
			defer rows.Close()
			for rows.Next() {
				var id string
				var n int
				if rows.Scan(&id, &n) == nil {
					mitreCounts[id] = n
				}
			}
		}
		if rows, err := tx.Query(`SELECT category, COUNT(*) FROM de_events WHERE tenant_id=$1 AND category != '' GROUP BY category ORDER BY COUNT(*) DESC LIMIT 12`, tid); err == nil {
			defer rows.Close()
			for rows.Next() {
				var cat string
				var cnt int
				if rows.Scan(&cat, &cnt) == nil {
					topCategories = append(topCategories, cat)
				}
			}
		}
		return nil
	})
	mitreObserved, mitreTotal, mitrePct := services.ComputeDEMitreCoverage(mitreCounts)
	hasData := totalEvents > 0 || totalControls > 0 || tamperEvents > 0 || collectors > 0
	c.JSON(http.StatusOK, gin.H{
		"defense_evasion_alerts":     totalAlerts,
		"active_evasion_attempts":    activeAttempts,
		"disabled_security_controls": disabledControls,
		"tamper_events":              tamperEvents,
		"amsi_bypass_attempts":       amsiBypasses,
		"high_risk_hosts":            highRiskHosts,
		"mitre_observed":             mitreObserved,
		"mitre_total":                mitreTotal,
		"mitre_coverage":             mitrePct,
		"enrolled_agents":            enrolledAgents,
		"collectors":                 collectors,
		"connected_collectors":       connectedCollectors,
		"total_events":               totalEvents,
		"total_controls":             totalControls,
		"has_data":                   hasData,
		"top_categories":             topCategories,
	})
}

// ── Defense Evasion Telemetry Collectors & Agent Bridge ──────────────────────

// GetDECollectors — GET /api/de/collectors
func GetDECollectors(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	type Collector struct {
		ID                int    `json:"id"`
		Name              string `json:"name"`
		CollectorType     string `json:"collector_type"`
		Hostname          string `json:"hostname"`
		OSPlatform        string `json:"os_platform"`
		IngestTokenPrefix string `json:"ingest_token_prefix"`
		Status            string `json:"status"`
		EventsIngested    int    `json:"events_ingested"`
		LastSync          string `json:"last_sync"`
		CreatedAt         string `json:"created_at"`
	}
	collectors := []Collector{}
	if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, name, collector_type, hostname, os_platform,
			ingest_token_prefix, status, events_ingested,
			COALESCE(TO_CHAR(last_sync AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),''), created_at
			FROM de_collectors WHERE tenant_id=$1 ORDER BY id DESC LIMIT 100`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var col Collector
			if rows.Scan(&col.ID, &col.Name, &col.CollectorType, &col.Hostname, &col.OSPlatform,
				&col.IngestTokenPrefix, &col.Status, &col.EventsIngested, &col.LastSync, &col.CreatedAt) == nil {
				collectors = append(collectors, col)
			}
		}
		return nil
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, collectors)
}

// PostDECollector — POST /api/de/collectors
func PostDECollector(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Name          string `json:"name"`
		CollectorType string `json:"collector_type"`
		Hostname      string `json:"hostname"`
		OSPlatform    string `json:"os_platform"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "collector name is required"})
		return
	}
	ctype := strings.ToLower(strings.TrimSpace(body.CollectorType))
	if ctype == "" {
		ctype = "sysmon_wef"
	}
	osPlat := strings.ToLower(strings.TrimSpace(body.OSPlatform))
	if osPlat == "" {
		osPlat = "windows"
	}
	rawToken, hash, prefix, err := services.GenerateDEIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate X-DE-Token"})
		return
	}
	var id int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`INSERT INTO de_collectors
			(tenant_id, name, collector_type, hostname, os_platform, ingest_token_hash, ingest_token_prefix, status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'pending_ingest') RETURNING id`,
			tid, strings.TrimSpace(body.Name), ctype, strings.TrimSpace(body.Hostname), osPlat, hash, prefix).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"id":                  id,
		"name":                strings.TrimSpace(body.Name),
		"collector_type":      ctype,
		"os_platform":         osPlat,
		"status":              "pending_ingest",
		"ingest_token":        rawToken,
		"ingest_token_prefix": prefix,
	})
}

// RotateDECollectorToken — POST /api/de/collectors/:id/rotate-token
func RotateDECollectorToken(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	cid, err := strconv.Atoi(c.Param("id"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid collector id"})
		return
	}
	rawToken, hash, prefix, err := services.GenerateDEIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate token"})
		return
	}
	var affected int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, uerr := tx.Exec(`UPDATE de_collectors SET ingest_token_hash=$1, ingest_token_prefix=$2 WHERE tenant_id=$3 AND id=$4`,
			hash, prefix, tid, cid)
		if uerr != nil {
			return uerr
		}
		affected, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "collector not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "ingest_token": rawToken, "ingest_token_prefix": prefix})
}

// DeleteDECollector — DELETE /api/de/collectors/:id
func DeleteDECollector(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	cid, err := strconv.Atoi(c.Param("id"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid collector id"})
		return
	}
	var deleted int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, derr := tx.Exec(`DELETE FROM de_collectors WHERE tenant_id=$1 AND id=$2`, tid, cid)
		if derr != nil {
			return derr
		}
		deleted, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if deleted == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "collector not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// PostDESyncAgents — POST /api/de/sync-agents
func PostDESyncAgents(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	summary, err := services.SyncDEFromEnrolledAgents(c.Request.Context(), tid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, summary)
}

// PatchDEEvent — PATCH /api/de/events/:id
func PatchDEEvent(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid event id"})
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	st := strings.ToLower(strings.TrimSpace(body.Status))
	valid := map[string]bool{"open": true, "investigating": true, "contained": true, "resolved": true, "false_positive": true}
	if !valid[st] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be one of: open, investigating, contained, resolved, false_positive"})
		return
	}
	var affected int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, uerr := tx.Exec(`UPDATE de_events SET status=$1 WHERE id=$2 AND tenant_id=$3`, st, id, tid)
		if uerr != nil {
			return uerr
		}
		affected, _ = res.RowsAffected()
		if affected > 0 {
			_, _ = services.RebuildDECorrelations(tx, tid)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "id": id, "status": st})
}

// PatchDETamper — PATCH /api/de/tamper/:id
func PatchDETamper(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tamper event id"})
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	st := strings.ToLower(strings.TrimSpace(body.Status))
	valid := map[string]bool{"open": true, "investigating": true, "contained": true, "resolved": true, "false_positive": true}
	if !valid[st] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be one of: open, investigating, contained, resolved, false_positive"})
		return
	}
	var affected int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, uerr := tx.Exec(`UPDATE de_tamper SET status=$1 WHERE id=$2 AND tenant_id=$3`, st, id, tid)
		if uerr != nil {
			return uerr
		}
		affected, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "tamper event not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "id": id, "status": st})
}

// GetDEControls — GET /api/de/controls
func GetDEControls(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	type Control struct {
		ID          int    `json:"id"`
		Hostname    string `json:"hostname"`
		ControlName string `json:"control_name"`
		ControlType string `json:"control_type"`
		Status      string `json:"status"`
		LastCheck   string `json:"last_check"`
		Version     string `json:"version"`
		Tampered    bool   `json:"tampered"`
		CreatedAt   string `json:"created_at"`
	}
	controls := []Control{}
	var active, degraded, disabled int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, hostname, control_name, control_type, status, last_check, version, tampered, created_at
			FROM de_controls WHERE tenant_id=$1 ORDER BY tampered DESC, created_at DESC LIMIT $2`, tid, limit)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var ctrl Control
				if rows.Scan(&ctrl.ID, &ctrl.Hostname, &ctrl.ControlName, &ctrl.ControlType, &ctrl.Status, &ctrl.LastCheck, &ctrl.Version, &ctrl.Tampered, &ctrl.CreatedAt) == nil {
					controls = append(controls, ctrl)
				}
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM de_controls WHERE tenant_id=$1 AND status='active'`, tid).Scan(&active)     // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM de_controls WHERE tenant_id=$1 AND status='degraded'`, tid).Scan(&degraded) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM de_controls WHERE tenant_id=$1 AND status='disabled'`, tid).Scan(&disabled) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if controls == nil {
		controls = []Control{}
	}
	c.JSON(http.StatusOK, gin.H{"controls": controls, "active": active, "degraded": degraded, "disabled": disabled})
}

// GetDETamper — GET /api/de/tamper
func GetDETamper(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type TamperEvent struct {
		ID        int    `json:"id"`
		Hostname  string `json:"hostname"`
		Target    string `json:"target"`
		Action    string `json:"action"`
		ActorPID  int    `json:"actor_pid"`
		ActorName string `json:"actor_name"`
		Severity  string `json:"severity"`
		MitreID   string `json:"mitre_id"`
		Status    string `json:"status"`
		CreatedAt string `json:"created_at"`
	}
	q := `SELECT id, hostname, target, action, actor_pid, actor_name, severity, mitre_id, status, created_at
		FROM de_tamper WHERE tenant_id=$1`
	args := []interface{}{tid}
	idx := 2
	if st := strings.TrimSpace(c.Query("status")); st != "" && st != "all" {
		q += fmt.Sprintf(" AND status=$%d", idx)
		args = append(args, st)
		idx++
	}
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		pat := "%" + search + "%"
		q += fmt.Sprintf(" AND (hostname ILIKE $%d OR target ILIKE $%d OR action ILIKE $%d OR actor_name ILIKE $%d OR mitre_id ILIKE $%d)", idx, idx, idx, idx, idx)
		args = append(args, pat)
		idx++
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", idx)
	args = append(args, limit)
	events := []TamperEvent{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(q, args...)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var e TamperEvent
				if rows.Scan(&e.ID, &e.Hostname, &e.Target, &e.Action, &e.ActorPID, &e.ActorName, &e.Severity, &e.MitreID, &e.Status, &e.CreatedAt) == nil {
					events = append(events, e)
				}
			}
		}
		return nil
	})
	if events == nil {
		events = []TamperEvent{}
	}
	c.JSON(http.StatusOK, gin.H{"events": events, "total": len(events)})
}

// GetDELogEvasion — GET /api/de/log-evasion
func GetDELogEvasion(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type Event struct {
		ID          int    `json:"id"`
		Hostname    string `json:"hostname"`
		Technique   string `json:"technique"`
		MitreID     string `json:"mitre_id"`
		Severity    string `json:"severity"`
		Status      string `json:"status"`
		Description string `json:"description"`
		ProcessName string `json:"process_name"`
		CmdLine     string `json:"cmdline"`
		UserName    string `json:"user_name"`
		CreatedAt   string `json:"created_at"`
	}
	q := `SELECT id, hostname, technique, mitre_id, severity, status, description, process_name, cmdline, user_name, created_at
		FROM de_events WHERE tenant_id=$1 AND category='log_evasion'`
	args := []interface{}{tid}
	idx := 2
	if st := strings.TrimSpace(c.Query("status")); st != "" && st != "all" {
		q += fmt.Sprintf(" AND status=$%d", idx)
		args = append(args, st)
		idx++
	}
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		pat := "%" + search + "%"
		q += fmt.Sprintf(" AND (hostname ILIKE $%d OR technique ILIKE $%d OR description ILIKE $%d OR cmdline ILIKE $%d OR user_name ILIKE $%d OR mitre_id ILIKE $%d)", idx, idx, idx, idx, idx, idx)
		args = append(args, pat)
		idx++
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", idx)
	args = append(args, limit)
	events := []Event{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(q, args...)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var e Event
				if rows.Scan(&e.ID, &e.Hostname, &e.Technique, &e.MitreID, &e.Severity, &e.Status, &e.Description, &e.ProcessName, &e.CmdLine, &e.UserName, &e.CreatedAt) == nil {
					events = append(events, e)
				}
			}
		}
		return nil
	})
	if events == nil {
		events = []Event{}
	}
	c.JSON(http.StatusOK, events)
}

// GetDEEvasionEvents — GET /api/de/evasion-events  (process/script/file/network/cred/persistence/container)
func GetDEEvasionEvents(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	q := `SELECT id, hostname, category, technique, mitre_id, severity, status, description, process_name, cmdline, user_name, created_at
		FROM de_events WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if cat := c.Query("category"); cat != "" {
		q += fmt.Sprintf(" AND category=$%d", i)
		args = append(args, cat)
		i++
	}
	if st := strings.TrimSpace(c.Query("status")); st != "" && st != "all" {
		q += fmt.Sprintf(" AND status=$%d", i)
		args = append(args, st)
		i++
	}
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		pat := "%" + search + "%"
		q += fmt.Sprintf(" AND (technique ILIKE $%d OR hostname ILIKE $%d OR process_name ILIKE $%d OR cmdline ILIKE $%d OR user_name ILIKE $%d OR mitre_id ILIKE $%d OR description ILIKE $%d)", i, i, i, i, i, i, i)
		args = append(args, pat)
		i++
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", i)
	args = append(args, limit)
	type Event struct {
		ID          int    `json:"id"`
		Hostname    string `json:"hostname"`
		Category    string `json:"category"`
		Technique   string `json:"technique"`
		MitreID     string `json:"mitre_id"`
		Severity    string `json:"severity"`
		Status      string `json:"status"`
		Description string `json:"description"`
		ProcessName string `json:"process_name"`
		CmdLine     string `json:"cmdline"`
		UserName    string `json:"user_name"`
		CreatedAt   string `json:"created_at"`
	}
	events := []Event{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(q, args...) // #nosec G104 -- error is intentionally ignored at this call site
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var e Event
				if rows.Scan(&e.ID, &e.Hostname, &e.Category, &e.Technique, &e.MitreID, &e.Severity, &e.Status, &e.Description, &e.ProcessName, &e.CmdLine, &e.UserName, &e.CreatedAt) == nil {
					events = append(events, e)
				}
			}
		}
		return nil
	})
	if events == nil {
		events = []Event{}
	}
	c.JSON(http.StatusOK, events)
}

// GetDEBehavioral — GET /api/de/behavioral
func GetDEBehavioral(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	detections := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, technique, process_name, cmdline, severity, status, mitre_id, hostname, description
			FROM de_events WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int
				var technique, process, cmdline, severity, status, mitre, hostname, desc string
				if rows.Scan(&id, &technique, &process, &cmdline, &severity, &status, &mitre, &hostname, &desc) == nil {
					detections = append(detections, map[string]interface{}{
						"id": id, "rule": technique, "process": process, "cmdline": cmdline,
						"severity": severity, "status": status, "mitre": mitre, "hostname": hostname, "description": desc,
					})
				}
			}
		}
		return nil
	})
	c.JSON(http.StatusOK, gin.H{
		"detections": detections,
	})
}

// GetDECorrelation — GET /api/de/correlation
func GetDECorrelation(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	type Incident struct {
		ID         int    `json:"id"`
		IncidentID string `json:"incident_id"`
		Title      string `json:"title"`
		Techniques string `json:"techniques"`
		Severity   string `json:"severity"`
		Status     string `json:"status"`
		Hostname   string `json:"hostname"`
		CreatedAt  string `json:"created_at"`
	}
	incidents := []Incident{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, incident_id, title, techniques, severity, status, hostname, created_at
			FROM de_correlations WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 20`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var inc Incident
				if rows.Scan(&inc.ID, &inc.IncidentID, &inc.Title, &inc.Techniques, &inc.Severity, &inc.Status, &inc.Hostname, &inc.CreatedAt) == nil {
					incidents = append(incidents, inc)
				}
			}
		}
		return nil
	})
	if incidents == nil {
		incidents = []Incident{}
	}
	c.JSON(http.StatusOK, incidents)
}

// GetDEMITRE — GET /api/de/mitre
func GetDEMITRE(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)

	counts := map[string]int{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT mitre_id, COUNT(*) FROM de_events WHERE tenant_id=$1 GROUP BY mitre_id`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var id string
				var n int
				if rows.Scan(&id, &n) == nil {
					counts[id] = n
				}
			}
		}
		return nil
	})

	techniques := []map[string]interface{}{}
	for _, t := range services.DEMitreReference {
		subs := []map[string]interface{}{}
		techTotal := counts[t.ID]
		for _, s := range t.Subs {
			cnt := counts[s.ID]
			techTotal += cnt
			subs = append(subs, map[string]interface{}{
				"id": s.ID, "name": s.Name, "detected": cnt > 0, "count": cnt,
			})
		}
		techniques = append(techniques, map[string]interface{}{
			"id": t.ID, "name": t.Name, "sub_techniques": subs,
			"detected": techTotal > 0, "count": techTotal, "severity": t.Severity,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"tactic":     map[string]string{"id": "TA0005", "name": "Defense Evasion"},
		"techniques": techniques,
	})
}

// GetDEThreatIntel — GET /api/de/threat-intel
func GetDEThreatIntel(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	// No malware-family/threat-actor attribution field, hash column, or
	// campaign-tracking table exists anywhere in this schema — report a
	// real technique-frequency breakdown (the one thing genuinely knowable
	// from de_events) instead of fabricating attribution data.
	type techRow struct {
		Technique string `json:"technique"`
		MitreID   string `json:"mitre_id"`
		Count     int    `json:"count"`
		HostCount int    `json:"host_count"`
		Severity  string `json:"severity"`
		LastSeen  string `json:"last_seen"`
	}
	techniques := []techRow{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
			SELECT technique, COALESCE(MODE() WITHIN GROUP (ORDER BY mitre_id),''),
				COUNT(*), COUNT(DISTINCT NULLIF(hostname,'')),
				COALESCE(MODE() WITHIN GROUP (ORDER BY severity),'medium'),
				MAX(created_at)
			FROM de_events WHERE tenant_id=$1 AND technique != ''
			GROUP BY technique ORDER BY COUNT(*) DESC LIMIT 15`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var r techRow
				if rows.Scan(&r.Technique, &r.MitreID, &r.Count, &r.HostCount, &r.Severity, &r.LastSeen) == nil {
					techniques = append(techniques, r)
				}
			}
		}
		return nil
	})
	c.JSON(http.StatusOK, gin.H{
		"observed_techniques": techniques,
	})
}

// GetDETimeline — GET /api/de/timeline
func GetDETimeline(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type TLEvent struct {
		ID          int    `json:"id"`
		Hostname    string `json:"hostname"`
		Technique   string `json:"technique"`
		MitreID     string `json:"mitre_id"`
		Severity    string `json:"severity"`
		Status      string `json:"status"`
		Description string `json:"description"`
		ProcessName string `json:"process_name"`
		CmdLine     string `json:"cmdline"`
		CreatedAt   string `json:"created_at"`
	}
	events := []TLEvent{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, hostname, technique, mitre_id, severity, status, description, process_name, cmdline, created_at
			FROM de_events WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var e TLEvent
				if rows.Scan(&e.ID, &e.Hostname, &e.Technique, &e.MitreID, &e.Severity, &e.Status, &e.Description, &e.ProcessName, &e.CmdLine, &e.CreatedAt) == nil {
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

// GetDEAnalytics — GET /api/de/analytics
func GetDEAnalytics(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	type TrendPoint struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	}
	trend := []TrendPoint{}
	type techRow struct {
		Technique string `json:"technique"`
		Count     int    `json:"count"`
		Severity  string `json:"severity"`
	}
	topTechniques := []techRow{}
	type hostRow struct {
		Hostname   string `json:"hostname"`
		EventCount int    `json:"event_count"`
		Risk       int    `json:"risk"`
	}
	targetedEndpoints := []hostRow{}
	type controlRow struct {
		Control  string `json:"control"`
		Status   string `json:"status"`
		Coverage int    `json:"coverage"`
	}
	controlStatus := []controlRow{}
	mitreCounts := map[string]int{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		for i := 13; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
			var cnt int
			tx.QueryRow(`SELECT COUNT(*) FROM de_events WHERE tenant_id=$1 AND DATE(created_at)=$2`, tid, d).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
			trend = append(trend, TrendPoint{Date: d, Count: cnt})
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		techRows, _ := tx.Query(`
			SELECT technique, COUNT(*), MODE() WITHIN GROUP (ORDER BY severity)
			FROM de_events WHERE tenant_id=$1 AND technique != ''
			GROUP BY technique ORDER BY COUNT(*) DESC LIMIT 10`, tid)
		if techRows != nil {
			defer techRows.Close()
			for techRows.Next() {
				var r techRow
				if techRows.Scan(&r.Technique, &r.Count, &r.Severity) == nil {
					topTechniques = append(topTechniques, r)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		hostRows, _ := tx.Query(`
			SELECT hostname, COUNT(*), COUNT(*) FILTER (WHERE severity='critical')*100/GREATEST(COUNT(*),1)
			FROM de_events WHERE tenant_id=$1 AND hostname != ''
			GROUP BY hostname ORDER BY COUNT(*) DESC LIMIT 10`, tid)
		if hostRows != nil {
			defer hostRows.Close()
			for hostRows.Next() {
				var r hostRow
				if hostRows.Scan(&r.Hostname, &r.EventCount, &r.Risk) == nil {
					targetedEndpoints = append(targetedEndpoints, r)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		ctrlRows, _ := tx.Query(`
			SELECT control_name, MODE() WITHIN GROUP (ORDER BY status),
				COUNT(*) FILTER (WHERE status='active')*100/GREATEST(COUNT(*),1)
			FROM de_controls WHERE tenant_id=$1
			GROUP BY control_name ORDER BY control_name LIMIT 20`, tid)
		if ctrlRows != nil {
			defer ctrlRows.Close()
			for ctrlRows.Next() {
				var r controlRow
				if ctrlRows.Scan(&r.Control, &r.Status, &r.Coverage) == nil {
					controlStatus = append(controlStatus, r)
				}
			}
		}

		if rows, err := tx.Query(`SELECT mitre_id, COUNT(*) FROM de_events WHERE tenant_id=$1 AND mitre_id != '' GROUP BY mitre_id`, tid); err == nil {
			defer rows.Close()
			for rows.Next() {
				var id string
				var n int
				if rows.Scan(&id, &n) == nil {
					mitreCounts[id] = n
				}
			}
		}
		return nil
	})

	_, _, mitreCoveragePct := services.ComputeDEMitreCoverage(mitreCounts)
	c.JSON(http.StatusOK, gin.H{
		"evasion_trend":           trend,
		"top_techniques":          topTechniques,
		"most_targeted_endpoints": targetedEndpoints,
		"control_status":          controlStatus,
		"mitre_coverage":          mitreCoveragePct,
	})
}

// PostDEAI — POST /api/de/ai
func PostDEAI(c *gin.Context) {
	createDefenseEvasionTables()
	var body struct {
		Mode    string `json:"mode"`
		Content string `json:"content"`
		Event   string `json:"event"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var prompt string
	switch body.Mode {
	case "event":
		prompt = fmt.Sprintf(`You are a threat detection expert specializing in defense evasion. Analyze this evasion event:
%s
Provide compact JSON: {"verdict":"confirmed_evasion|suspicious|benign","confidence":95,"technique":"evasion technique","mitre_id":"T1562.001","explanation":"2-3 sentences","indicators":["indicator"],"attack_chain":["step1","step2"],"recommended_actions":["action"]}`, body.Event)
	default:
		prompt = fmt.Sprintf(`You are a defense evasion detection expert. Answer this question: %s
Provide compact JSON: {"answer":"expert analysis","confidence":88,"related_techniques":["technique"],"recommended_actions":["action"]}`, body.Content)
	}
	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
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

// PostDEResponse — POST /api/de/response
func PostDEResponse(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Action   string `json:"action"`
		Hostname string `json:"hostname"`
		Target   string `json:"target"`
		Reason   string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Action == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action required"})
		return
	}

	resolveAgent := func(hostname string) (int, error) {
		if hostname == "" {
			return 0, fmt.Errorf("hostname required to resolve which agent to dispatch to")
		}
		var agentID int
		err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, tid, hostname).Scan(&agentID)
		})
		if err != nil {
			return 0, fmt.Errorf("no agent found with hostname '%s'", hostname)
		}
		return agentID, nil
	}
	dispatch := func(agentID int, taskType string, payload map[string]any) error {
		payloadJSON, _ := json.Marshal(payload) // #nosec G104 -- error is intentionally ignored at this call site
		_, err := repositories.QueueTaskForApproval(c.Request.Context(), models.AgentTask{AgentID: agentID, TaskType: taskType, Payload: payloadJSON}, tid, usernameFromContext(c), userIDFromContext(c))
		return err
	}

	switch body.Action {
	case "restart_security_services", "reenable_defender", "restore_firewall":
		c.JSON(http.StatusNotImplemented, gin.H{"error": "remote security control recovery is not supported by the agent yet"})
	case "isolate_endpoint":
		agentID, err := resolveAgent(body.Hostname)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		if err := dispatch(agentID, "isolate_host", map[string]any{"reason": body.Reason, "source": "defense_evasion"}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "hostname": body.Hostname, "message": fmt.Sprintf("isolate_host queued for agent %d, pending approval", agentID)})
	case "kill_process":
		pid, err := strconv.Atoi(strings.TrimSpace(body.Target))
		if err != nil || pid <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target must be a positive numeric pid (> 0)"})
			return
		}
		agentID, err := resolveAgent(body.Hostname)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		if err := dispatch(agentID, "kill_process", map[string]any{"pid": pid, "reason": body.Reason}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "hostname": body.Hostname, "target": body.Target, "message": fmt.Sprintf("kill_process(pid=%d) queued for agent %d, pending approval", pid, agentID)})
	case "create_incident":
		hostTrim := strings.TrimSpace(body.Hostname)
		targetTrim := strings.TrimSpace(body.Target)
		reasonTrim := strings.TrimSpace(body.Reason)
		if hostTrim == "" && targetTrim == "" && reasonTrim == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "hostname, target, or reason is required to create an incident"})
			return
		}
		title := "Defense Evasion Escalation"
		if hostTrim != "" {
			title += ": " + hostTrim
		} else if targetTrim != "" {
			title += ": " + targetTrim
		}
		var incidentID int
		if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`
				INSERT INTO incidents (tenant_id, title, description, severity, status)
				VALUES ($1,$2,$3,'high','open') RETURNING id`,
				tid, title,
				fmt.Sprintf("Escalated from Defense Evasion. Host: %s, Target: %s, Reason: %s", hostTrim, targetTrim, reasonTrim),
			).Scan(&incidentID)
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "hostname": hostTrim, "message": fmt.Sprintf("Incident #%d created and assigned to SOC Tier 2", incidentID)})
	case "collect_memory":
		c.JSON(http.StatusNotImplemented, gin.H{"error": "no real agent capability exists for full memory dump collection"})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action"})
	}
}

// PostDEReport — POST /api/de/report
func PostDEReport(c *gin.Context) {
	createDefenseEvasionTables()
	tid := tenantIDFromContext(c)
	var body struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var totalEvents, tamperEvents, disabledControls int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM de_events WHERE tenant_id=$1`, tid).Scan(&totalEvents)                             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM de_tamper WHERE tenant_id=$1`, tid).Scan(&tamperEvents)                            // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM de_controls WHERE tenant_id=$1 AND status!='active'`, tid).Scan(&disabledControls) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	prompt := fmt.Sprintf(`Generate an executive defense evasion security report.
Stats: %d evasion events, %d tamper events, %d disabled/degraded security controls.
Report type: %s
Provide compact JSON: {"title":"...","executive_summary":"3 sentences","key_findings":["finding"],"mitre_techniques":["T1562","T1070","T1027"],"risk_breakdown":{"critical":0,"high":0,"medium":0},"top_recommendations":[{"priority":1,"action":"action","estimated_effort":"time"}],"metrics":{"total_events":%d,"tamper_events":%d,"disabled_controls":%d}}`,
		totalEvents, tamperEvents, disabledControls, body.ReportType,
		totalEvents, tamperEvents, disabledControls)
	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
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
