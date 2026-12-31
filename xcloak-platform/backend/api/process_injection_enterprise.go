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

func createProcessInjectionTables() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS pi_processes (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			agent_id TEXT DEFAULT '', hostname TEXT DEFAULT '',
			name TEXT DEFAULT '', pid INTEGER DEFAULT 0,
			ppid INTEGER DEFAULT 0, username TEXT DEFAULT '',
			cmdline TEXT DEFAULT '', path TEXT DEFAULT '',
			signature TEXT DEFAULT '', sha256 TEXT DEFAULT '',
			integrity_level TEXT DEFAULT '', start_time TIMESTAMPTZ DEFAULT NOW(),
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS pi_injections (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			src_pid INTEGER DEFAULT 0, src_name TEXT DEFAULT '',
			dst_pid INTEGER DEFAULT 0, dst_name TEXT DEFAULT '',
			technique TEXT DEFAULT '', api_call TEXT DEFAULT '',
			hostname TEXT DEFAULT '', sha256 TEXT DEFAULT '',
			severity TEXT DEFAULT 'high', status TEXT DEFAULT 'open',
			mitre_technique TEXT DEFAULT 'T1055', created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS pi_memory (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			pid INTEGER DEFAULT 0, process_name TEXT DEFAULT '',
			hostname TEXT DEFAULT '', region_type TEXT DEFAULT '',
			base_addr TEXT DEFAULT '', size_bytes BIGINT DEFAULT 0,
			protection TEXT DEFAULT 'RWX', is_executable BOOLEAN DEFAULT false,
			is_suspicious BOOLEAN DEFAULT false, entropy NUMERIC(5,2) DEFAULT 0,
			contains_shellcode BOOLEAN DEFAULT false, is_backed BOOLEAN DEFAULT true,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS pi_api_calls (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			pid INTEGER DEFAULT 0, process_name TEXT DEFAULT '',
			target_pid INTEGER DEFAULT 0, api_name TEXT DEFAULT '',
			parameters TEXT DEFAULT '', hostname TEXT DEFAULT '',
			is_suspicious BOOLEAN DEFAULT false, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS pi_alerts (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			injection_id INTEGER DEFAULT 0, title TEXT DEFAULT '',
			description TEXT DEFAULT '', technique TEXT DEFAULT '',
			severity TEXT DEFAULT 'high', mitre_technique TEXT DEFAULT '',
			hostname TEXT DEFAULT '', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS pi_collectors (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT NOT NULL DEFAULT '', collector_type TEXT NOT NULL DEFAULT 'sysmon_etw',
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

// GetPIDashboard — GET /api/pi/dashboard
func GetPIDashboard(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	var injAlerts, activeInjections, suspProcs, protProcs, memMods, highRiskHosts int
	var enrolledAgents, collectors, connectedCollectors, totalProcs, t1055Observed int
	observedTypes := []string{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_alerts WHERE tenant_id=$1 AND status='open'`, tid).Scan(&injAlerts)                                                       // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_injections WHERE tenant_id=$1 AND status='open'`, tid).Scan(&activeInjections)                                             // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_processes WHERE tenant_id=$1 AND risk_score>60`, tid).Scan(&suspProcs)                                                     // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_processes WHERE tenant_id=$1 AND signature!=''`, tid).Scan(&protProcs)                                                     // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_processes WHERE tenant_id=$1`, tid).Scan(&totalProcs)                                                                      // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_memory WHERE tenant_id=$1 AND is_suspicious=true`, tid).Scan(&memMods)                                                     // #nosec G104
		tx.QueryRow(`SELECT COUNT(DISTINCT hostname) FROM pi_injections WHERE tenant_id=$1 AND status='open'`, tid).Scan(&highRiskHosts)                                // #nosec G104
		tx.QueryRow(`SELECT COUNT(DISTINCT mitre_technique) FROM pi_injections WHERE tenant_id=$1 AND mitre_technique LIKE 'T1055.%'`, tid).Scan(&t1055Observed)        // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM agents WHERE tenant_id=$1`, tid).Scan(&enrolledAgents)                                                                        // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_collectors WHERE tenant_id=$1`, tid).Scan(&collectors)                                                                     // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_collectors WHERE tenant_id=$1 AND status='connected'`, tid).Scan(&connectedCollectors)                                     // #nosec G104
		if rows, err := tx.Query(`SELECT DISTINCT technique FROM pi_injections WHERE tenant_id=$1 AND technique != '' ORDER BY technique LIMIT 24`, tid); err == nil {
			defer rows.Close()
			for rows.Next() {
				var t string
				if rows.Scan(&t) == nil {
					observedTypes = append(observedTypes, t)
				}
			}
		}
		return nil
	})
	hasData := totalProcs > 0 || activeInjections > 0 || injAlerts > 0 || memMods > 0 || collectors > 0
	c.JSON(http.StatusOK, gin.H{
		"injection_alerts":     injAlerts,
		"active_injections":    activeInjections,
		"suspicious_processes": suspProcs,
		"protected_processes":  protProcs,
		"total_processes":      totalProcs,
		"memory_modifications": memMods,
		"high_risk_hosts":      highRiskHosts,
		"enrolled_agents":      enrolledAgents,
		"collectors":           collectors,
		"connected_collectors": connectedCollectors,
		"t1055_observed":       t1055Observed,
		"t1055_total":          12,
		"detection_coverage":   t1055Observed * 100 / 12,
		"injection_types":      observedTypes,
		"has_data":             hasData,
	})
}

// ── Process Injection Telemetry Collectors & Agent Bridge ────────────────────

// GetPICollectors — GET /api/pi/collectors
func GetPICollectors(c *gin.Context) {
	createProcessInjectionTables()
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
			FROM pi_collectors WHERE tenant_id=$1 ORDER BY id DESC LIMIT 100`, tid)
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

// PostPICollector — POST /api/pi/collectors
func PostPICollector(c *gin.Context) {
	createProcessInjectionTables()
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
		ctype = "sysmon_etw"
	}
	osPlat := strings.ToLower(strings.TrimSpace(body.OSPlatform))
	if osPlat == "" {
		osPlat = "windows"
	}
	rawToken, hash, prefix, err := services.GeneratePIIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate X-PI-Token"})
		return
	}
	var id int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`INSERT INTO pi_collectors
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

// RotatePICollectorToken — POST /api/pi/collectors/:id/rotate-token
func RotatePICollectorToken(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	cid, err := strconv.Atoi(c.Param("id"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid collector id"})
		return
	}
	rawToken, hash, prefix, err := services.GeneratePIIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate token"})
		return
	}
	var affected int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, uerr := tx.Exec(`UPDATE pi_collectors SET ingest_token_hash=$1, ingest_token_prefix=$2 WHERE tenant_id=$3 AND id=$4`,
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

// DeletePICollector — DELETE /api/pi/collectors/:id
func DeletePICollector(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	cid, err := strconv.Atoi(c.Param("id"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid collector id"})
		return
	}
	var deleted int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, derr := tx.Exec(`DELETE FROM pi_collectors WHERE tenant_id=$1 AND id=$2`, tid, cid)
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

// PostPISyncAgents — POST /api/pi/sync-agents
// Syncs live running processes from enrolled Xcloak desktop agents into pi_processes.
func PostPISyncAgents(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	summary, err := services.SyncPIFromEnrolledAgents(c.Request.Context(), tid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, summary)
}

// GetPIProcesses — GET /api/pi/processes
func GetPIProcesses(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	q := `SELECT id, agent_id, hostname, name, pid, ppid, username, cmdline, path,
		signature, sha256, integrity_level, start_time, risk_score, created_at
		FROM pi_processes WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("hostname"); v != "" {
		q += fmt.Sprintf(" AND hostname=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("suspicious"); v == "true" {
		q += " AND risk_score>60"
	}
	if s := strings.TrimSpace(c.Query("search")); s != "" {
		like := "%" + strings.ToLower(s) + "%"
		q += fmt.Sprintf(" AND (LOWER(name) LIKE $%d OR LOWER(cmdline) LIKE $%d OR LOWER(hostname) LIKE $%d OR LOWER(username) LIKE $%d OR LOWER(path) LIKE $%d OR LOWER(sha256) LIKE $%d)", i, i, i, i, i, i)
		args = append(args, like)
		i++
	}
	q += fmt.Sprintf(" ORDER BY risk_score DESC, id DESC LIMIT $%d", i)
	args = append(args, limit)
	type Process struct {
		ID             int    `json:"id"`
		AgentID        string `json:"agent_id"`
		Hostname       string `json:"hostname"`
		Name           string `json:"name"`
		PID            int    `json:"pid"`
		PPID           int    `json:"ppid"`
		Username       string `json:"username"`
		CmdLine        string `json:"cmdline"`
		Path           string `json:"path"`
		Signature      string `json:"signature"`
		SHA256         string `json:"sha256"`
		IntegrityLevel string `json:"integrity_level"`
		StartTime      string `json:"start_time"`
		RiskScore      int    `json:"risk_score"`
		CreatedAt      string `json:"created_at"`
	}
	procs := []Process{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Process
			if rows.Scan(&p.ID, &p.AgentID, &p.Hostname, &p.Name, &p.PID, &p.PPID, &p.Username,
				&p.CmdLine, &p.Path, &p.Signature, &p.SHA256, &p.IntegrityLevel, &p.StartTime, &p.RiskScore, &p.CreatedAt) == nil {
				procs = append(procs, p)
			}
		}
		return rows.Err()
	})
	if procs == nil {
		procs = []Process{}
	}
	c.JSON(http.StatusOK, procs)
}

// GetPIProcessTree — GET /api/pi/process-tree
func GetPIProcessTree(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	hostname := c.Query("hostname")
	q := `SELECT id, hostname, name, pid, ppid, username, cmdline, path, signature, sha256, integrity_level, start_time, risk_score
		FROM pi_processes WHERE tenant_id=$1`
	args := []interface{}{tid}
	if hostname != "" {
		q += " AND hostname=$2"
		args = append(args, hostname)
	}
	q += " ORDER BY hostname, ppid, pid LIMIT 200"
	type Node struct {
		ID             int    `json:"id"`
		Hostname       string `json:"hostname"`
		Name           string `json:"name"`
		PID            int    `json:"pid"`
		PPID           int    `json:"ppid"`
		Username       string `json:"username"`
		CmdLine        string `json:"cmdline"`
		Path           string `json:"path"`
		Signature      string `json:"signature"`
		SHA256         string `json:"sha256"`
		IntegrityLevel string `json:"integrity_level"`
		StartTime      string `json:"start_time"`
		RiskScore      int    `json:"risk_score"`
		Children       []int  `json:"children"`
	}
	nodes := []Node{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n Node
			if rows.Scan(&n.ID, &n.Hostname, &n.Name, &n.PID, &n.PPID, &n.Username, &n.CmdLine, &n.Path, &n.Signature, &n.SHA256, &n.IntegrityLevel, &n.StartTime, &n.RiskScore) == nil {
				n.Children = []int{}
				nodes = append(nodes, n)
			}
		}
		return rows.Err()
	})
	if nodes == nil {
		nodes = []Node{}
	}
	c.JSON(http.StatusOK, nodes)
}

// GetPIInjections — GET /api/pi/injections
func GetPIInjections(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	q := `SELECT id, src_pid, src_name, dst_pid, dst_name, technique, api_call,
		hostname, sha256, severity, status, mitre_technique, created_at
		FROM pi_injections WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("technique"); v != "" {
		q += fmt.Sprintf(" AND technique=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("severity"); v != "" {
		q += fmt.Sprintf(" AND severity=$%d", i)
		args = append(args, v)
		i++
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", i)
	args = append(args, limit)
	type Injection struct {
		ID             int    `json:"id"`
		SrcPID         int    `json:"src_pid"`
		SrcName        string `json:"src_name"`
		DstPID         int    `json:"dst_pid"`
		DstName        string `json:"dst_name"`
		Technique      string `json:"technique"`
		APICall        string `json:"api_call"`
		Hostname       string `json:"hostname"`
		SHA256         string `json:"sha256"`
		Severity       string `json:"severity"`
		Status         string `json:"status"`
		MITRETechnique string `json:"mitre_technique"`
		CreatedAt      string `json:"created_at"`
	}
	injections := []Injection{}
	var total, critical int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(q, args...)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var inj Injection
				if rows.Scan(&inj.ID, &inj.SrcPID, &inj.SrcName, &inj.DstPID, &inj.DstName, &inj.Technique,
					&inj.APICall, &inj.Hostname, &inj.SHA256, &inj.Severity, &inj.Status, &inj.MITRETechnique, &inj.CreatedAt) == nil {
					injections = append(injections, inj)
				}
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM pi_injections WHERE tenant_id=$1`, tid).Scan(&total)                            // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM pi_injections WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&critical) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if injections == nil {
		injections = []Injection{}
	}
	c.JSON(http.StatusOK, gin.H{"injections": injections, "total": total, "critical": critical})
}

// PatchPIInjection — PATCH /api/pi/injections/:id
// Triage a detected process injection (open, investigating, contained, resolved, false_positive).
func PatchPIInjection(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid injection id"})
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
		res, uerr := tx.Exec(`UPDATE pi_injections SET status=$1 WHERE id=$2 AND tenant_id=$3`, st, id, tid)
		if uerr != nil {
			return uerr
		}
		affected, _ = res.RowsAffected()
		if affected > 0 {
			_, _ = tx.Exec(`UPDATE pi_alerts SET status=$1 WHERE injection_id=$2 AND tenant_id=$3`, st, id, tid)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "injection event not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "id": id, "status": st})
}

// PatchPIAlert — PATCH /api/pi/alerts/:id
func PatchPIAlert(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert id"})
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
	var injID int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if qerr := tx.QueryRow(`UPDATE pi_alerts SET status=$1 WHERE id=$2 AND tenant_id=$3 RETURNING injection_id`, st, id, tid).Scan(&injID); qerr != nil {
			return qerr
		}
		if injID > 0 {
			_, _ = tx.Exec(`UPDATE pi_injections SET status=$1 WHERE id=$2 AND tenant_id=$3`, st, injID, tid)
		}
		return nil
	})
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "alert not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "id": id, "status": st})
}

// GetPIMemory — GET /api/pi/memory
func GetPIMemory(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type MemRegion struct {
		ID                int     `json:"id"`
		PID               int     `json:"pid"`
		ProcessName       string  `json:"process_name"`
		Hostname          string  `json:"hostname"`
		RegionType        string  `json:"region_type"`
		BaseAddr          string  `json:"base_addr"`
		SizeBytes         int64   `json:"size_bytes"`
		Protection        string  `json:"protection"`
		IsExecutable      bool    `json:"is_executable"`
		IsSuspicious      bool    `json:"is_suspicious"`
		Entropy           float64 `json:"entropy"`
		ContainsShellcode bool    `json:"contains_shellcode"`
		IsBacked          bool    `json:"is_backed"`
		CreatedAt         string  `json:"created_at"`
	}
	regions := []MemRegion{}
	var rwxCount, shellcodeCount, unbacked int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, pid, process_name, hostname, region_type, base_addr,
			size_bytes, protection, is_executable, is_suspicious, entropy, contains_shellcode, is_backed, created_at
			FROM pi_memory WHERE tenant_id=$1 ORDER BY is_suspicious DESC, entropy DESC LIMIT $2`, tid, limit)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var r MemRegion
				if rows.Scan(&r.ID, &r.PID, &r.ProcessName, &r.Hostname, &r.RegionType, &r.BaseAddr,
					&r.SizeBytes, &r.Protection, &r.IsExecutable, &r.IsSuspicious, &r.Entropy, &r.ContainsShellcode, &r.IsBacked, &r.CreatedAt) == nil {
					regions = append(regions, r)
				}
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM pi_memory WHERE tenant_id=$1 AND (UPPER(protection) IN ('RWX','ERW','RWXP','PAGE_EXECUTE_READWRITE','EXECUTE_READWRITE') OR UPPER(protection) LIKE '%RWX%' OR UPPER(protection) LIKE '%EXECUTE_READWRITE%')`, tid).Scan(&rwxCount) // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_memory WHERE tenant_id=$1 AND contains_shellcode=true`, tid).Scan(&shellcodeCount)                                                                                                                                      // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM pi_memory WHERE tenant_id=$1 AND is_backed=false`, tid).Scan(&unbacked)                                                                                                                                                    // #nosec G104
		return nil
	})
	if regions == nil {
		regions = []MemRegion{}
	}
	c.JSON(http.StatusOK, gin.H{"regions": regions, "rwx_pages": rwxCount, "shellcode": shellcodeCount, "unbacked": unbacked})
}

// GetPIModules — GET /api/pi/modules
func GetPIModules(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	modules := []map[string]interface{}{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, hostname, pid, process_name, module_name, module_path, base_address, is_signed, is_suspicious, sha256, created_at
			FROM pi_modules WHERE tenant_id=$1 ORDER BY is_suspicious DESC, created_at DESC LIMIT $2`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, pid int
			var hostname, procName, modName, modPath, baseAddr, sha256, createdAt string
			var signed, suspicious bool
			if rows.Scan(&id, &hostname, &pid, &procName, &modName, &modPath, &baseAddr, &signed, &suspicious, &sha256, &createdAt) == nil {
				modules = append(modules, map[string]interface{}{
					"id": id, "hostname": hostname, "pid": pid, "process": procName,
					"name": modName, "path": modPath, "vendor": modPath, "base_addr": baseAddr,
					"signed": signed, "suspicious": suspicious, "hidden": modName == "",
					"sha256": sha256, "created_at": createdAt,
				})
			}
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, gin.H{"modules": modules})
}

// GetPIHandles — GET /api/pi/handles
func GetPIHandles(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	handles := []map[string]interface{}{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, hostname, source_pid, source_process, target_pid, target_process, handle_type, access_mask, is_suspicious, created_at
			FROM pi_handles WHERE tenant_id=$1 ORDER BY is_suspicious DESC, created_at DESC LIMIT $2`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, srcPID, dstPID int
			var hostname, srcProc, dstProc, handleType, accessMask, createdAt string
			var suspicious bool
			if rows.Scan(&id, &hostname, &srcPID, &srcProc, &dstPID, &dstProc, &handleType, &accessMask, &suspicious, &createdAt) == nil {
				reason := "Observed process handle"
				if suspicious {
					reason = "Suspicious cross-process handle (" + accessMask + ")"
				}
				handles = append(handles, map[string]interface{}{
					"id": id, "hostname": hostname, "pid": srcPID, "process": srcProc,
					"target_pid": dstPID, "target": dstProc, "handle_type": handleType,
					"access": accessMask, "suspicious": suspicious, "reason": reason,
					"created_at": createdAt,
				})
			}
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, gin.H{"handles": handles})
}

// GetPIAPICalls — GET /api/pi/api-calls
func GetPIAPICalls(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type APICall struct {
		ID           int    `json:"id"`
		PID          int    `json:"pid"`
		ProcessName  string `json:"process_name"`
		TargetPID    int    `json:"target_pid"`
		APIName      string `json:"api_name"`
		Parameters   string `json:"parameters"`
		Hostname     string `json:"hostname"`
		IsSuspicious bool   `json:"is_suspicious"`
		CreatedAt    string `json:"created_at"`
	}
	calls := []APICall{}
	q := `SELECT id, pid, process_name, target_pid, api_name, parameters, hostname, is_suspicious, created_at
		FROM pi_api_calls WHERE tenant_id=$1`
	args := []interface{}{tid}
	argIdx := 2
	if c.Query("suspicious") == "true" {
		q += " AND is_suspicious=true"
	}
	if apiName := strings.TrimSpace(c.Query("api_name")); apiName != "" {
		q += fmt.Sprintf(" AND LOWER(api_name)=LOWER($%d)", argIdx)
		args = append(args, apiName)
		argIdx++
	}
	q += fmt.Sprintf(" ORDER BY is_suspicious DESC, created_at DESC LIMIT $%d", argIdx)
	args = append(args, limit)
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var call APICall
			if rows.Scan(&call.ID, &call.PID, &call.ProcessName, &call.TargetPID, &call.APIName, &call.Parameters, &call.Hostname, &call.IsSuspicious, &call.CreatedAt) == nil {
				calls = append(calls, call)
			}
		}
		return rows.Err()
	})
	if calls == nil {
		calls = []APICall{}
	}
	c.JSON(http.StatusOK, gin.H{
		"api_calls": calls,
		"monitored_apis": []string{
			"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
			"NtMapViewOfSection", "NtWriteVirtualMemory", "QueueUserAPC",
			"SetWindowsHookEx", "NtCreateThreadEx", "RtlCreateUserThread",
			"NtUnmapViewOfSection", "VirtualProtectEx", "LoadLibraryA",
		},
	})
}

// GetPIBehavioral — GET /api/pi/behavioral
func GetPIBehavioral(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	// Real behavioral detections: an injection event's src->dst process
	// pair (already tracked, real) is itself the behavioral parent/child
	// signal — no separate detection table needed.
	detections := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, src_name, dst_name, technique, api_call, severity, status, mitre_technique, hostname
			FROM pi_injections WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 50`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var src, dst, tech, apiCall, severity, status, mitre, hostname string
			if rows.Scan(&id, &src, &dst, &tech, &apiCall, &severity, &status, &mitre, &hostname) == nil {
				rule := tech
				if rule == "" {
					rule = src + " → " + dst
				}
				detections = append(detections, map[string]interface{}{
					"id": id, "rule": rule, "parent": src, "child": dst,
					"cmdline": apiCall, "severity": severity, "status": status, "mitre": mitre, "hostname": hostname,
				})
			}
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, gin.H{
		"detections": detections,
	})
}

// GetPIThreatIntel — GET /api/pi/threat-intel
func GetPIThreatIntel(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)

	// Real per-tenant IOC matching across observed processes, injected payloads, AND loaded modules.
	malwareMatches := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT DISTINCT h.sha256, h.entity_name, h.source_kind, i.severity, i.hit_count
			FROM (
				SELECT sha256, name AS entity_name, 'process' AS source_kind FROM pi_processes WHERE tenant_id=$1 AND sha256 != ''
				UNION ALL
				SELECT sha256, COALESCE(NULLIF(dst_name,''), technique) AS entity_name, 'injection' AS source_kind FROM pi_injections WHERE tenant_id=$1 AND sha256 != ''
				UNION ALL
				SELECT sha256, module_name AS entity_name, 'module' AS source_kind FROM pi_modules WHERE tenant_id=$1 AND sha256 != ''
			) h
			JOIN iocs i ON i.tenant_id=$1 AND LOWER(i.indicator)=LOWER(h.sha256)
			WHERE i.enabled=true AND i.type IN ('sha256','hash','md5')
			LIMIT 30`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sha256, name, kind, severity string
			var hits int
			if rows.Scan(&sha256, &name, &kind, &severity, &hits) == nil {
				malwareMatches = append(malwareMatches, map[string]interface{}{
					"sha256": sha256, "process": name, "source": kind, "severity": severity, "hits": hits,
				})
			}
		}
		return rows.Err()
	})

	c.JSON(http.StatusOK, gin.H{
		"malware_matches": malwareMatches,
	})
}

// GetPITimeline — GET /api/pi/timeline
func GetPITimeline(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type TLEvent struct {
		ID             int    `json:"id"`
		SourceType     string `json:"source_type"`
		Title          string `json:"title"`
		Description    string `json:"description"`
		Technique      string `json:"technique"`
		Severity       string `json:"severity"`
		MITRETechnique string `json:"mitre_technique"`
		Hostname       string `json:"hostname"`
		Status         string `json:"status"`
		CreatedAt      string `json:"created_at"`
	}
	events := []TLEvent{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, source_type, title, description, technique, severity, mitre_technique, hostname, status, created_at FROM (
				SELECT id, 'alert' AS source_type, title, description, technique, severity, mitre_technique, hostname, status, created_at
				FROM pi_alerts WHERE tenant_id=$1
				UNION ALL
				SELECT id, 'memory' AS source_type,
					'Suspicious Memory (' || protection || ') in ' || process_name AS title,
					'Base ' || base_addr || ' (' || region_type || ', entropy ' || entropy::TEXT || ')' || CASE WHEN contains_shellcode THEN ' [SHELLCODE]' ELSE '' END AS description,
					'Memory Anomaly' AS technique,
					CASE WHEN contains_shellcode THEN 'critical' ELSE 'high' END AS severity,
					'T1055' AS mitre_technique, hostname, 'open' AS status, created_at
				FROM pi_memory WHERE tenant_id=$1 AND (is_suspicious=TRUE OR contains_shellcode=TRUE)
				UNION ALL
				SELECT id, 'module' AS source_type,
					'Suspicious Module ' || COALESCE(NULLIF(module_name,''), '[hidden]') || ' in ' || process_name AS title,
					module_path || ' @ ' || base_address AS description,
					'Reflective / Unsigned DLL' AS technique,
					'high' AS severity, 'T1055.001' AS mitre_technique, hostname, 'open' AS status, created_at
				FROM pi_modules WHERE tenant_id=$1 AND is_suspicious=TRUE
			) tl ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e TLEvent
			if rows.Scan(&e.ID, &e.SourceType, &e.Title, &e.Description, &e.Technique, &e.Severity, &e.MITRETechnique, &e.Hostname, &e.Status, &e.CreatedAt) == nil {
				events = append(events, e)
			}
		}
		return rows.Err()
	})
	if events == nil {
		events = []TLEvent{}
	}
	c.JSON(http.StatusOK, events)
}

// GetPIMITREMap — GET /api/pi/mitre
func GetPIMITREMap(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)

	counts := map[string]int{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT mitre_technique, COUNT(*) FROM pi_injections WHERE tenant_id=$1 GROUP BY mitre_technique`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t string
			var n int
			if rows.Scan(&t, &n) == nil {
				counts[t] = n
			}
		}
		return rows.Err()
	})

	subTechniqueNames := []struct{ id, name string }{
		{"T1055.001", "Dynamic-link Library Injection"},
		{"T1055.002", "Portable Executable Injection"},
		{"T1055.003", "Thread Execution Hijacking"},
		{"T1055.004", "Asynchronous Procedure Call"},
		{"T1055.005", "Thread Local Storage"},
		{"T1055.008", "Ptrace System Calls"},
		{"T1055.009", "Proc Memory"},
		{"T1055.011", "Extra Window Memory Injection"},
		{"T1055.012", "Process Hollowing"},
		{"T1055.013", "Process Doppelgänging"},
		{"T1055.014", "VDSO Hijacking"},
		{"T1055.015", "ListPlanting"},
	}
	subTechniques := []map[string]interface{}{}
	for _, st := range subTechniqueNames {
		cnt := counts[st.id]
		subTechniques = append(subTechniques, map[string]interface{}{
			"id": st.id, "name": st.name, "detected": cnt > 0, "count": cnt,
		})
	}

	relatedNames := []struct{ id, name, tactic string }{
		{"T1003.001", "LSASS Memory", "Credential Access"},
		{"T1059.001", "PowerShell", "Execution"},
		{"T1218.011", "Rundll32", "Defense Evasion"},
		{"T1134", "Access Token Manipulation", "Privilege Escalation"},
	}
	related := []map[string]interface{}{}
	for _, r := range relatedNames {
		cnt := counts[r.id]
		related = append(related, map[string]interface{}{
			"id": r.id, "name": r.name, "tactic": r.tactic, "detected": cnt > 0, "count": cnt,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"parent": map[string]interface{}{
			"technique_id": "T1055", "name": "Process Injection",
			"tactic": "Defense Evasion, Privilege Escalation",
			"url":    "https://attack.mitre.org/techniques/T1055/",
		},
		"sub_techniques": subTechniques,
		"related":        related,
	})
}

// GetPIAnalytics — GET /api/pi/analytics
func GetPIAnalytics(c *gin.Context) {
	createProcessInjectionTables()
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
	type procRow struct {
		Process string `json:"process"`
		Count   int    `json:"count"`
		Risk    string `json:"risk"`
	}
	targetedProcesses := []procRow{}
	type apiRow struct {
		API   string `json:"api"`
		Count int    `json:"count"`
	}
	usedAPIs := []apiRow{}
	type hostRow struct {
		Hostname       string `json:"hostname"`
		InjectionCount int    `json:"injection_count"`
		Risk           int    `json:"risk"`
	}
	highRiskHosts := []hostRow{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		for i := 13; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
			var cnt int
			tx.QueryRow(`SELECT COUNT(*) FROM pi_injections WHERE tenant_id=$1 AND DATE(created_at)=$2`, tid, d).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
			trend = append(trend, TrendPoint{Date: d, Count: cnt})
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		techRows, _ := tx.Query(`
			SELECT technique, COUNT(*), MODE() WITHIN GROUP (ORDER BY severity)
			FROM pi_injections WHERE tenant_id=$1 AND technique != ''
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
		procRows, _ := tx.Query(`
			SELECT dst_name, COUNT(*), MODE() WITHIN GROUP (ORDER BY severity)
			FROM pi_injections WHERE tenant_id=$1 AND dst_name != ''
			GROUP BY dst_name ORDER BY COUNT(*) DESC LIMIT 10`, tid)
		if procRows != nil {
			defer procRows.Close()
			for procRows.Next() {
				var r procRow
				if procRows.Scan(&r.Process, &r.Count, &r.Risk) == nil {
					targetedProcesses = append(targetedProcesses, r)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		apiRows, _ := tx.Query(`
			SELECT api_name, COUNT(*) FROM (
				SELECT api_name FROM pi_api_calls WHERE tenant_id=$1 AND api_name != ''
				UNION ALL
				SELECT api_call AS api_name FROM pi_injections WHERE tenant_id=$1 AND api_call != ''
			) all_apis
			GROUP BY api_name ORDER BY COUNT(*) DESC LIMIT 10`, tid)
		if apiRows != nil {
			defer apiRows.Close()
			for apiRows.Next() {
				var r apiRow
				if apiRows.Scan(&r.API, &r.Count) == nil {
					usedAPIs = append(usedAPIs, r)
				}
			}
		}

		// Use COUNT(DISTINCT i.id) to prevent Cartesian fan-out when joining pi_processes!
		// #nosec G104 -- error is intentionally ignored at this call site
		hostRows, _ := tx.Query(`
			SELECT i.hostname, COUNT(DISTINCT i.id),
				COALESCE((SELECT AVG(p.risk_score) FROM pi_processes p WHERE p.tenant_id=$1 AND p.hostname=i.hostname), 0)
			FROM pi_injections i
			WHERE i.tenant_id=$1 AND i.hostname != ''
			GROUP BY i.hostname ORDER BY COUNT(DISTINCT i.id) DESC LIMIT 10`, tid)
		if hostRows != nil {
			defer hostRows.Close()
			for hostRows.Next() {
				var r hostRow
				var risk float64
				if hostRows.Scan(&r.Hostname, &r.InjectionCount, &risk) == nil {
					r.Risk = int(risk)
					highRiskHosts = append(highRiskHosts, r)
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"injection_trend":         trend,
		"top_techniques":          topTechniques,
		"most_targeted_processes": targetedProcesses,
		"most_used_apis":          usedAPIs,
		"high_risk_hosts":         highRiskHosts,
	})
}

// PostPIAI — POST /api/pi/ai
func PostPIAI(c *gin.Context) {
	createProcessInjectionTables()
	var body struct {
		Mode    string `json:"mode"`
		Content string `json:"content"`
		Process string `json:"process"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var prompt string
	switch body.Mode {
	case "process":
		prompt = fmt.Sprintf(`You are a malware analyst and memory forensics expert. Analyze this process injection event:
%s
Provide compact JSON: {"verdict":"malicious|suspicious|benign","confidence":95,"technique":"injection technique name","mitre_technique":"T1055.XXX","explanation":"2-3 sentences","indicators":["indicator"],"recommended_actions":["action"]}`, body.Process)
	default:
		prompt = fmt.Sprintf(`You are a malware analyst expert in process injection and memory forensics. Answer: %s
Provide compact JSON: {"answer":"expert answer","confidence":88,"technique":"relevant technique if applicable","recommended_actions":["action"]}`, body.Content)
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

// PostPIResponse — POST /api/pi/response
func PostPIResponse(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Action   string `json:"action"`
		Target   string `json:"target"`
		PID      int    `json:"pid"`
		Hostname string `json:"hostname"`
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
	case "kill_process":
		if body.PID == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "pid required"})
			return
		}
		agentID, err := resolveAgent(body.Hostname)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		if err := dispatch(agentID, "kill_process", map[string]any{"pid": body.PID, "reason": body.Reason}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "target": body.Target, "hostname": body.Hostname, "message": fmt.Sprintf("kill_process(pid=%d) queued for agent %d, pending approval", body.PID, agentID)})
	case "collect_process":
		agentID, err := resolveAgent(body.Hostname)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		if err := dispatch(agentID, "collect_processes", map[string]any{"reason": body.Reason}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "target": body.Target, "hostname": body.Hostname, "message": fmt.Sprintf("Process collection queued for agent %d, pending approval", agentID)})
	case "isolate_endpoint":
		agentID, err := resolveAgent(body.Hostname)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		if err := dispatch(agentID, "isolate_host", map[string]any{"reason": body.Reason, "source": "process_injection"}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "target": body.Target, "hostname": body.Hostname, "message": fmt.Sprintf("isolate_host queued for agent %d, pending approval", agentID)})
	case "suspend_process", "dump_memory":
		c.JSON(http.StatusNotImplemented, gin.H{"error": "no real agent capability exists for this action (only kill_process/collect_processes/isolate_host are implemented)"})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action"})
	}
}

// PostPIReport — POST /api/pi/report
func PostPIReport(c *gin.Context) {
	createProcessInjectionTables()
	tid := tenantIDFromContext(c)
	var body struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var totalInjections, criticalAlerts, affectedHosts int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM pi_injections WHERE tenant_id=$1`, tid).Scan(&totalInjections)                    // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM pi_alerts WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&criticalAlerts) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(DISTINCT hostname) FROM pi_injections WHERE tenant_id=$1`, tid).Scan(&affectedHosts)      // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	prompt := fmt.Sprintf(`Generate an executive process injection and memory forensics security report.
Stats: %d injection events, %d critical alerts, %d affected hosts.
Report type: %s
Provide compact JSON: {"title":"...","executive_summary":"3 sentences","key_findings":["finding"],"techniques_detected":["technique"],"risk_breakdown":{"critical":0,"high":0,"medium":0},"top_recommendations":[{"priority":1,"action":"action","estimated_effort":"time"}],"metrics":{"total_injections":%d,"critical_alerts":%d,"affected_hosts":%d}}`,
		totalInjections, criticalAlerts, affectedHosts, body.ReportType,
		totalInjections, criticalAlerts, affectedHosts)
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
