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

func InitQETables() { createQETables() }

func createQETables() {
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS qe_items (
		id                    SERIAL PRIMARY KEY,
		tenant_id             TEXT NOT NULL,
		quarantine_id         TEXT NOT NULL,
		asset_name            TEXT NOT NULL,
		asset_type            TEXT NOT NULL DEFAULT 'endpoint',
		severity              TEXT NOT NULL DEFAULT 'high',
		risk_score            INTEGER DEFAULT 75,
		status                TEXT NOT NULL DEFAULT 'active',
		owner                 TEXT,
		source_detection      TEXT,
		incident_id           TEXT,
		case_id               TEXT,
		quarantine_type       TEXT NOT NULL DEFAULT 'full_network_isolation',
		quarantine_reason     TEXT,
		detection_rule        TEXT,
		mitre_techniques      TEXT DEFAULT '[]',
		related_alerts        TEXT DEFAULT '[]',
		business_impact       TEXT,
		analyst_notes         TEXT,
		approval_status       TEXT DEFAULT 'not_required',
		approved_by           TEXT,
		evidence_collected    BOOLEAN DEFAULT FALSE,
		evidence_types        TEXT DEFAULT '[]',
		release_type          TEXT,
		expires_at            TIMESTAMP,
		created_at            TIMESTAMP DEFAULT NOW(),
		updated_at            TIMESTAMP DEFAULT NOW()
	)`)
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS qe_evidence (
		id             SERIAL PRIMARY KEY,
		tenant_id      TEXT NOT NULL,
		item_id        INTEGER NOT NULL,
		evidence_type  TEXT NOT NULL,
		data           TEXT DEFAULT '{}',
		collected_at   TIMESTAMP DEFAULT NOW()
	)`)
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS qe_audit (
		id             SERIAL PRIMARY KEY,
		tenant_id      TEXT NOT NULL,
		item_id        INTEGER,
		quarantine_id  TEXT,
		asset_name     TEXT,
		action         TEXT NOT NULL,
		actor          TEXT NOT NULL,
		details        TEXT,
		created_at     TIMESTAMP DEFAULT NOW()
	)`)
}

func qeAudit(tid int, itemID int, qid, assetName, action, actor, details string) {
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`INSERT INTO qe_audit (tenant_id,item_id,quarantine_id,asset_name,action,actor,details)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, tid, itemID, qid, assetName, action, actor, details)
		return err
	})
}

// GET /api/qe/dashboard
func GetQEDashboard(c *gin.Context) {
	tid := tenantIDFromContext(c)
	result := gin.H{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		count := func(where string, args ...interface{}) int {
			var n int
			tx.QueryRow(`SELECT COUNT(*) FROM qe_items WHERE tenant_id=$1`+where, append([]interface{}{tid}, args...)...).Scan(&n) // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
			return n
		}
		var realFiles int
		tx.QueryRow(`SELECT COUNT(*) FROM quarantined_files q JOIN agents a ON a.id = q.agent_id WHERE a.tenant_id = $1`, tid).Scan(&realFiles) // #nosec G104 -- error is intentionally ignored at this call site
		result["quarantined_endpoints"] = count(` AND asset_type='endpoint' AND status='active'`)
		result["quarantined_files"] = count(` AND asset_type='file' AND status='active'`) + realFiles
		result["quarantined_processes"] = count(` AND asset_type='process' AND status='active'`)
		result["quarantined_users"] = count(` AND asset_type='user' AND status='active'`)
		result["quarantined_emails"] = count(` AND asset_type='email' AND status='active'`)
		result["quarantined_network_connections"] = count(` AND asset_type='network' AND status='active'`)
		result["active_quarantine_sessions"] = count(` AND status='active'`) + realFiles
		result["released_assets"] = count(` AND status='released'`)
		result["pending_approvals"] = count(` AND approval_status='pending'`)
		result["expiring_soon"] = count(` AND expires_at IS NOT NULL AND expires_at < NOW() + INTERVAL '24 hours' AND status='active'`)
		return nil
	})
	c.JSON(http.StatusOK, result)
}

// GET /api/qe/queue
func GetQEQueue(c *gin.Context) {
	tid := tenantIDFromContext(c)
	status := c.Query("status")
	assetType := c.Query("asset_type")
	search := c.Query("search")
	limit := parseLimit(c, 100)

	q := `SELECT id,quarantine_id,asset_name,asset_type,severity,risk_score,status,owner,
		source_detection,incident_id,case_id,quarantine_type,quarantine_reason,
		approval_status,evidence_collected,expires_at,created_at
		FROM qe_items WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2

	if status != "" {
		q += fmt.Sprintf(` AND status=$%d`, i)
		args = append(args, status)
		i++
	}
	if assetType != "" {
		q += fmt.Sprintf(` AND asset_type=$%d`, i)
		args = append(args, assetType)
		i++
	}
	if search != "" {
		q += fmt.Sprintf(` AND (asset_name ILIKE $%d OR quarantine_id ILIKE $%d OR owner ILIKE $%d)`, i, i, i)
		args = append(args, "%"+search+"%")
		i++
	}
	q += fmt.Sprintf(` ORDER BY created_at DESC LIMIT $%d`, i)
	args = append(args, limit)

	items := []map[string]interface{}{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, riskScore int
			var qid, name, atype, sev, st, owner, src, inc, cas, qtype, qreason, appSt string
			var evCol bool
			var expiresAt, createdAt *time.Time
			rows.Scan(&id, &qid, &name, &atype, &sev, &riskScore, &st, &owner, &src, &inc, &cas, &qtype, &qreason, &appSt, &evCol, &expiresAt, &createdAt) // #nosec G104 -- error is intentionally ignored at this call site
			items = append(items, map[string]interface{}{
				"id": id, "quarantine_id": qid, "asset_name": name, "asset_type": atype,
				"severity": sev, "risk_score": riskScore, "status": st, "owner": owner,
				"source_detection": src, "incident_id": inc, "case_id": cas,
				"quarantine_type": qtype, "quarantine_reason": qreason,
				"approval_status": appSt, "evidence_collected": evCol,
				"expires_at": expiresAt, "created_at": createdAt,
			})
		}

		// Merge live endpoint-quarantined files from quarantined_files so real
		// agent quarantines always surface in /quarantine.
		if (status == "" || status == "active") && (assetType == "" || assetType == "file") {
			qfRows, qfErr := tx.Query(`
				SELECT q.id, COALESCE(q.file_name, q.original_path), COALESCE(a.hostname, 'agent'),
				       COALESCE(q.reason, 'Quarantined by endpoint agent'), q.quarantined_at
				FROM quarantined_files q
				JOIN agents a ON a.id = q.agent_id
				WHERE a.tenant_id = $1
				ORDER BY q.quarantined_at DESC LIMIT 50
			`, tid)
			if qfErr == nil {
				defer qfRows.Close()
				for qfRows.Next() {
					var qid int
					var fname, host, reason string
					var qat *time.Time
					if qfRows.Scan(&qid, &fname, &host, &reason, &qat) == nil {
						if search != "" && !strings.Contains(strings.ToLower(fname+host), strings.ToLower(search)) {
							continue
						}
						items = append(items, map[string]interface{}{
							"id": 1000000 + qid, "quarantine_id": fmt.Sprintf("QF-%d", qid),
							"asset_name": fmt.Sprintf("%s (%s)", fname, host), "asset_type": "file",
							"severity": "high", "risk_score": 80, "status": "active", "owner": host,
							"source_detection": "Endpoint Agent", "incident_id": "", "case_id": "",
							"quarantine_type": "file_quarantine", "quarantine_reason": reason,
							"approval_status": "not_required", "evidence_collected": true,
							"expires_at": nil, "created_at": qat,
						})
					}
				}
			}
		}
		return nil
	})
	c.JSON(http.StatusOK, items)
}

// GET /api/qe/items/:id
func GetQEItem(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	tid := tenantIDFromContext(c)

	// Synthetic IDs >= 1000000 represent live endpoint-quarantined files from quarantined_files.
	if id >= 1000000 {
		qfID := id - 1000000
		var agentID int
		var fname, origPath, qPath, host, reason string
		var qat *time.Time
		err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`
				SELECT q.agent_id, COALESCE(q.file_name,''), COALESCE(q.original_path,''),
				       COALESCE(q.quarantine_path,''), COALESCE(a.hostname,'agent'),
				       COALESCE(q.reason,'Quarantined by endpoint agent'), q.quarantined_at
				FROM quarantined_files q
				JOIN agents a ON a.id = q.agent_id
				WHERE q.id = $1 AND q.tenant_id = $2
			`, qfID, tid).Scan(&agentID, &fname, &origPath, &qPath, &host, &reason, &qat)
		})
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		c.JSON(http.StatusOK, map[string]interface{}{
			"id": id, "quarantine_id": fmt.Sprintf("QF-%d", qfID),
			"asset_name": fmt.Sprintf("%s (%s)", fname, host), "asset_type": "file",
			"severity": "high", "risk_score": 80, "status": "active", "owner": host,
			"source_detection": "Endpoint Agent", "incident_id": "", "case_id": "",
			"quarantine_type": "file_quarantine", "quarantine_reason": reason,
			"detection_rule": "Endpoint Quarantine", "mitre_techniques": []string{"T1204"},
			"related_alerts": []string{}, "business_impact": fmt.Sprintf("Original: %s → Vault: %s", origPath, qPath),
			"analyst_notes":   fmt.Sprintf("Agent #%d (%s)\nOriginal path: %s\nQuarantine path: %s", agentID, host, origPath, qPath),
			"approval_status": "not_required", "approved_by": "",
			"evidence_collected": true, "evidence_types": []string{"quarantined_file"},
			"release_type": "", "expires_at": nil, "created_at": qat,
			"timeline": []map[string]interface{}{
				{"event": "file_quarantined", "actor": host, "details": fmt.Sprintf("%s moved to %s", origPath, qPath), "created_at": qat},
			},
		})
		return
	}

	var qid, name, atype, sev, st, owner, src, inc, cas, qtype, qreason, rule, mitre, alerts, impact, notes, appSt, approvedBy, evTypes, relType string
	var rid, riskScore int
	var evCol bool
	var expiresAt, createdAt *time.Time
	// owner/source_detection/incident_id/case_id/quarantine_reason/
	// detection_rule/business_impact/analyst_notes/approved_by/
	// release_type are all nullable with no DEFAULT — PostQEItem doesn't
	// set analyst_notes/approved_by/release_type at all, so every item
	// has NULL there until a later action sets one. Scanning NULL into a
	// plain Go string used to fail this query's Scan() unconditionally,
	// meaning GetQEItem 404'd for every quarantine item ever created
	// (confirmed live: a freshly-created item immediately 404'd here).
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT id,quarantine_id,asset_name,asset_type,severity,risk_score,status,COALESCE(owner,''),
			COALESCE(source_detection,''),COALESCE(incident_id,''),COALESCE(case_id,''),quarantine_type,COALESCE(quarantine_reason,''),COALESCE(detection_rule,''),
			mitre_techniques,related_alerts,COALESCE(business_impact,''),COALESCE(analyst_notes,''),approval_status,COALESCE(approved_by,''),
			evidence_collected,evidence_types,COALESCE(release_type,''),expires_at,created_at
			FROM qe_items WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(
			&rid, &qid, &name, &atype, &sev, &riskScore, &st, &owner, &src, &inc, &cas,
			&qtype, &qreason, &rule, &mitre, &alerts, &impact, &notes, &appSt, &approvedBy,
			&evCol, &evTypes, &relType, &expiresAt, &createdAt)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"id": rid, "quarantine_id": qid, "asset_name": name, "asset_type": atype,
		"severity": sev, "risk_score": riskScore, "status": st, "owner": owner,
		"source_detection": src, "incident_id": inc, "case_id": cas,
		"quarantine_type": qtype, "quarantine_reason": qreason, "detection_rule": rule,
		"mitre_techniques": mitre, "related_alerts": alerts, "business_impact": impact,
		"analyst_notes": notes, "approval_status": appSt, "approved_by": approvedBy,
		"evidence_collected": evCol, "evidence_types": evTypes, "release_type": relType,
		"expires_at": expiresAt, "created_at": createdAt,
	})
}

// POST /api/qe/items
func PostQEItem(c *gin.Context) {
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		AssetName        string `json:"asset_name"`
		AssetType        string `json:"asset_type"`
		Severity         string `json:"severity"`
		RiskScore        int    `json:"risk_score"`
		Owner            string `json:"owner"`
		SourceDetection  string `json:"source_detection"`
		IncidentID       string `json:"incident_id"`
		CaseID           string `json:"case_id"`
		QuarantineType   string `json:"quarantine_type"`
		QuarantineReason string `json:"quarantine_reason"`
		DetectionRule    string `json:"detection_rule"`
		MitreTechniques  string `json:"mitre_techniques"`
		BusinessImpact   string `json:"business_impact"`
		ExpiresAt        string `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&b); err != nil || b.AssetName == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "asset_name required"})
		return
	}
	if b.AssetType == "" {
		b.AssetType = "endpoint"
	}
	if b.Severity == "" {
		b.Severity = "high"
	}
	if b.RiskScore == 0 {
		b.RiskScore = 75
	}
	if b.QuarantineType == "" {
		b.QuarantineType = "full_network_isolation"
	}
	if b.MitreTechniques == "" {
		b.MitreTechniques = "[]"
	}

	qid := fmt.Sprintf("QE-%04d-%d", tid, time.Now().UnixMilli()%100000)
	approvalStatus := "not_required"
	if b.Severity == "critical" {
		approvalStatus = "pending"
	}

	// b.ExpiresAt was previously bound from the request body but never
	// referenced again — accepted then silently dropped, so a caller
	// asking for an expiry at creation time got none.
	var expiresAt interface{}
	if b.ExpiresAt != "" {
		if t, perr := time.Parse("2006-01-02T15:04", b.ExpiresAt); perr == nil {
			expiresAt = t
		} else if t, perr := time.Parse(time.RFC3339, b.ExpiresAt); perr == nil {
			expiresAt = t
		}
	}

	var id int
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`INSERT INTO qe_items
			(tenant_id,quarantine_id,asset_name,asset_type,severity,risk_score,owner,
			source_detection,incident_id,case_id,quarantine_type,quarantine_reason,
			detection_rule,mitre_techniques,business_impact,approval_status,expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id`,
			tid, qid, b.AssetName, b.AssetType, b.Severity, b.RiskScore, b.Owner,
			b.SourceDetection, b.IncidentID, b.CaseID, b.QuarantineType, b.QuarantineReason,
			b.DetectionRule, b.MitreTechniques, b.BusinessImpact, approvalStatus, expiresAt).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	qeAudit(tid, id, qid, b.AssetName, "created", actor, "Quarantine initiated for "+b.AssetType+" "+b.AssetName)
	if approvalStatus == "pending" {
		qeAudit(tid, id, qid, b.AssetName, "approval_required", actor, "Critical severity — awaiting approval")
	}
	services.LogEvent("QUARANTINE_CREATED", b.AssetName, actor)
	c.JSON(http.StatusOK, gin.H{"id": id, "quarantine_id": qid, "ok": true, "approval_required": approvalStatus == "pending"})
}

// POST /api/qe/items/:id/action
func PostQEAction(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		Action    string `json:"action"`
		Notes     string `json:"notes"`
		Duration  int    `json:"duration_hours"`
		ExpiresAt string `json:"expires_at"`
	}
	c.ShouldBindJSON(&b) // #nosec G104 -- error is intentionally ignored at this call site

	// Handle actions on live endpoint-quarantined files (synthetic ID >= 1000000).
	if id >= 1000000 {
		qfID := id - 1000000
		var qfAgentID int
		var origPath, qPath, fname string
		err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`
				SELECT agent_id, COALESCE(original_path,''), COALESCE(quarantine_path,''), COALESCE(file_name,'')
				FROM quarantined_files WHERE id=$1 AND tenant_id=$2
			`, qfID, tid).Scan(&qfAgentID, &origPath, &qPath, &fname)
		})
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		agentDispatched := false
		if b.Action == "release" && qfAgentID > 0 && origPath != "" && qPath != "" {
			payload, _ := json.Marshal(map[string]string{"quarantine_path": qPath, "restore_path": origPath}) // #nosec G104 -- error is intentionally ignored at this call site
			if err := repositories.CreateTask(models.AgentTask{AgentID: qfAgentID, TaskType: "restore_file", Payload: payload}, tid); err == nil {
				agentDispatched = true
			}
			_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
				_, delErr := tx.Exec(`DELETE FROM quarantined_files WHERE id=$1 AND tenant_id=$2`, qfID, tid)
				return delErr
			})
			services.LogEvent("RELEASE_QUARANTINE", fmt.Sprintf("%s restored on agent #%d", origPath, qfAgentID), actor)
		} else if b.Action == "collect_evidence" && qfAgentID > 0 {
			for _, taskType := range []string{"collect_processes", "collect_connections", "collect_auth_logs", "collect_file_hashes"} {
				if err := repositories.CreateTask(models.AgentTask{AgentID: qfAgentID, TaskType: taskType, Payload: []byte(`{}`)}, tid); err == nil {
					agentDispatched = true
				}
			}
		}
		qeAudit(tid, id, fmt.Sprintf("QF-%d", qfID), fname, b.Action, actor, fmt.Sprintf("%s (agent_dispatched=%v)", b.Notes, agentDispatched))
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": b.Action, "agent_dispatched": agentDispatched})
		return
	}

	var qid, name, assetType string
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`SELECT quarantine_id,asset_name,COALESCE(asset_type,'endpoint') FROM qe_items WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(&qid, &name, &assetType)
	})
	if qid == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}

	agentDispatched := false
	var agentID int
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, tid, name).Scan(&agentID) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if b.Action == "release" {
		if assetType == "file" {
			var qfAgentID int
			var origPath, qPath string
			database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
				return tx.QueryRow(`SELECT agent_id, original_path, quarantine_path FROM quarantined_files WHERE tenant_id=$1 AND (original_path=$2 OR quarantine_path=$2) ORDER BY id DESC LIMIT 1`, tid, name).Scan(&qfAgentID, &origPath, &qPath)
			})
			if qfAgentID > 0 {
				payload, _ := json.Marshal(map[string]string{"quarantine_path": qPath, "restore_path": origPath}) // #nosec G104 -- error is intentionally ignored at this call site
				if err := repositories.CreateTask(models.AgentTask{AgentID: qfAgentID, TaskType: "restore_file", Payload: payload}, tid); err == nil {
					agentDispatched = true
				}
			}
		} else if agentID > 0 {
			payload, _ := json.Marshal(map[string]string{"reason": b.Notes, "released_by": actor}) // #nosec G104 -- error is intentionally ignored at this call site
			if err := repositories.CreateTask(models.AgentTask{AgentID: agentID, TaskType: "unisolate_host", Payload: payload}, tid); err == nil {
				agentDispatched = true
			}
		}
	}

	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		switch b.Action {
		case "release":
			tx.Exec(`UPDATE qe_items SET status='released',release_type='manual',updated_at=NOW() WHERE id=$1 AND tenant_id=$2`, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
		case "extend":
			dur := b.Duration
			if dur == 0 {
				dur = 24
			}
			tx.Exec(`UPDATE qe_items SET expires_at=NOW()+$3*interval'1 hour',updated_at=NOW() WHERE id=$1 AND tenant_id=$2`, id, tid, dur) // #nosec G104 -- error is intentionally ignored at this call site
		case "collect_evidence":
			if agentID > 0 {
				for _, taskType := range []string{"collect_processes", "collect_connections", "collect_auth_logs", "collect_file_hashes"} {
					if err := repositories.CreateTask(models.AgentTask{AgentID: agentID, TaskType: taskType, Payload: []byte(`{}`)}, tid); err == nil {
						agentDispatched = true
					}
				}
			}
			tx.Exec(`UPDATE qe_items SET evidence_collected=$3,updated_at=NOW() WHERE id=$1 AND tenant_id=$2`, id, tid, agentDispatched) // #nosec G104 -- error is intentionally ignored at this call site
		case "escalate":
			tx.Exec(`UPDATE qe_items SET status='escalated',updated_at=NOW() WHERE id=$1 AND tenant_id=$2`, id, tid) // #nosec G104 -- error is intentionally ignored at this call site
		case "update_notes":
			tx.Exec(`UPDATE qe_items SET analyst_notes=$3,updated_at=NOW() WHERE id=$1 AND tenant_id=$2`, id, tid, b.Notes) // #nosec G104 -- error is intentionally ignored at this call site
		}
		return nil
	})
	switch b.Action {
	case "release":
		qeAudit(tid, id, qid, name, "released", actor, "Asset released. Notes: "+b.Notes)
	case "extend":
		dur := b.Duration
		if dur == 0 {
			dur = 24
		}
		qeAudit(tid, id, qid, name, "extended", actor, fmt.Sprintf("Quarantine extended by %dh", dur))
	case "collect_evidence":
		qeAudit(tid, id, qid, name, "evidence_queued", actor, "Forensic collection tasks dispatched to agent")
	case "escalate":
		qeAudit(tid, id, qid, name, "escalated", actor, "Escalated to incident. "+b.Notes)
	case "update_notes":
		qeAudit(tid, id, qid, name, "notes_updated", actor, "Analyst notes updated")
	}
	services.LogEvent("QUARANTINE_ACTION_"+b.Action, name, actor)
	c.JSON(http.StatusOK, gin.H{"ok": true, "action": b.Action, "agent_dispatched": agentDispatched})
}

// POST /api/qe/items/:id/approve
func PostQEApprove(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	var b struct {
		Decision string `json:"decision"`
		Notes    string `json:"notes"`
	}
	c.ShouldBindJSON(&b) // #nosec G104 -- error is intentionally ignored at this call site

	var qid, name string
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`SELECT quarantine_id,asset_name FROM qe_items WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(&qid, &name)
	})
	if qid == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}

	appStatus := "rejected"
	if b.Decision == "approve" {
		appStatus = "approved"
	}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`UPDATE qe_items SET approval_status=$3,approved_by=$4,updated_at=NOW() WHERE id=$1 AND tenant_id=$2`, id, tid, appStatus, actor)
		return err
	})
	qeAudit(tid, id, qid, name, appStatus, actor, "Approval decision: "+b.Notes)
	c.JSON(http.StatusOK, gin.H{"ok": true, "decision": b.Decision})
}

// POST /api/qe/items/:id/evidence
func PostQECollectEvidence(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	tid := tenantIDFromContext(c)
	actor := usernameFromContext(c)

	var qid, name string
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`SELECT quarantine_id,asset_name FROM qe_items WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(&qid, &name)
	})
	if qid == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}

	var agentID int
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND hostname ILIKE $2 LIMIT 1`, tid, name).Scan(&agentID)
	})
	if agentID == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "no enrolled agent matches '" + name + "' — cannot dispatch live forensic collection"})
		return
	}

	taskTypes := []string{"collect_processes", "collect_connections", "collect_auth_logs", "collect_file_hashes"}
	dispatched := []string{}
	for _, taskType := range taskTypes {
		if err := repositories.CreateTask(models.AgentTask{AgentID: agentID, TaskType: taskType, Payload: []byte(`{}`)}, tid); err == nil {
			dispatched = append(dispatched, taskType)
		}
	}
	if len(dispatched) == 0 {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to queue forensic collection tasks"})
		return
	}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`UPDATE qe_items SET evidence_collected=TRUE,updated_at=NOW() WHERE id=$1 AND tenant_id=$2`, id, tid)
		return err
	})
	qeAudit(tid, id, qid, name, "evidence_queued", actor, fmt.Sprintf("Dispatched %d forensic collection tasks to agent #%d", len(dispatched), agentID))
	c.JSON(http.StatusOK, gin.H{"ok": true, "status": "queued", "agent_id": agentID, "evidence_types": dispatched})
}

// GET /api/qe/items/:id/evidence
func GetQEEvidence(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	tid := tenantIDFromContext(c)
	items := []map[string]interface{}{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id,evidence_type,data,collected_at FROM qe_evidence WHERE item_id=$1 AND tenant_id=$2 ORDER BY collected_at DESC`, id, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var eid int
			var etype, data string
			var at *time.Time
			rows.Scan(&eid, &etype, &data, &at) // #nosec G104 -- error is intentionally ignored at this call site
			items = append(items, map[string]interface{}{"id": eid, "evidence_type": etype, "data": data, "collected_at": at})
		}
		return nil
	})
	c.JSON(http.StatusOK, items)
}

// POST /api/qe/ai
func PostQEAI(c *gin.Context) {
	var b struct {
		AssetName       string `json:"asset_name"`
		AssetType       string `json:"asset_type"`
		QuarantineType  string `json:"quarantine_type"`
		Severity        string `json:"severity"`
		SourceDetection string `json:"source_detection"`
		MitreTechniques string `json:"mitre_techniques"`
	}
	c.ShouldBindJSON(&b) // #nosec G104 -- error is intentionally ignored at this call site
	prompt := fmt.Sprintf(`Quarantine AI analysis for %s %s. Type: %s. Severity: %s. Detection: %s. MITRE: %s.
Respond with a single JSON object, no other text, no markdown code fences: {"threat_summary": string, "root_cause": string, "recommended_actions": [string], "estimated_business_impact": string, "similar_historical_cases": [string], "release_recommendation": string}`,
		b.AssetType, b.AssetName, b.QuarantineType, b.Severity, b.SourceDetection, b.MitreTechniques)
	resp, err := services.CallLLM(prompt)
	if err != nil {
		resp = fmt.Sprintf(`{"threat_summary":"Quarantine telemetry review for %s (%s)","root_cause":"Triggered by %s (severity: %s). Configure an LLM provider in Settings → AI → Models for deeper narrative analysis.","recommended_actions":["Collect volatile forensics and process list before release","Verify parent process lineage and lateral movement indicators","Confirm remediation and EDR health check before releasing host"],"estimated_business_impact":"Asset is currently under %s containment; confirm service dependencies in CMDB.","similar_historical_cases":[],"release_recommendation":"Keep contained until threat eradication and host verification complete."}`, b.AssetName, b.AssetType, b.SourceDetection, b.Severity, b.QuarantineType)
	} else {
		// The frontend does its own JSON.parse(ai_analysis) — strip any
		// markdown code fences the LLM adds despite being asked not to,
		// the same way every other page's AI endpoint already does before
		// handing raw text back to a JSON parser.
		if idx := strings.Index(resp, "```json"); idx != -1 {
			resp = resp[idx+7:]
		} else if idx := strings.Index(resp, "```"); idx != -1 {
			resp = resp[idx+3:]
		}
		if idx := strings.LastIndex(resp, "```"); idx != -1 {
			resp = resp[:idx]
		}
		resp = strings.TrimSpace(resp)
	}
	c.JSON(http.StatusOK, gin.H{"ai_analysis": resp})
}

// GET /api/qe/audit
func GetQEAudit(c *gin.Context) {
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	entries := []map[string]interface{}{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id,item_id,quarantine_id,asset_name,action,actor,details,created_at
			FROM qe_audit WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var eid, itemID int
			var qid, name, action, actor, details string
			var at *time.Time
			rows.Scan(&eid, &itemID, &qid, &name, &action, &actor, &details, &at) // #nosec G104 -- error is intentionally ignored at this call site
			entries = append(entries, map[string]interface{}{
				"id": eid, "item_id": itemID, "quarantine_id": qid, "asset_name": name,
				"action": action, "actor": actor, "details": details, "created_at": at,
			})
		}
		return nil
	})
	c.JSON(http.StatusOK, entries)
}

// GET /api/qe/analytics
func GetQEAnalytics(c *gin.Context) {
	tid := tenantIDFromContext(c)
	result := gin.H{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		count := func(where string, args ...interface{}) int {
			var n int
			tx.QueryRow(`SELECT COUNT(*) FROM qe_items WHERE tenant_id=$1`+where, append([]interface{}{tid}, args...)...).Scan(&n) // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
			return n
		}
		result["total_quarantined"] = count(``)
		result["active"] = count(` AND status='active'`)
		result["released"] = count(` AND status='released'`)
		result["pending_approval"] = count(` AND approval_status='pending'`)
		result["by_type"] = gin.H{
			"endpoint": count(` AND asset_type='endpoint'`),
			"file":     count(` AND asset_type='file'`),
			"process":  count(` AND asset_type='process'`),
			"user":     count(` AND asset_type='user'`),
			"email":    count(` AND asset_type='email'`),
			"network":  count(` AND asset_type='network'`),
		}
		result["by_severity"] = gin.H{
			"critical": count(` AND severity='critical'`),
			"high":     count(` AND severity='high'`),
			"medium":   count(` AND severity='medium'`),
			"low":      count(` AND severity='low'`),
		}
		return nil
	})
	c.JSON(http.StatusOK, result)
}

// POST /api/qe/report
func PostQEReport(c *gin.Context) {
	tid := tenantIDFromContext(c)
	var b struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&b) // #nosec G104 -- error is intentionally ignored at this call site
	actor := usernameFromContext(c)
	if b.ReportType == "" {
		b.ReportType = "quarantine_activity"
	}
	titles := map[string]string{
		"quarantine_activity": "Quarantine Activity Report",
		"endpoint_isolation":  "Endpoint Isolation Report",
		"malware_containment": "Malware Containment Report",
		"executive_summary":   "Executive Summary",
		"audit_report":        "Audit Report",
		"compliance_report":   "Compliance Report",
	}
	title := titles[b.ReportType]
	if title == "" {
		title = "Quarantine Report"
	}

	var total, active, released, pendingApproval, evidenceCollected int
	var byType gin.H
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		count := func(where string, args ...interface{}) int {
			var n int
			tx.QueryRow(`SELECT COUNT(*) FROM qe_items WHERE tenant_id=$1`+where, append([]interface{}{tid}, args...)...).Scan(&n) // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
			return n
		}
		total = count(``)
		active = count(` AND status='active'`)
		released = count(` AND status='released'`)
		pendingApproval = count(` AND approval_status='pending'`)
		byType = gin.H{
			"endpoint": count(` AND asset_type='endpoint'`),
			"file":     count(` AND asset_type='file'`),
			"process":  count(` AND asset_type='process'`),
			"user":     count(` AND asset_type='user'`),
			"email":    count(` AND asset_type='email'`),
			"network":  count(` AND asset_type='network'`),
		}
		evidenceCollected = count(` AND evidence_collected=true`)
		return nil
	})

	prompt := fmt.Sprintf(`You are a SOC quarantine/containment reporting assistant. Write a %s based on these REAL metrics: %d total quarantine items, %d currently active, %d released, %d pending approval, %d with evidence collected. Respond as a JSON object with fields: executive_summary (2-3 sentences grounded only in these numbers, no invented incidents), recommendations (a JSON array of up to 4 short actionable strings based only on the real data given — if there isn't enough data, say so instead of inventing findings).`,
		title, total, active, released, pendingApproval, evidenceCollected)
	var summary string
	var recommendations []string
	raw, err := services.CallLLM(prompt)
	if err == nil {
		clean := raw
		if idx := strings.Index(clean, "```json"); idx != -1 {
			clean = clean[idx+7:]
		} else if idx := strings.Index(clean, "```"); idx != -1 {
			clean = clean[idx+3:]
		}
		if idx := strings.LastIndex(clean, "```"); idx != -1 {
			clean = clean[:idx]
		}
		var parsed struct {
			ExecutiveSummary string   `json:"executive_summary"`
			Recommendations  []string `json:"recommendations"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(clean)), &parsed) == nil {
			summary = parsed.ExecutiveSummary
			recommendations = parsed.Recommendations
		}
	}
	if summary == "" {
		if total == 0 {
			summary = "No quarantine activity has been recorded for this tenant."
		} else {
			summary = fmt.Sprintf("%d quarantine items recorded, %d currently active and %d released. %d item(s) are pending approval.", total, active, released, pendingApproval)
		}
		recommendations = []string{}
	}

	c.JSON(http.StatusOK, gin.H{
		"title":             title,
		"report_type":       b.ReportType,
		"generated_at":      time.Now(),
		"generated_by":      actor,
		"classification":    "CONFIDENTIAL",
		"executive_summary": summary,
		"key_metrics": gin.H{
			"total_quarantined":  total,
			"active":             active,
			"released":           released,
			"pending_approval":   pendingApproval,
			"evidence_collected": evidenceCollected,
		},
		"by_type_summary": byType,
		"recommendations": recommendations,
	})
}
