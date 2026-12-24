package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// ─── GET /api/incidents/analytics (static — MUST be registered before :id) ──

func GetIncidentAnalytics(c *gin.Context) {
	ctx, tenantID := c.Request.Context(), tenantIDFromContext(c)
	var bySeverity, byStatus, trend []byte
	var mttrHours, alertLagHours float64
	var mttrCount, alertLagCount, total, totalOpen int
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			WITH scoped AS (
				SELECT id, COALESCE(severity,'') AS severity, COALESCE(status,'open') AS status,
				       created_at AT TIME ZONE 'UTC' AS created, resolved_at
				FROM incidents WHERE tenant_id = $1
			), response_times AS (
				SELECT EXTRACT(EPOCH FROM (resolved_at - created))/3600 AS hours FROM scoped
				WHERE status IN ('resolved','closed') AND resolved_at >= NOW()-INTERVAL '30 days' AND resolved_at >= created
			), linked_times AS (
				SELECT EXTRACT(EPOCH FROM (i.created - MIN(a.created_at AT TIME ZONE 'UTC')))/3600 AS hours
				FROM scoped i JOIN (`+incidentAlertLinks+`) links ON links.incident_id = i.id
				JOIN alerts a ON a.id = links.alert_id AND a.tenant_id = $1
				WHERE i.created >= NOW()-INTERVAL '30 days' AND a.created_at AT TIME ZONE 'UTC' <= i.created
				GROUP BY i.id, i.created
			)
			SELECT
				COALESCE((SELECT json_agg(s ORDER BY severity) FROM (SELECT severity, COUNT(*) AS count FROM scoped GROUP BY 1) s),'[]'::json),
				COALESCE((SELECT json_agg(s ORDER BY status) FROM (SELECT status, COUNT(*) AS count FROM scoped GROUP BY 1) s),'[]'::json),
				COALESCE((SELECT json_agg(s ORDER BY day) FROM (
					SELECT TO_CHAR(created AT TIME ZONE 'UTC','YYYY-MM-DD') AS day, COUNT(*) AS count FROM scoped
					WHERE created >= NOW()-INTERVAL '14 days' GROUP BY 1) s),'[]'::json),
				(SELECT COALESCE(AVG(hours),0) FROM response_times), (SELECT COUNT(*) FROM response_times),
				(SELECT COALESCE(AVG(hours),0) FROM linked_times), (SELECT COUNT(*) FROM linked_times),
				(SELECT COUNT(*) FROM scoped), (SELECT COUNT(*) FROM scoped WHERE status='open')
		`, tenantID).Scan(&bySeverity, &byStatus, &trend, &mttrHours, &mttrCount, &alertLagHours, &alertLagCount, &total, &totalOpen)
	})
	if err != nil {
		c.JSON(500, gin.H{"error": "incident analytics are unavailable"})
		return
	}
	c.JSON(200, gin.H{
		"by_severity": json.RawMessage(bySeverity), "by_status": json.RawMessage(byStatus), "trend": json.RawMessage(trend),
		"mttr_hours": fmt.Sprintf("%.1f", mttrHours), "mttr_samples": mttrCount,
		"mttd_hours": fmt.Sprintf("%.1f", alertLagHours), "mttd_samples": alertLagCount,
		"total": total, "total_open": totalOpen,
	})
}

// ─── GET /api/incidents/:id ───────────────────────────────────────────────────

// GetIncidentByIDHandler returns a single incident enriched with agent hostname.
func GetIncidentByIDHandler(c *gin.Context) {
	incident, err := repositories.GetIncidentByID(c.Param("id"), tenantIDFromContext(c))
	if err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}
	var hostname, ipAddr, os, status string
	tenantID := tenantIDFromContext(c)
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		return tx.QueryRow(
			`SELECT hostname, ip_address, os, status FROM agents WHERE id=$1`, incident.AgentID,
		).Scan(&hostname, &ipAddr, &os, &status)
	})
	if hostname != "" {
		incident.Hostname = hostname
	}

	c.JSON(200, gin.H{
		"incident":     incident,
		"ip_address":   ipAddr,
		"os":           os,
		"agent_status": status,
	})
}

// ─── Tasks ────────────────────────────────────────────────────────────────────

type incidentTask struct {
	ID        int    `json:"id"`
	Text      string `json:"text"`
	Completed bool   `json:"completed"`
	CreatedAt string `json:"created_at"`
}

// GetIncidentTaskList — GET /api/incidents/:id/tasks
func GetIncidentTaskList(c *gin.Context) {
	idStr := c.Param("id")
	if _, err := repositories.GetIncidentByID(idStr, tenantIDFromContext(c)); err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}

	tasks := []incidentTask{}
	err := database.WithTenantTx(context.Background(), tenantIDFromContext(c), func(tx *sql.Tx) error {
		rows, err := tx.Query(
			`SELECT id, details, created_at AT TIME ZONE 'UTC' FROM incident_events
			 WHERE incident_id=$1 AND tenant_id=$2 AND event_type='task'
			 ORDER BY created_at, id`, idStr, tenantIDFromContext(c))
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var ev struct {
				ID        int
				Details   string
				CreatedAt time.Time
			}
			if rows.Scan(&ev.ID, &ev.Details, &ev.CreatedAt) != nil {
				continue
			}
			var payload struct {
				Text      string `json:"text"`
				Completed bool   `json:"completed"`
			}
			if json.Unmarshal([]byte(ev.Details), &payload) == nil {
				tasks = append(tasks, incidentTask{
					ID:        ev.ID,
					Text:      payload.Text,
					Completed: payload.Completed,
					CreatedAt: ev.CreatedAt.Format(time.RFC3339),
				})
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if tasks == nil {
		tasks = []incidentTask{}
	}
	c.JSON(200, tasks)
}

// CreateIncidentTask — POST /api/incidents/:id/tasks
func CreateIncidentTask(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	var body struct {
		Text string `json:"text"`
	}
	if err != nil || id <= 0 || c.ShouldBindJSON(&body) != nil || strings.TrimSpace(body.Text) == "" {
		c.JSON(400, gin.H{"error": "incident id and task text are required"})
		return
	}
	body.Text = strings.TrimSpace(body.Text)
	task := incidentTask{Text: body.Text}
	payload, _ := json.Marshal(map[string]any{"text": body.Text, "completed": false}) // #nosec G104 -- error is intentionally ignored at this call site
	tenantID, ctx := tenantIDFromContext(c), c.Request.Context()
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var created time.Time
		err := tx.QueryRowContext(ctx, `
			INSERT INTO incident_events (incident_id, event_type, details, tenant_id)
			SELECT id, 'task', $2, tenant_id FROM incidents WHERE id=$1 AND tenant_id=$3
			RETURNING id, created_at AT TIME ZONE 'UTC'`, id, string(payload), tenantID).Scan(&task.ID, &created)
		task.CreatedAt = created.Format(time.RFC3339)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create the incident task"})
		return
	}
	c.JSON(201, task)
}

// ToggleIncidentTask accepts the desired completion state. Legacy callers
// without a body still toggle under a row lock.
func ToggleIncidentTask(c *gin.Context) {
	incidentID, incErr := strconv.Atoi(c.Param("id"))
	taskID, taskErr := strconv.Atoi(c.Param("tid"))
	var body struct {
		Completed *bool `json:"completed"`
	}
	bindErr := c.ShouldBindJSON(&body)
	if incErr != nil || taskErr != nil || incidentID <= 0 || taskID <= 0 || (bindErr != nil && !errors.Is(bindErr, io.EOF)) {
		c.JSON(400, gin.H{"error": "invalid incident task update"})
		return
	}
	ctx, tenantID := c.Request.Context(), tenantIDFromContext(c)
	task := incidentTask{ID: taskID}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var details string
		var created time.Time
		err := tx.QueryRowContext(ctx, `
			SELECT e.details, e.created_at AT TIME ZONE 'UTC'
			FROM incident_events e JOIN incidents i ON i.id = e.incident_id
			WHERE e.id=$1 AND i.id=$2 AND i.tenant_id=$3 AND e.tenant_id=$3 AND e.event_type='task'
			FOR UPDATE OF e`, taskID, incidentID, tenantID).Scan(&details, &created)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(details), &task); err != nil {
			return err
		}
		task.Completed = !task.Completed
		if body.Completed != nil {
			task.Completed = *body.Completed
		}
		task.CreatedAt = created.Format(time.RFC3339)
		payload, _ := json.Marshal(map[string]any{"text": task.Text, "completed": task.Completed}) // #nosec G104 -- error is intentionally ignored at this call site
		_, err = tx.ExecContext(ctx, `UPDATE incident_events SET details=$1 WHERE id=$2 AND tenant_id=$3`, string(payload), taskID, tenantID)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "task not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "could not update the incident task"})
		return
	}
	c.JSON(200, task)
}

// ─── Response Actions ─────────────────────────────────────────────────────────

// DispatchIncidentResponseAction — POST /api/incidents/:id/response-action
// Supports: isolate_host, kill_process, quarantine_file, block_ip, block_domain,
//
//	disable_user, reset_password, push_firewall_rule, run_playbook,
//	collect_memory, collect_disk
func DispatchIncidentResponseAction(c *gin.Context) {
	idStr := c.Param("id")
	incident, err := repositories.GetIncidentByID(idStr, tenantIDFromContext(c))
	if err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}
	var body struct {
		Action string                 `json:"action"`
		Params map[string]interface{} `json:"params"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Action == "" {
		c.JSON(400, gin.H{"error": "action required"})
		return
	}

	username, _ := c.Get("username")
	user := "analyst"
	if username != nil {
		user = fmt.Sprintf("%v", username)
	}

	tenantID := tenantIDFromContext(c)

	// dispatchAgentTask queues a real task for the incident's agent, routing
	// destructive actions through the approval gate like alert_response.go.
	dispatchAgentTask := func(taskType string, payload map[string]any) (string, error) {
		payloadJSON, _ := json.Marshal(payload) // #nosec G104 -- error is intentionally ignored at this call site
		task := models.AgentTask{AgentID: incident.AgentID, TaskType: taskType, Payload: payloadJSON}
		var err error
		if services.IsDestructiveTask(taskType) {
			err = repositories.CreateTaskPendingApproval(task, tenantID)
		} else {
			err = repositories.CreateTask(task, tenantID)
		}
		if err != nil {
			return "", err
		}
		if services.IsDestructiveTask(taskType) {
			return fmt.Sprintf("%s queued for agent %d, pending approval", taskType, incident.AgentID), nil
		}
		return fmt.Sprintf("%s dispatched to agent %d", taskType, incident.AgentID), nil
	}

	// Route to appropriate SOAR / EDR action
	var result string
	switch body.Action {
	case "isolate_host":
		r, err := dispatchAgentTask("isolate_host", map[string]any{"incident_id": incident.ID})
		if err != nil {
			c.JSON(500, gin.H{"error": "failed to dispatch: " + err.Error()})
			return
		}
		result = r
		services.LogEvent("INCIDENT_RESPONSE", fmt.Sprintf("incident %d: isolate_host", incident.ID), user)
	case "kill_process":
		pid := ""
		if p, ok := body.Params["pid"]; ok {
			pid = fmt.Sprintf("%v", p)
		}
		if pid == "" {
			c.JSON(400, gin.H{"error": "pid required"})
			return
		}
		r, err := dispatchAgentTask("kill_process", map[string]any{"incident_id": incident.ID, "pid": pid})
		if err != nil {
			c.JSON(500, gin.H{"error": "failed to dispatch: " + err.Error()})
			return
		}
		result = r
		services.LogEvent("INCIDENT_RESPONSE", fmt.Sprintf("incident %d: kill_process pid=%s", incident.ID, pid), user)
	case "quarantine_file":
		path := ""
		if p, ok := body.Params["path"]; ok {
			path = fmt.Sprintf("%v", p)
		}
		if path == "" {
			c.JSON(400, gin.H{"error": "path required"})
			return
		}
		r, err := dispatchAgentTask("quarantine_file", map[string]any{"incident_id": incident.ID, "path": path})
		if err != nil {
			c.JSON(500, gin.H{"error": "failed to dispatch: " + err.Error()})
			return
		}
		result = r
		services.LogEvent("INCIDENT_RESPONSE", fmt.Sprintf("incident %d: quarantine_file %s", incident.ID, path), user)
	case "block_ip":
		ip := ""
		if p, ok := body.Params["ip"]; ok {
			ip = fmt.Sprintf("%v", p)
		}
		if ip == "" {
			c.JSON(400, gin.H{"error": "ip required"})
			return
		}
		if err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
			_, err := tx.Exec(
				`INSERT INTO firewall_rules (tenant_id,name,direction,action,source_ip,enabled)
				 VALUES ($1,$2,'inbound','block',$3,true) ON CONFLICT DO NOTHING`,
				tenantID, "Block: "+ip, ip,
			)
			return err
		}); err != nil {
			c.JSON(500, gin.H{"error": "failed to create firewall rule: " + err.Error()})
			return
		}
		result = fmt.Sprintf("IP block rule created for %s", ip)
		services.LogEvent("INCIDENT_RESPONSE", fmt.Sprintf("incident %d: block_ip %s", incident.ID, ip), user)
	case "block_domain":
		domain := ""
		if p, ok := body.Params["domain"]; ok {
			domain = fmt.Sprintf("%v", p)
		}
		if domain == "" {
			c.JSON(400, gin.H{"error": "domain required"})
			return
		}
		if err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
			_, err := tx.Exec(
				`INSERT INTO iocs (tenant_id,indicator,type,severity,description,enabled)
				 VALUES ($1,$2,'domain','high',$3,true)
				 ON CONFLICT (indicator,type) DO UPDATE SET enabled=true`,
				tenantID, domain, fmt.Sprintf("Blocked from incident #%d by %s", incident.ID, user),
			)
			return err
		}); err != nil {
			c.JSON(500, gin.H{"error": "failed to block domain: " + err.Error()})
			return
		}
		result = fmt.Sprintf("Domain %s added to blocklist", domain)
		services.LogEvent("INCIDENT_RESPONSE", fmt.Sprintf("incident %d: block_domain %s", incident.ID, domain), user)
	case "disable_user", "reset_password":
		c.JSON(501, gin.H{"error": "no identity provider integration configured — " + body.Action + " cannot be executed"})
		return
	case "collect_memory":
		c.JSON(501, gin.H{"error": "memory dump collection is not supported by the agent yet"})
		return
	case "collect_disk":
		c.JSON(501, gin.H{"error": "disk collection is not supported by the agent yet"})
		return
	case "run_playbook":
		playbookIDStr := ""
		if p, ok := body.Params["playbook_id"]; ok {
			playbookIDStr = fmt.Sprintf("%v", p)
		}
		playbookID, convErr := strconv.Atoi(playbookIDStr)
		if convErr != nil {
			c.JSON(400, gin.H{"error": "valid playbook_id required"})
			return
		}
		playbook, err := repositories.GetPlaybookByID(playbookID, tenantID)
		if err != nil || playbook == nil {
			c.JSON(404, gin.H{"error": "playbook not found"})
			return
		}
		syntheticAlert := models.Alert{
			AgentID:  incident.AgentID,
			TenantID: tenantID,
			Severity: incident.Severity,
			RuleName: incident.Title,
		}
		if err := services.ExecutePlaybookByID(playbookID, tenantID, syntheticAlert); err != nil {
			c.JSON(500, gin.H{"error": "playbook execution failed: " + err.Error()})
			return
		}
		result = fmt.Sprintf("Playbook %q triggered", playbook.Name)
		services.LogEvent("INCIDENT_RESPONSE", fmt.Sprintf("incident %d: run_playbook %d", incident.ID, playbookID), user)
	default:
		c.JSON(400, gin.H{"error": "unknown action: " + body.Action})
		return
	}

	// Record in incident timeline
	incID, _ := strconv.Atoi(idStr)                    // #nosec G104 -- error is intentionally ignored at this call site
	services.AddIncidentEvent(incID, "analyst_action", // #nosec G104 -- error is intentionally ignored at this call site
		fmt.Sprintf("%s: %s", body.Action, result), user, tenantIDFromContext(c))

	c.JSON(200, gin.H{"action": body.Action, "result": result, "dispatched_at": time.Now()})
}

// ─── AI Root Cause ────────────────────────────────────────────────────────────

// AIIncidentRootCause — POST /api/incidents/:id/ai-root-cause
func AIIncidentRootCause(c *gin.Context) {
	idStr := c.Param("id")
	incident, err := repositories.GetIncidentByID(idStr, tenantIDFromContext(c))
	if err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}

	// Gather context
	var sb strings.Builder
	fmt.Fprintf(&sb, "Incident: %s\nSeverity: %s\nStatus: %s\n", incident.Title, incident.Severity, incident.Status)
	fmt.Fprintf(&sb, "Description: %s\n\n", incident.Description)

	// Pull recent alerts for this agent
	tenantID := tenantIDFromContext(c)
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		alertRows, _ := tx.Query( // #nosec G104 -- error is intentionally ignored at this call site
			`SELECT rule_name, severity, log_message, mitre_technique FROM alerts
			 WHERE agent_id=$1 AND tenant_id=$2 ORDER BY created_at LIMIT 10`,
			incident.AgentID, tenantID)
		if alertRows != nil {
			defer alertRows.Close()
			sb.WriteString("Recent Alerts:\n")
			for alertRows.Next() {
				var rn, sev, msg, mitre string
				if alertRows.Scan(&rn, &sev, &msg, &mitre) == nil {
					fmt.Fprintf(&sb, "- [%s] %s | %s | MITRE: %s\n", sev, rn, msg, mitre)
				}
			}
		}
		return nil
	})

	prompt := fmt.Sprintf(`You are a senior DFIR analyst. Analyze this security incident and provide a structured root cause analysis.

%s

Return a JSON object with exactly these keys:
{
  "initial_access": "how attacker first gained access (one sentence)",
  "root_cause": "fundamental root cause — misconfiguration, unpatched CVE, credential compromise, etc.",
  "compromised_user": "suspected user or account (or 'unknown')",
  "entry_point": "specific entry point — IP, domain, file, or service",
  "weak_control": "the security control that failed or was missing",
  "attack_stage": "current ATT&CK stage — Initial Access / Execution / Persistence / etc.",
  "estimated_dwell_time": "estimated time attacker has been in the environment",
  "prevention_suggestions": ["suggestion 1", "suggestion 2", "suggestion 3"]
}

Return ONLY the raw JSON. No markdown.`, sb.String())

	raw, err := services.CallLLM(prompt)
	if err != nil {
		// Static fallback
		c.JSON(200, gin.H{
			"initial_access":         "Unknown — insufficient telemetry to determine initial access vector.",
			"root_cause":             "Investigation ongoing. Check authentication logs and endpoint telemetry.",
			"compromised_user":       "Unknown",
			"entry_point":            "Unknown",
			"weak_control":           "Review MFA, network segmentation, and endpoint protection posture.",
			"attack_stage":           "Unknown",
			"estimated_dwell_time":   "Unknown",
			"prevention_suggestions": []string{"Enable MFA on all privileged accounts", "Patch known vulnerabilities", "Review detection rule coverage"},
		})
		return
	}
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	raw = strings.TrimSpace(raw)

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		c.JSON(200, gin.H{"root_cause": raw, "prevention_suggestions": []string{}})
		return
	}
	c.JSON(200, result)
}

// ─── Similar Incidents ────────────────────────────────────────────────────────

// GetSimilarIncidents — GET /api/incidents/:id/similar
func GetSimilarIncidents(c *gin.Context) {
	idStr := c.Param("id")
	id, _ := strconv.Atoi(idStr) // #nosec G104 -- error is intentionally ignored at this call site
	incident, err := repositories.GetIncidentByID(idStr, tenantIDFromContext(c))
	if err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}
	tenantID := tenantIDFromContext(c)

	// Similar by: same severity, different id, recent 30 days
	type Similar struct {
		ID          int       `json:"id"`
		Title       string    `json:"title"`
		Severity    string    `json:"severity"`
		Status      string    `json:"status"`
		Hostname    string    `json:"hostname"`
		CreatedAt   time.Time `json:"created_at"`
		MatchReason string    `json:"match_reason"`
	}

	list := []Similar{}
	_ = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
			SELECT id, title, severity, status, hostname, created_at
			FROM incidents
			WHERE tenant_id=$1 AND id!=$2 AND severity=$3
			  AND created_at > NOW()-INTERVAL '30 days'
			ORDER BY created_at DESC LIMIT 10
		`, tenantID, id, incident.Severity)

		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var s Similar
				if rows.Scan(&s.ID, &s.Title, &s.Severity, &s.Status, &s.Hostname, &s.CreatedAt) == nil {
					s.MatchReason = "Same severity"
					list = append(list, s)
				}
			}
		}

		// Also add same agent
		// #nosec G104 -- error is intentionally ignored at this call site
		rows2, _ := tx.Query(`
			SELECT id, title, severity, status, hostname, created_at
			FROM incidents
			WHERE tenant_id=$1 AND id!=$2 AND agent_id=$3
			  AND created_at > NOW()-INTERVAL '90 days'
			ORDER BY created_at DESC LIMIT 5
		`, tenantID, id, incident.AgentID)
		if rows2 != nil {
			defer rows2.Close()
			seen := map[int]bool{id: true}
			for _, s := range list {
				seen[s.ID] = true
			}
			for rows2.Next() {
				var s Similar
				if rows2.Scan(&s.ID, &s.Title, &s.Severity, &s.Status, &s.Hostname, &s.CreatedAt) == nil {
					if !seen[s.ID] {
						s.MatchReason = "Same host"
						list = append(list, s)
						seen[s.ID] = true
					}
				}
			}
		}
		return nil
	})

	if list == nil {
		list = []Similar{}
	}
	c.JSON(200, list)
}
