package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// UpdateIncidentStatus — PUT /api/incidents/:id/status
// Body: { "status": "open" | "investigating" | "resolved" | "closed" }
func UpdateIncidentStatus(c *gin.Context) {

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid incident id"})
		return
	}

	// Verify the incident belongs to the caller's tenant before mutating it.
	if _, err := repositories.GetIncidentByID(c.Param("id"), tenantIDFromContext(c)); err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}

	var body struct {
		Status string `json:"status"`
	}

	if err := c.ShouldBindJSON(&body); err != nil || body.Status == "" {
		c.JSON(400, gin.H{"error": "status is required"})
		return
	}

	valid := map[string]bool{"open": true, "investigating": true, "resolved": true, "closed": true}
	if !valid[body.Status] {
		c.JSON(400, gin.H{"error": "status must be: open, investigating, resolved, or closed"})
		return
	}

	if err := services.UpdateIncidentStatus(id, body.Status, tenantIDFromContext(c)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(404, gin.H{"error": "incident not found"})
			return
		}
		slog.Error("incident status update failed", "incident_id", id, "error", err)
		c.JSON(500, gin.H{"error": "could not update incident status"})
		return
	}

	username, _ := c.Get("username")
	services.LogEvent("UPDATE_INCIDENT_STATUS",
		"incident "+strconv.Itoa(id)+" → "+body.Status,
		username.(string),
	)

	c.JSON(200, gin.H{"message": "Status updated", "status": body.Status})
}

// AddIncidentNote — POST /api/incidents/:id/notes
// Body: { "note": "..." }
func AddIncidentNote(c *gin.Context) {

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid incident id"})
		return
	}

	// Verify the incident belongs to the caller's tenant before mutating it.
	if _, err := repositories.GetIncidentByID(c.Param("id"), tenantIDFromContext(c)); err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}

	var body struct {
		Note string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Note) == "" {
		c.JSON(400, gin.H{"error": "note is required"})
		return
	}

	username, _ := c.Get("username")
	user := "admin"
	if username != nil {
		user = username.(string)
	}

	if err := services.AddIncidentEvent(id, "note", body.Note, user, tenantIDFromContext(c)); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"message": "Note added"})
}

// GetIncidentAlerts — GET /api/incidents/:id/alerts
// Returns alerts that were linked to the incident via alert clustering.
func GetIncidentAlerts(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid incident id"})
		return
	}
	tenantID := tenantIDFromContext(c)

	if _, err := repositories.GetIncidentByID(fmt.Sprintf("%d", id), tenantID); err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}

	alerts, err := readLinkedIncidentAlerts(c.Request.Context(), id, tenantID)
	if err != nil {
		c.JSON(500, gin.H{"error": "linked alerts are unavailable"})
		return
	}
	c.JSON(200, alerts)
}

type linkedIncidentAlert struct {
	ID         int       `json:"id"`
	AgentID    int       `json:"agent_id"`
	Severity   string    `json:"severity"`
	RuleName   string    `json:"rule_name"`
	CreatedAt  time.Time `json:"created_at"`
	LogMessage string    `json:"-"`
	Technique  string    `json:"-"`
}

const incidentAlertLinks = `
	SELECT c.auto_incident_id AS incident_id, m.alert_id FROM alert_clusters c
	JOIN alert_cluster_members m ON m.cluster_id = c.id
	WHERE c.tenant_id = $1 AND c.auto_incident_id IS NOT NULL
	UNION
	SELECT incident_id, trigger_alert_id FROM correlation_matches
	WHERE tenant_id = $1 AND incident_id IS NOT NULL AND trigger_alert_id IS NOT NULL`

func readLinkedIncidentAlerts(ctx context.Context, incidentID, tenantID int) ([]linkedIncidentAlert, error) {
	alerts := []linkedIncidentAlert{}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT a.id, COALESCE(a.agent_id,0), COALESCE(a.severity,''), COALESCE(a.rule_name,''),
			       a.created_at AT TIME ZONE 'UTC', COALESCE(a.log_message,''), COALESCE(a.mitre_technique,'')
			FROM alerts a JOIN (`+incidentAlertLinks+`) links ON links.alert_id = a.id
			WHERE a.tenant_id = $1 AND links.incident_id = $2
			ORDER BY a.created_at DESC, a.id DESC LIMIT 50
		`, tenantID, incidentID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var alert linkedIncidentAlert
			if err := rows.Scan(&alert.ID, &alert.AgentID, &alert.Severity, &alert.RuleName, &alert.CreatedAt, &alert.LogMessage, &alert.Technique); err != nil {
				rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
				return err
			}
			alerts = append(alerts, alert)
		}
		if err := rows.Err(); err != nil {
			rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
			return err
		}
		rows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		// For standalone incidents auto-created directly from a high/critical alert
		// (fingerprint = "incident-<agent_id>-<rule-slug>"), also surface the
		// triggering alert(s) when no cluster or correlation match row exists.
		if len(alerts) == 0 {
			frows, ferr := tx.QueryContext(ctx, `
				SELECT a.id, COALESCE(a.agent_id,0), COALESCE(a.severity,''), COALESCE(a.rule_name,''),
				       a.created_at AT TIME ZONE 'UTC', COALESCE(a.log_message,''), COALESCE(a.mitre_technique,'')
				FROM incidents i
				JOIN alerts a ON a.tenant_id = i.tenant_id AND a.agent_id = i.agent_id
				 AND i.fingerprint = ('incident-' || a.agent_id::text || '-' || LOWER(REPLACE(a.rule_name, ' ', '-')))
				WHERE i.tenant_id = $1 AND i.id = $2
				ORDER BY a.created_at DESC, a.id DESC LIMIT 50
			`, tenantID, incidentID)
			if ferr != nil {
				return ferr
			}
			defer frows.Close()
			for frows.Next() {
				var alert linkedIncidentAlert
				if err := frows.Scan(&alert.ID, &alert.AgentID, &alert.Severity, &alert.RuleName, &alert.CreatedAt, &alert.LogMessage, &alert.Technique); err != nil {
					return err
				}
				alerts = append(alerts, alert)
			}
			return frows.Err()
		}
		return nil
	})
	return alerts, err
}

// UpdateIncidentSeverity — PATCH /api/incidents/:id/severity
// Body: { "severity": "low" | "medium" | "high" | "critical" }
func UpdateIncidentSeverity(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid incident id"})
		return
	}
	tenantID := tenantIDFromContext(c)

	if _, err := repositories.GetIncidentByID(fmt.Sprintf("%d", id), tenantID); err != nil {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}

	var body struct {
		Severity string `json:"severity"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Severity == "" {
		c.JSON(400, gin.H{"error": "severity is required"})
		return
	}

	valid := map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
	if !valid[body.Severity] {
		c.JSON(400, gin.H{"error": "severity must be: low, medium, high, or critical"})
		return
	}

	ctx := c.Request.Context()
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var updatedID int
		return tx.QueryRowContext(ctx, `UPDATE incidents SET severity = $1 WHERE id = $2 AND tenant_id = $3 RETURNING id`,
			body.Severity, id, tenantID).Scan(&updatedID)
	})
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "could not update incident severity"})
		return
	}

	c.JSON(200, gin.H{"severity": body.Severity})
}
