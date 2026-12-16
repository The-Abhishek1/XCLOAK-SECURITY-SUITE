package api

import (
	"database/sql"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/repositories"
)

type DeepDiveReport struct {
	IncidentID      int                 `json:"incident_id"`
	Title           string              `json:"title"`
	Severity        string              `json:"severity"`
	GeneratedAt     time.Time           `json:"generated_at"`
	Timeline        []DeepDiveEvent     `json:"timeline"`
	AffectedAsset   DeepDiveAsset       `json:"affected_asset"`
	Indicators      []DeepDiveIndicator `json:"indicators"`
	AISummary       string              `json:"ai_summary"`
	Recommendations []string            `json:"recommendations"`
	MITRECoverage   []string            `json:"mitre_coverage"`
}

type DeepDiveEvent struct {
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"` // alert, note, status_change, task
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Severity  string `json:"severity,omitempty"`
}

type DeepDiveAsset struct {
	AgentID   int    `json:"agent_id"`
	Hostname  string `json:"hostname"`
	IPAddress string `json:"ip_address"`
	OS        string `json:"os"`
	Status    string `json:"status"`
	RiskLevel string `json:"risk_level"`
}

type DeepDiveIndicator struct {
	Type    string `json:"type"` // ip, domain, hash, process, file
	Value   string `json:"value"`
	Context string `json:"context"`
}

// GetIncidentDeepDive reports evidence explicitly associated with the incident.
func GetIncidentDeepDive(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		c.JSON(400, gin.H{"error": "invalid incident id"})
		return
	}
	ctx, tenantID := c.Request.Context(), tenantIDFromContext(c)
	incident, err := repositories.GetIncidentByID(idStr, tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "incident not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "incident report is unavailable"})
		return
	}
	alerts, err := readLinkedIncidentAlerts(ctx, id, tenantID)
	if err != nil {
		c.JSON(500, gin.H{"error": "incident evidence is unavailable"})
		return
	}
	events, err := repositories.GetIncidentEvents(idStr, tenantID)
	if err != nil {
		c.JSON(500, gin.H{"error": "incident timeline is unavailable"})
		return
	}
	report := DeepDiveReport{
		IncidentID: id, Title: incident.Title, Severity: incident.Severity, GeneratedAt: time.Now().UTC(),
		Timeline: []DeepDiveEvent{}, Indicators: []DeepDiveIndicator{}, Recommendations: []string{}, MITRECoverage: []string{},
		AffectedAsset: DeepDiveAsset{AgentID: incident.AgentID},
	}
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			SELECT COALESCE(a.hostname,''), COALESCE(a.ip_address,''), COALESCE(a.os,''), COALESCE(a.status,''),
			       COALESCE(r.risk_level,''), COALESCE(i.ai_summary,'')
			FROM incidents i
			LEFT JOIN agents a ON a.id = i.agent_id AND a.tenant_id = i.tenant_id
			LEFT JOIN asset_risk_scores r ON r.agent_id = a.id
			WHERE i.id = $1 AND i.tenant_id = $2`, id, tenantID).Scan(&report.AffectedAsset.Hostname,
			&report.AffectedAsset.IPAddress, &report.AffectedAsset.OS, &report.AffectedAsset.Status,
			&report.AffectedAsset.RiskLevel, &report.AISummary)
	})
	if err != nil {
		c.JSON(500, gin.H{"error": "incident report is unavailable"})
		return
	}
	techniques := make(map[string]struct{})
	for _, alert := range alerts {
		report.Timeline = append(report.Timeline, DeepDiveEvent{
			Timestamp: alert.CreatedAt.Format(time.RFC3339), Type: "alert",
			Title: alert.RuleName, Detail: alert.LogMessage, Severity: alert.Severity,
		})
		if alert.Technique != "" && alert.Technique != "T0000" {
			techniques[alert.Technique] = struct{}{}
		}
	}
	for _, event := range events {
		report.Timeline = append(report.Timeline, DeepDiveEvent{
			Timestamp: event.CreatedAt.Format(time.RFC3339), Type: event.EventType,
			Title: event.EventType, Detail: event.Details,
		})
	}
	for technique := range techniques {
		report.MITRECoverage = append(report.MITRECoverage, technique)
	}
	sort.Strings(report.MITRECoverage)
	sort.SliceStable(report.Timeline, func(i, j int) bool { return report.Timeline[i].Timestamp < report.Timeline[j].Timestamp })
	c.JSON(200, report)
}
