package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

type sourceHealth struct {
	ID               int        `json:"id"`
	Name             string     `json:"name"`
	DeviceType       string     `json:"device_type"`
	Enabled          bool       `json:"enabled"`
	Status           string     `json:"status"`
	LastEvent        *time.Time `json:"last_event"`
	EventCount       int64      `json:"event_count"`
	EventsLastMinute int64      `json:"events_last_minute"`
	DailyEvents      int64      `json:"daily_events"`
	EPS              float64    `json:"eps"`
}

func describeSource(src models.LogSource, windows map[int]repositories.LogSourceWindows, asOf time.Time) sourceHealth {
	var w repositories.LogSourceWindows
	var available bool
	if src.AgentID != nil {
		w, available = windows[*src.AgentID]
	}
	status := "waiting"
	switch {
	case !available:
		status = "unavailable"
	case !src.Enabled:
		status = "disabled"
	case src.LastEvent == nil:
	case asOf.Sub(*src.LastEvent) < 5*time.Minute:
		status = "online"
	case asOf.Sub(*src.LastEvent) < time.Hour:
		status = "warning"
	default:
		status = "offline"
	}
	return sourceHealth{
		ID: src.ID, Name: src.Name, DeviceType: src.DeviceType, Enabled: src.Enabled, Status: status,
		LastEvent: src.LastEvent, EventCount: src.EventCount,
		EventsLastMinute: w.Minute, DailyEvents: w.Day, EPS: float64(w.Minute) / 60,
	}
}

func requestLogSource(c *gin.Context) (models.LogSource, bool) {
	id, ok := logSourceID(c)
	if !ok {
		return models.LogSource{}, false
	}
	src, err := repositories.GetLogSource(c.Request.Context(), id, tenantIDFromContext(c))
	if err != nil {
		logSourceError(c, err)
		return models.LogSource{}, false
	}
	return src, true
}

func requestSourceHealth(c *gin.Context) (sourceHealth, bool) {
	src, ok := requestLogSource(c)
	if !ok {
		return sourceHealth{}, false
	}
	asOf := time.Now()
	windows, err := repositories.GetLogSourceWindows(c.Request.Context(), src.TenantID, &src.ID, asOf)
	if err != nil {
		logSourceError(c, err)
		return sourceHealth{}, false
	}
	return describeSource(src, windows, asOf), true
}

func GetLogSourceHealth(c *gin.Context) {
	if health, ok := requestSourceHealth(c); ok {
		c.JSON(200, health)
	}
}

func GetLogSourceStats(c *gin.Context) {
	if health, ok := requestSourceHealth(c); ok {
		c.JSON(200, gin.H{
			"status": health.Status, "eps": health.EPS, "events_last_minute": health.EventsLastMinute,
			"daily_events": health.DailyEvents,
		})
	}
}

func GetLogSourceParser(c *gin.Context) {
	src, ok := requestLogSource(c)
	if !ok {
		return
	}
	logs, err := repositories.GetRecentLogSourceEntries(c.Request.Context(), src)
	if err != nil {
		logSourceError(c, err)
		return
	}
	formats := make(map[string]int)
	for _, entry := range logs {
		format := entry.Format
		if format == "" {
			format = "unrecorded"
		}
		formats[format]++
	}
	c.JSON(200, gin.H{"configured_format": src.Format, "mode": "auto", "formats": formats, "sample_count": len(logs)})
}

func GetLogSourceRecentLogs(c *gin.Context) {
	src, ok := requestLogSource(c)
	if !ok {
		return
	}
	logs, err := repositories.GetRecentLogSourceEntries(c.Request.Context(), src)
	if err != nil {
		logSourceError(c, err)
		return
	}
	role := c.GetString("role")
	rawVisible := role != "" && role != "viewer"
	if !rawVisible {
		for i := range logs {
			logs[i].LogMessage = services.RestrictedLogMessage
			logs[i].Truncated = false
		}
	}
	c.JSON(200, gin.H{"logs": logs, "raw_visible": rawVisible})
}

func GetLogSourceReceiver(c *gin.Context) {
	udp, tcp := services.SyslogStatus()
	c.JSON(200, gin.H{"syslog_udp": udp, "syslog_tcp": tcp})
}

// This verifies stored receipts. A sender initiates both supported transports.
func TestLogSourceConnection(c *gin.Context) {
	health, ok := requestSourceHealth(c)
	if !ok {
		return
	}
	messages := map[string]string{
		"online":      "Events were received in the last five minutes.",
		"warning":     "The last event arrived between five and sixty minutes ago.",
		"offline":     "The last event arrived at least one hour ago.",
		"disabled":    "This source is disabled.",
		"waiting":     "No events have been received yet.",
		"unavailable": "This source has no dedicated log identity.",
	}
	c.JSON(200, gin.H{
		"status": health.Status, "message": messages[health.Status],
		"last_event": health.LastEvent, "events_last_minute": health.EventsLastMinute,
	})
}

func GetLogSourceMonitoring(c *gin.Context) {
	sources, ok := monitoredSources(c)
	if !ok {
		return
	}
	counts := map[string]int{"online": 0, "warning": 0, "offline": 0, "disabled": 0, "waiting": 0, "unavailable": 0}
	var minute, day int64
	for _, src := range sources {
		counts[src.Status]++
		minute += src.EventsLastMinute
		day += src.DailyEvents
	}
	c.JSON(200, gin.H{
		"online": counts["online"], "warning": counts["warning"], "offline": counts["offline"],
		"disabled": counts["disabled"], "waiting": counts["waiting"], "unavailable": counts["unavailable"],
		"total": len(sources), "sources": sources, "events_last_minute": minute,
		"daily_events": day, "total_eps": float64(minute) / 60,
	})
}

func monitoredSources(c *gin.Context) ([]sourceHealth, bool) {
	tenantID := tenantIDFromContext(c)
	sources, err := repositories.GetLogSources(tenantID)
	if err != nil {
		logSourceError(c, err)
		return nil, false
	}
	asOf := time.Now()
	windows, err := repositories.GetLogSourceWindows(c.Request.Context(), tenantID, nil, asOf)
	if err != nil {
		logSourceError(c, err)
		return nil, false
	}
	out := make([]sourceHealth, 0, len(sources))
	for _, src := range sources {
		out = append(out, describeSource(src, windows, asOf))
	}
	return out, true
}

func AILogSourceInsights(c *gin.Context) {
	sources, ok := monitoredSources(c)
	if !ok {
		return
	}
	if len(sources) == 0 {
		c.JSON(200, gin.H{"insights": []string{"No log sources configured yet."}})
		return
	}
	var summary strings.Builder
	for _, src := range sources {
		fmt.Fprintf(&summary, "Source %d: %s, %d events in the last minute, %d in the last 24 hours\n",
			src.ID, src.Status, src.EventsLastMinute, src.DailyEvents)
	}
	raw, err := services.CallLLM("Review these log receipt measurements. Refer to sources by ID. Only discuss observed data. Return a JSON array of strings with up to five insights.\n" + summary.String())
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"insights": []string{"No LLM provider configured — connect an AI provider in Settings → AI → Models for automated log ingestion insights."}})
		return
	}
	raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "```json"), "```"), "```"))
	var insights []string
	if json.Unmarshal([]byte(raw), &insights) != nil || len(insights) < 1 || len(insights) > 5 {
		c.JSON(502, gin.H{"error": "AI service returned an invalid response"})
		return
	}
	c.JSON(200, gin.H{"insights": insights})
}

func BulkUpdateLogSources(c *gin.Context) {
	var body struct {
		Action string `json:"action"`
		IDs    []int  `json:"ids"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.IDs) == 0 || len(body.IDs) > 200 {
		c.JSON(400, gin.H{"error": "provide between 1 and 200 source IDs"})
		return
	}
	switch body.Action {
	case "enable", "disable", "delete":
	default:
		c.JSON(400, gin.H{"error": "action must be enable, disable, or delete"})
		return
	}
	for _, id := range body.IDs {
		if id <= 0 || int64(id) > 2147483647 {
			c.JSON(400, gin.H{"error": "invalid log source id"})
			return
		}
	}
	affected, err := repositories.BulkLogSources(c.Request.Context(), tenantIDFromContext(c), body.IDs, body.Action)
	if err != nil {
		logSourceError(c, err)
		return
	}
	c.JSON(200, gin.H{"affected": affected, "action": body.Action})
}

func GetLogSourceMarketplace(c *gin.Context) {
	c.JSON(200, gin.H{
		"categories": []string{"Operating Systems", "Network Devices", "Security Products", "Cloud Platforms", "SaaS", "Containers", "Applications", "Databases", "Infrastructure"},
	})
}
