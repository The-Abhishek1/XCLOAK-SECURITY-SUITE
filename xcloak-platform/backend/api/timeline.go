package api

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/services"
)

// GetTenantTimeline returns filtered timeline events for the caller's tenant.
func GetTenantTimeline(c *gin.Context) {
	limit, limitErr := strconv.Atoi(c.DefaultQuery("limit", "200"))
	offset, offsetErr := strconv.Atoi(c.DefaultQuery("offset", "0"))
	agentID, agentErr := strconv.Atoi(c.DefaultQuery("agent_id", "0"))
	if limitErr != nil || offsetErr != nil || agentErr != nil || limit < 1 || limit > 2000 || offset < 0 || agentID < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid timeline pagination or endpoint"})
		return
	}

	var from, to time.Time
	for name, target := range map[string]*time.Time{"from": &from, "to": &to} {
		raw := c.Query(name)
		if raw == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": name + " must be an RFC3339 timestamp"})
			return
		}
		*target = parsed.UTC()
	}
	if !from.IsZero() && !to.IsZero() && from.After(to) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "timeline start must precede the end"})
		return
	}

	var eventTypes []string
	for _, name := range strings.Split(c.Query("event_types"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			eventTypes = append(eventTypes, name)
		}
	}
	search, hostname := c.Query("search"), c.Query("hostname")
	if len(eventTypes) > 20 || len(search) > 512 || len(hostname) > 255 || strings.ContainsRune(search+hostname, 0) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid timeline filters"})
		return
	}

	writeTimeline(c, services.TimelineFilter{
		EventTypes: eventTypes,
		Severity:   c.Query("severity"),
		AgentID:    agentID,
		Search:     search,
		Hostname:   hostname,
		From:       from,
		To:         to,
		Limit:      limit,
		Offset:     offset,
	})
}

func writeTimeline(c *gin.Context, filter services.TimelineFilter) {
	events, err := services.GetTenantTimeline(c.Request.Context(), tenantIDFromContext(c), filter)
	if err != nil {
		slog.Error("could not load timeline", "tenant_id", tenantIDFromContext(c), "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Timeline events are temporarily unavailable."})
		return
	}
	c.JSON(http.StatusOK, events)
}

func GetTimelineStats(c *gin.Context) {
	counts, err := services.GetTenantTimelineStats(c.Request.Context(), tenantIDFromContext(c))
	if err != nil {
		slog.Error("could not load timeline counts", "tenant_id", tenantIDFromContext(c), "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Timeline counts are temporarily unavailable."})
		return
	}
	c.JSON(http.StatusOK, counts)
}

func GetAgentTimeline(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
		return
	}
	if agentOwnedBy404(c, c.Param("id")) {
		writeTimeline(c, services.TimelineFilter{AgentID: id, Limit: 500})
	}
}
