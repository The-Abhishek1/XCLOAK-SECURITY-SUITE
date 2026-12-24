package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/services"
)

// errIsNotFound checks whether a service error means the record was not found.
func errIsNotFound(err error) bool {
	return err != nil && err.Error() == "finding not found"
}

// GetAnomalyScores — GET /api/threat/scores?agent_id=N&hours=24
// Returns behavioral anomaly score time series.
func GetAnomalyScores(c *gin.Context) {
	agentID, _ := strconv.Atoi(c.Query("agent_id"))         // #nosec G104 -- error is intentionally ignored at this call site
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "24")) // #nosec G104 -- error is intentionally ignored at this call site
	if hours < 1 || hours > 168 {
		hours = 24
	}

	scores, err := services.GetAnomalyScores(agentID, tenantIDFromContext(c), hours)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if scores == nil {
		scores = []models.AgentAnomalyScore{}
	}
	c.JSON(http.StatusOK, scores)
}

// GetFleetAnomalySummary — GET /api/threat/fleet
// Returns per-agent peak + average scores over the last 24 hours.
func GetFleetAnomalySummary(c *gin.Context) {
	summary, err := services.GetFleetAnomalySummary(tenantIDFromContext(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if summary == nil {
		summary = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, summary)
}

// GetAgentBaselines — GET /api/threat/baselines?agent_id=N
// Returns the 168-bucket hour-of-week baseline for an agent. agent_id is
// optional — when omitted, returns a tenant-wide summary (most-recently
// updated bucket per agent) so the mobile "Behavioral Analytics" screen can
// show a fleet overview without picking an agent first.
func GetAgentBaselines(c *gin.Context) {
	agentID, _ := strconv.Atoi(c.Query("agent_id")) // #nosec G104 -- error is intentionally ignored at this call site
	baselines, err := services.GetAgentBaselines(agentID, tenantIDFromContext(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if baselines == nil {
		baselines = []models.AgentBaseline{}
	}
	c.JSON(http.StatusOK, baselines)
}

// ScoreAgentNow — POST /api/threat/score/:agent_id
// Triggers an immediate on-demand scoring run for a single agent.
func ScoreAgentNow(c *gin.Context) {
	agentID, err := strconv.Atoi(c.Param("agent_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent_id"})
		return
	}
	score, err := services.ScoreAgentNow(agentID, tenantIDFromContext(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"agent_id": agentID, "score": score})
}

// AcknowledgeAnomalyFinding — POST /api/threat/findings/:id/acknowledge
func AcknowledgeAnomalyFinding(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	if err := services.AcknowledgeAnomalyFinding(id, tenantIDFromContext(c)); err != nil {
		if errIsNotFound(err) {
			c.JSON(http.StatusNotFound, gin.H{"error": "finding not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "acknowledged"})
}
