package api

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/services"
)

func GetAgentCISFindings(c *gin.Context) { readAgentCISAssessment(c, true) }
func GetAgentCISScore(c *gin.Context)    { readAgentCISAssessment(c, false) }

func readAgentCISAssessment(c *gin.Context, includeFindings bool) {
	agentID, ok := cisAgentID(c)
	if !ok {
		return
	}
	result, err := services.GetCISAssessment(c.Request.Context(), tenantIDFromContext(c), agentID)
	if err != nil {
		writeCISRequestError(c, agentID, err)
		return
	}
	if !includeFindings {
		c.JSON(http.StatusOK, struct {
			services.CISCounts
			AgentID     int        `json:"agent_id"`
			CheckedAt   *time.Time `json:"checked_at"`
			ReviewState string     `json:"review_state"`
		}{result.CISCounts, result.AgentID, result.CheckedAt, result.ReviewState})
		return
	}
	c.JSON(http.StatusOK, result)
}

func GetCISSummary(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	counts, controls, err := services.GetCISFleetSummary(c.Request.Context(), tenantIDFromContext(c))
	if err != nil {
		writeCISRequestError(c, 0, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"fleet_score": counts.Score, "total_pass": counts.Pass, "total": counts.Total,
		"assessed": counts.Assessed, "coverage": counts.Coverage, "controls": controls,
	})
}

func TriggerCISScan(c *gin.Context) {
	agentID, ok := cisAgentID(c)
	if !ok {
		return
	}
	result, err := services.RunCISBenchmark(c.Request.Context(), agentID, tenantIDFromContext(c))
	if err != nil {
		writeCISRequestError(c, agentID, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Endpoint assessment saved", "agent_id": agentID, "assessment": result})
}

func cisAgentID(c *gin.Context) (int, bool) {
	c.Header("Cache-Control", "private, no-store")
	id, err := strconv.ParseInt(c.Param("id"), 10, 32)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
		return 0, false
	}
	return int(id), true
}

func writeCISRequestError(c *gin.Context, agentID int, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "agent not found"})
	case errors.Is(err, services.ErrCISUnsupported):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	default:
		slog.Error("endpoint control assessment failed", "agent_id", agentID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to complete the endpoint control assessment"})
	}
}
