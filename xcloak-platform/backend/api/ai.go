package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// TriageAlert — POST /api/ai/triage/:alert_id
// Triggers AI triage for a specific alert and returns the result.
func TriageAlertHandler(c *gin.Context) {

	alertID, err := strconv.Atoi(c.Param("id"))
	if err != nil || alertID < 1 {
		c.JSON(400, gin.H{"error": "invalid alert id"})
		return
	}

	target, err := loadAlertDetails(c.Request.Context(), tenantIDFromContext(c), alertID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "alert not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load alert"})
		return
	}

	result, triagedAt, err := services.RunAlertTriage(c.Request.Context(), target)
	if err != nil {
		slog.Warn("alert triage unavailable", "alert_id", alertID, "error", err)
		c.JSON(502, gin.H{"error": "AI triage could not produce a saved result"})
		return
	}

	c.JSON(200, gin.H{
		"message":       "Triage complete",
		"ai_summary":    result.Summary,
		"ai_action":     result.RecommendedAction,
		"ai_triaged_at": triagedAt,
	})
}

// SummarizeIncident — POST /api/ai/incidents/:id/summarize
// Returns an AI-generated incident narrative.
func SummarizeIncidentHandler(c *gin.Context) {

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid incident id"})
		return
	}

	summary, err := services.SummarizeIncident(id, tenantIDFromContext(c))
	if err != nil {
		c.JSON(502, gin.H{"error": "AI unavailable: " + err.Error()})
		return
	}

	c.JSON(200, summary)
}

// RunAnomalyDetectionHandler assesses the stored endpoint inventory.
func RunAnomalyDetectionHandler(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	agentID, err := strconv.ParseInt(c.Param("agent_id"), 10, 32)
	if err != nil || agentID <= 0 {
		c.JSON(400, gin.H{"error": "invalid agent id"})
		return
	}
	run, findings, err := services.RunAnomalyDetection(c.Request.Context(), int(agentID), tenantIDFromContext(c))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(404, gin.H{"error": "agent not found"})
		return
	case errors.Is(err, repositories.ErrAnomalyRunInProgress), errors.Is(err, repositories.ErrAnomalyRunSuperseded):
		c.JSON(409, gin.H{"error": "Another assessment is already running or has superseded this request."})
		return
	case err != nil:
		slog.Error("endpoint AI assessment write failed", "agent_id", agentID, "error", err)
		c.JSON(500, gin.H{"error": "Unable to save the endpoint assessment."})
		return
	}

	status, message := 200, ""
	switch run.Status {
	case "inventory_unavailable":
		status, message = 422, "Collect fresh process, connection, or local account inventory first."
	case "provider_unconfigured":
		status, message = 503, "Endpoint AI requires a configured Anthropic or Ollama provider."
	case "provider_unavailable":
		status, message = 502, "The AI provider could not complete the assessment."
	case "response_invalid":
		status, message = 502, "The AI provider did not return a valid assessment of the submitted evidence."
	case "provider_timeout":
		status, message = 504, "The AI provider timed out."
	case "interrupted":
		status, message = 408, "The assessment was interrupted."
	}
	reply := gin.H{"agent_id": agentID, "assessment": run, "findings": findings, "count": len(findings)}
	if message != "" {
		reply["error"] = message
	}
	c.JSON(status, reply)
}

// GetAnomaliesHandler preserves the finding list used by fleet views and
// also exposes per-endpoint run receipts.
func GetAnomaliesHandler(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	var agentID int64
	if param := c.Query("agent_id"); param != "" {
		id, err := strconv.ParseInt(param, 10, 32)
		if err != nil || id <= 0 {
			c.JSON(400, gin.H{"error": "invalid agent id"})
			return
		}
		agentID = id
	}

	ctx, tenantID := c.Request.Context(), tenantIDFromContext(c)
	if c.Query("view") == "assessment" {
		if agentID == 0 {
			c.JSON(400, gin.H{"error": "agent id is required for an assessment"})
			return
		}
		view, err := repositories.GetAnomalyAssessment(ctx, tenantID, int(agentID))
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(404, gin.H{"error": "agent not found"})
			return
		}
		if err != nil {
			slog.Error("endpoint AI assessment read failed", "agent_id", agentID, "error", err)
			c.JSON(500, gin.H{"error": "Unable to read the endpoint assessment."})
			return
		}
		view.Provider, view.ProviderConfigured = services.AnomalyProviderStatus()
		c.JSON(200, view)
		return
	}

	findings, err := repositories.GetAnomalyFindings(ctx, tenantID, int(agentID))
	if err != nil {
		slog.Error("endpoint AI findings read failed", "agent_id", agentID, "error", err)
		c.JSON(500, gin.H{"error": "Unable to read endpoint AI findings."})
		return
	}
	c.JSON(200, findings)
}

// AIChat — POST /api/ai/chat
// Body: { "message": "...", "history": [...] }
func AIChatHandler(c *gin.Context) {

	username, _ := c.Get("username")
	user := "admin"
	if username != nil {
		user = username.(string)
	}

	var body struct {
		Message string               `json:"message"`
		History []models.ChatMessage `json:"history"`
	}

	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if body.Message == "" {
		c.JSON(400, gin.H{"error": "message is required"})
		return
	}

	response, updatedHistory, err := services.ChatWithAssistant(user, body.Message, body.History, tenantIDFromContext(c))
	if err != nil {
		c.JSON(502, gin.H{"error": "AI unavailable: " + err.Error()})
		return
	}

	c.JSON(200, gin.H{
		"response": response,
		"history":  updatedHistory,
	})
}

// GetChatHistory — GET /api/ai/chat/history
func GetChatHistoryHandler(c *gin.Context) {

	username, _ := c.Get("username")
	user := "admin"
	if username != nil {
		user = username.(string)
	}

	history, err := services.GetChatHistory(user, tenantIDFromContext(c))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"history": history})
}

// ClearChatHistory — DELETE /api/ai/chat/history
func ClearChatHistoryHandler(c *gin.Context) {

	username, _ := c.Get("username")
	user := "admin"
	if username != nil {
		user = username.(string)
	}

	services.ClearChatHistory(user, tenantIDFromContext(c)) // #nosec G104 -- error is intentionally ignored at this call site
	c.JSON(200, gin.H{"message": "Chat history cleared"})
}

// suppress unused import
var _ = json.Marshal
