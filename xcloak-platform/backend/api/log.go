package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"xcloak-platform/middleware"
	"xcloak-platform/models"
	"xcloak-platform/services"
)

const maxAgentLogBytes = 10 << 20 // 10 MiB per batch — matches /api/ingest limit

func ReceiveLogs(c *gin.Context) {
	agent := middleware.AgentFromContext(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAgentLogBytes)

	var batch []struct {
		models.Log
		EventUID string `json:"event_uid"`
	}

	if err := c.ShouldBindJSON(&batch); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "agent log batch exceeds 10 MiB"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent log batch"})
		return
	}

	logs := make([]models.Log, 0, len(batch))
	for _, entry := range batch {
		log := entry.Log
		if utf8.RuneCountInString(log.LogSource) > 100 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "agent log source exceeds 100 characters"})
			return
		}
		if entry.EventUID != "" {
			var prefix string
			switch log.LogSource {
			case "auth.log", "secure":
				prefix = "linux-file-v1:"
			case "journal.auth":
				prefix = "linux-journal-v1:"
			}
			id, ok := strings.CutPrefix(entry.EventUID, prefix)
			if prefix == "" || !ok || len(id) != 64 || id != strings.ToLower(id) {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent log event ID"})
				return
			}
			if _, err := hex.DecodeString(id); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent log event ID"})
				return
			}
			key := sha256.Sum256([]byte(log.LogSource + "\x00" + entry.EventUID))
			log.ReceiptKey = key[:]
		}
		log.AgentID = agent.ID
		log.TenantID = agent.TenantID
		logs = append(logs, log)
	}

	stored, err := services.SaveAgentLogs(c.Request.Context(), logs)
	if err != nil {
		var dbError *pq.Error
		var state string
		if errors.As(err, &dbError) {
			state = string(dbError.Code)
		}
		slog.Error("agent log batch failed", "agent_id", agent.ID, "tenant_id", agent.TenantID,
			"count", len(logs), "sqlstate", state, "request_id", c.GetString("request_id"))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to store agent logs"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Logs Received", "received": len(logs), "stored": stored, "duplicates": len(logs) - stored,
	})
}
