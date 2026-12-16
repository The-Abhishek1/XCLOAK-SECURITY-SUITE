package api

import (
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/services"
)

func ReceiveConnections(c *gin.Context) {
	connections, ok := readInventoryUpload[models.Connection](c, "connection")
	if !ok {
		return
	}

	explicitSnapshot := c.Query("snapshot") == "complete"
	if len(connections) == 0 {
		if !explicitSnapshot {
			// Older collectors used null and [] when no usable data was available.
			c.JSON(http.StatusOK, gin.H{"message": "Connections Received"})
			return
		}
		if connections == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "a complete snapshot requires a connection array"})
			return
		}
	}

	agentID, tenantID := agentIDFromContext(c), tenantIDFromContext(c)
	for i := range connections {
		conn := &connections[i]
		if !validConnectionRecord(*conn) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connection record"})
			return
		}
		conn.AgentID = agentID
	}
	if err := services.SaveConnections(c.Request.Context(), agentID, tenantID, connections); err != nil {
		slog.Error("connection snapshot failed", "agent_id", agentID, "tenant_id", tenantID, "count", len(connections), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to store connection snapshot"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Connections Received", "snapshot_saved": true})
}

func validConnectionRecord(conn models.Connection) bool {
	// The database uses varchar for protocol and state, and text cannot store NUL.
	if strings.TrimSpace(conn.Protocol) == "" || strings.TrimSpace(conn.LocalAddress) == "" ||
		utf8.RuneCountInString(conn.Protocol) > 20 || utf8.RuneCountInString(conn.State) > 50 ||
		(conn.PID != nil && (*conn.PID < 0 || int64(*conn.PID) > 2147483647)) {
		return false
	}
	for _, field := range []string{conn.Protocol, conn.State, conn.LocalAddress, conn.RemoteAddress, conn.ProcessName, conn.ProcessPath} {
		if strings.IndexByte(field, 0) >= 0 {
			return false
		}
	}
	return true
}
