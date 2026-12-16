package middleware

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"xcloak-platform/services"
)

// AgentKey is the gin context key for the authenticated agent.
const AgentKey = "authenticated_agent"

// RequireAgentAuth resolves the endpoint identity from its bearer credential digest.
func RequireAgentAuth() gin.HandlerFunc {
	return requireAgentAuth(false)
}

// RequireAgentAuthForUnenrollment lets a blocked device revoke its own enrollment.
func RequireAgentAuthForUnenrollment() gin.HandlerFunc {
	return requireAgentAuth(true)
}

func requireAgentAuth(allowBlocked bool) gin.HandlerFunc {

	return func(c *gin.Context) {

		header := c.GetHeader("Authorization")

		if header == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "missing agent token"})
			c.Abort()
			return
		}

		tokenString := strings.TrimPrefix(header, "Bearer ")

		if tokenString == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "empty agent token"})
			c.Abort()
			return
		}

		agent, err := services.GetAgentByToken(tokenString)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			slog.Error("agent authentication lookup failed", "err", err)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "agent authentication temporarily unavailable"})
			return
		}
		if err != nil || agent == nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid agent token"})
			c.Abort()
			return
		}

		if agent.DeviceBlocked && !allowBlocked {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "device is blocked", "code": "device_blocked"})
			return
		}

		c.Set(AgentKey, agent)
		c.Set("agent_id", agent.ID)
		c.Set("tenant_id", agent.TenantID)
		c.Next()
	}
}
