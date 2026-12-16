package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// GetCurrentAgent uses the identity already authenticated by RequireAgentAuth.
func GetCurrentAgent(c *gin.Context) {
	agent, ok := selfAgent(c)
	if !ok {
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"agent_id":   agent.ID,
		"machine_id": agent.MachineID,
		"hostname":   agent.Hostname,
		"status":     agent.Status,
	})
}
