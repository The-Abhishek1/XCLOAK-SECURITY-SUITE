package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/services"
)

func ReceiveYaraMatches(
	c *gin.Context,
) {
	authAgentID := agentIDFromContext(c)
	if authAgentID <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "agent authentication required"})
		return
	}
	authTenantID := tenantIDFromContext(c)

	matches := []models.YaraMatch{}

	if err := c.ShouldBindJSON(
		&matches,
	); err != nil {

		c.JSON(
			400,
			gin.H{
				"error": err.Error(),
			},
		)

		return
	}

	// Always overwrite agent/tenant identity from authenticated agent context.
	for i := range matches {
		matches[i].AgentID = authAgentID
		matches[i].TenantID = authTenantID
	}

	err := services.SaveYaraMatches(
		matches,
	)

	if err != nil {

		c.JSON(
			500,
			gin.H{
				"error": err.Error(),
			},
		)

		return
	}

	c.JSON(
		200,
		gin.H{
			"message": "YARA Matches Saved",
		},
	)
}
