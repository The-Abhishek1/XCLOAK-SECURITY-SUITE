package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/middleware"
	"xcloak-platform/models"
	"xcloak-platform/services"
)

func ReceiveQuarantinedFile(c *gin.Context) {

	var file models.QuarantinedFile

	if err := c.ShouldBindJSON(&file); err != nil {

		c.JSON(400, gin.H{
			"error": err.Error(),
		})

		return
	}

	if agent := middleware.AgentFromContext(c); agent != nil {
		file.AgentID = agent.ID
	} else {
		if file.AgentID <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id is required"})
			return
		}
		if !agentOwnedBy404(c, strconv.Itoa(file.AgentID)) {
			return
		}
	}

	err := services.SaveQuarantinedFile(
		file,
	)

	if err != nil {

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, gin.H{
		"message": "Quarantine Recorded",
	})
}

func GetQuarantinedFiles(c *gin.Context) {

	files, err := services.GetQuarantinedFiles(tenantIDFromContext(c))

	if err != nil {

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, files)
}
