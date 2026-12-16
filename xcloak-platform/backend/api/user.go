package api

import (
	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/services"
)

func ReceiveUsers(c *gin.Context) {

	type reportedUser struct {
		models.Users
		UID *int `json:"uid"`
	}
	reports, ok := readInventoryUpload[reportedUser](c, "user")
	if !ok {
		return
	}
	authAgentID := agentIDFromContext(c)
	users := make([]models.Users, 0, len(reports))
	for _, report := range reports {
		user := report.Users
		user.AgentID, user.UID = authAgentID, -1
		if report.UID != nil && *report.UID >= 0 && int64(*report.UID) <= 1<<31-1 {
			user.UID = *report.UID
		}
		users = append(users, user)
	}

	err := services.SaveUsers(c.Request.Context(), authAgentID, tenantIDFromContext(c), users)

	if err != nil {

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, gin.H{
		"message": "Users Received",
	})
}
