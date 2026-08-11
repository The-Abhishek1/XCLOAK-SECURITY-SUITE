package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/services"
)

const maxAgentLogBytes = 10 << 20 // 10 MiB per batch — matches /api/ingest limit

func ReceiveLogs(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAgentLogBytes)

	logs := []models.Log{}

	if err := c.ShouldBindJSON(&logs); err != nil {

		c.JSON(400, gin.H{
			"error": err.Error(),
		})

		return
	}

	// The agent never sends tenant_id (it doesn't know its own tenant), and
	// this handler used to insert whatever was in the JSON body — always the
	// Go zero-value 0 — straight into endpoint_logs.tenant_id, overriding the
	// column's DEFAULT 1. Every real auth.log/syslog line ingested through
	// this endpoint landed under tenant_id=0, invisible to every tenant-
	// scoped reader (UEBA, log search, etc.) despite auth already resolving
	// the agent's real tenant via RequireAgentAuth. Trust that, not the body.
	tid := tenantIDFromContext(c)
	for i := range logs {
		logs[i].TenantID = tid
	}

	err := services.SaveLogs(logs)

	if err != nil {

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, gin.H{
		"message": "Logs Received",
	})
}
