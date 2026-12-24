package api

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// GetSOCMetrics — GET /api/soc/metrics
func GetSOCMetrics(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	m, err := services.GetSOCMetrics(tenantID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, m)
}

// GetVulnPriorityQueue — GET /api/vulns/priority-queue
func GetVulnPriorityQueue(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	patchStatus := c.DefaultQuery("status", "open,in_progress")
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100")) // #nosec G104 -- error is intentionally ignored at this call site
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0")) // #nosec G104 -- error is intentionally ignored at this call site

	items, err := services.QueryVulnPriorityQueue(tenantID, patchStatus, limit, offset)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if items == nil {
		items = []services.VulnQueueItem{}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

// UpdateVulnPatchStatus — PATCH /api/vulns/:id/patch-status
func UpdateVulnPatchStatus(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid id"})
		return
	}
	var body struct {
		Status string `json:"status"`
		Notes  string `json:"notes"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if err := services.UpdateVulnPatchStatus(id, tenantID, body.Status, body.Notes); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "updated"})
}

// RefreshVulnPriorities — POST /api/vulns/refresh-priorities
func RefreshVulnPriorities(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	go services.RefreshVulnPriorityScores(tenantID)
	c.JSON(http.StatusOK, gin.H{"message": "priority refresh started"})
}

// GetAlertInvestigation — GET /api/alerts/:id/investigate
func GetAlertInvestigation(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid id"})
		return
	}
	ctx, err := services.BuildInvestigationContext(id, tenantID)
	if err != nil {
		writeInvestigationError(c, err)
		return
	}
	c.JSON(http.StatusOK, ctx)
}

// GetAlertEvidence returns the stored events surrounding an alert.
func GetAlertEvidence(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert ID"})
		return
	}
	result, err := repositories.GetAlertEvidence(c.Request.Context(), tenantIDFromContext(c), id)
	if err != nil {
		writeInvestigationError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func writeInvestigationError(c *gin.Context, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "alert not found"})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": "alert context is unavailable"})
}
