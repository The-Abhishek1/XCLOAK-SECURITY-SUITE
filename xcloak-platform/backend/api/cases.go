package api

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func UpdateCase(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site
	var req models.Case
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.ID = id
	req.TenantID = tenantIDFromContext(c)
	if err := services.UpdateCase(req, usernameFromContext(c)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "case not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func GetLinkedCaseAlerts(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid case id"})
		return
	}
	alerts, err := repositories.GetCaseAlerts(id, tenantIDFromContext(c))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "case not found"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load case alerts"})
	default:
		c.JSON(http.StatusOK, alerts)
	}
}

func LinkAlertToCase(c *gin.Context) {
	var request struct {
		AlertID int `json:"alert_id"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || request.AlertID < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "valid alert id required"})
		return
	}
	updateCaseAlertLink(c, request.AlertID, true)
}

func UnlinkAlertFromCase(c *gin.Context) {
	alertID, err := strconv.Atoi(c.Param("alert_id"))
	if err != nil || alertID < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert id"})
		return
	}
	updateCaseAlertLink(c, alertID, false)
}

func updateCaseAlertLink(c *gin.Context, alertID int, link bool) {
	caseID, err := strconv.Atoi(c.Param("id"))
	if err != nil || caseID < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid case id"})
		return
	}
	changed, err := repositories.SetCaseAlertLink(c.Request.Context(), tenantIDFromContext(c), caseID, alertID, usernameFromContext(c), link)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "case or alert not found"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not update case alerts"})
	default:
		c.JSON(http.StatusOK, gin.H{"ok": true, "changed": changed})
	}
}

func GetExecutiveMetrics(c *gin.Context) {
	metrics, err := services.BuildExecutiveMetrics(c.Request.Context(), tenantIDFromContext(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, metrics)
}

func DownloadExecutiveReport(c *gin.Context) {
	content, err := services.BuildExecutiveReport(c.Request.Context(), tenantIDFromContext(c), "Executive Security Report")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not generate the Executive PDF"})
		return
	}
	c.Header("Content-Disposition", `attachment; filename="executive-report.pdf"`)
	c.Header("Cache-Control", "private, no-store")
	c.Data(http.StatusOK, "application/pdf", content)
}
