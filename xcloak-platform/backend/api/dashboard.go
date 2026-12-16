package api

import (
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func GetDashboardSnapshot(c *gin.Context) {
	request := repositories.DashboardRequest{
		Range: c.DefaultQuery("range", "24h"), Severity: c.Query("severity"),
		Status: c.Query("status"), Query: strings.TrimSpace(c.Query("q")),
	}
	switch request.Range {
	case "1h":
		request.Duration, request.Bucket = time.Hour, 5*time.Minute
	case "24h":
		request.Duration, request.Bucket = 24*time.Hour, time.Hour
	case "7d":
		request.Duration, request.Bucket = 7*24*time.Hour, 6*time.Hour
	case "30d":
		request.Duration, request.Bucket = 30*24*time.Hour, 24*time.Hour
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "range must be 1h, 24h, 7d, or 30d"})
		return
	}
	switch request.Severity {
	case "", "critical", "high", "medium", "low", "other":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid severity filter"})
		return
	}
	switch request.Status {
	case "", "open", "snoozed", "acknowledged", "resolved":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid status filter"})
		return
	}
	if utf8.RuneCountInString(request.Query) > 160 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "search must be 160 characters or fewer"})
		return
	}

	tenantID := tenantIDFromContext(c)
	snapshot, err := repositories.GetDashboardSnapshot(c.Request.Context(), tenantID, request)
	if err != nil {
		slog.Error("dashboard snapshot failed", "tenant_id", tenantID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load dashboard data"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, snapshot)
}

func DashboardOverview(c *gin.Context) {

	overview, err := services.GetDashboardOverview(tenantIDFromContext(c))

	if err != nil {

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, overview)
}
