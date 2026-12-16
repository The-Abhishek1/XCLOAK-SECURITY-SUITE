package api

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// ReceiveFIMScan stores an authenticated agent's watched-file observations.
func ReceiveFIMScan(c *gin.Context) {
	payload, ok := readInventoryPayload[models.FIMScanPayload](c, "FIM scan")
	if !ok {
		return
	}
	if !validFIMScan(payload) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file monitoring scan"})
		return
	}
	payload.AgentID = agentIDFromContext(c)
	if err := services.ProcessFIMScan(c.Request.Context(), tenantIDFromContext(c), payload); err != nil {
		slog.Error("file monitoring scan write failed", "agent_id", payload.AgentID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to store file monitoring scan"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "FIM scan processed"})
}

func validFIMPath(value string) bool {
	return len(value) <= 4096 && path.IsAbs(value) && path.Clean(value) == value &&
		strings.IndexByte(value, 0) == -1
}

func validFIMScan(scan models.FIMScanPayload) bool {
	if scan.Files == nil || len(scan.Files) > 20000 || len(scan.WatchPaths) > 256 || len(scan.ExcludedPaths) > 20000 {
		return false
	}
	if len(scan.Files) == 0 && scan.CompletePaths == nil {
		return false
	}
	roots := make(map[string]bool, len(scan.WatchPaths))
	for _, root := range scan.WatchPaths {
		if !validFIMPath(root) || roots[root] {
			return false
		}
		roots[root] = true
	}
	if scan.CompletePaths != nil {
		if len(roots) == 0 || len(*scan.CompletePaths) > len(roots) {
			return false
		}
		checked := make(map[string]bool, len(*scan.CompletePaths))
		for _, root := range *scan.CompletePaths {
			if !roots[root] || checked[root] {
				return false
			}
			checked[root] = true
		}
	}
	for _, excluded := range scan.ExcludedPaths {
		if !validFIMPath(excluded) || !services.FIMPathInScope(excluded, scan.WatchPaths) {
			return false
		}
	}
	files := make(map[string]bool, len(scan.Files))
	for _, f := range scan.Files {
		if !validFIMPath(f.FilePath) || files[f.FilePath] || (len(roots) > 0 && !services.FIMPathInScope(f.FilePath, scan.WatchPaths)) ||
			f.FileSize < 0 || f.FileSize > 100<<20 || f.UID < 0 || f.UID > 1<<32-1 || f.GID < 0 || f.GID > 1<<32-1 ||
			!validPackageText(f.Mode, 12) || len(f.SHA256) != 64 {
			return false
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil || f.SHA256 != strings.ToLower(f.SHA256) {
			return false
		}
		files[f.FilePath] = true
	}
	return true
}

// GetFIMBaseline — GET /api/agents/:id/fim/baseline
func GetFIMBaseline(c *gin.Context) {

	agentID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid agent id"})
		return
	}
	if !agentOwnedBy404(c, c.Param("id")) {
		return
	}

	c.Header("Cache-Control", "private, no-store")
	if c.Query("view") == "scan" {
		view, err := repositories.GetFIMBaselineView(c.Request.Context(), agentID, tenantIDFromContext(c))
		if err != nil {
			c.JSON(500, gin.H{"error": "unable to read file monitoring baseline"})
			return
		}
		c.JSON(200, view)
		return
	}
	baseline, err := repositories.GetFIMBaseline(agentID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	if baseline == nil {
		baseline = []models.FIMBaseline{}
	}

	c.JSON(200, baseline)
}

// AcceptFIMBaseline applies the exact observation the operator reviewed.
func AcceptFIMBaseline(c *gin.Context) {
	agentID, err := strconv.Atoi(c.Param("id"))
	if err != nil || agentID <= 0 {
		c.JSON(400, gin.H{"error": "invalid agent id"})
		return
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8192)
	var body struct {
		FilePath string `json:"file_path"`
		AlertID  int    `json:"alert_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || !validFIMPath(body.FilePath) || body.AlertID <= 0 {
		c.JSON(400, gin.H{"error": "file_path and alert_id are required"})
		return
	}
	tenantID := tenantIDFromContext(c)
	actor := c.GetString("username")
	details, err := repositories.AcceptFIMChange(c.Request.Context(), agentID, tenantID, body.AlertID, body.FilePath, actor)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(404, gin.H{"error": "agent not found"})
	case errors.Is(err, repositories.ErrFIMReviewChanged):
		c.JSON(409, gin.H{"error": "This change is no longer pending. Review the latest scan."})
	case err != nil:
		slog.Error("file monitoring baseline review failed", "agent_id", agentID, "error", err)
		c.JSON(500, gin.H{"error": "unable to update file monitoring baseline"})
	default:
		services.PublishTenantAuditEvent(tenantID, "FIM_BASELINE_ACCEPTED", details, actor)
		c.JSON(200, gin.H{"message": "baseline updated"})
	}
}

// GetFIMAlerts — GET /api/agents/:id/fim/alerts
func GetFIMAlerts(c *gin.Context) {

	agentID := c.Param("id")
	if !agentOwnedBy404(c, agentID) {
		return
	}

	c.Header("Cache-Control", "private, no-store")
	alerts, err := repositories.GetFIMAlerts(agentID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	if alerts == nil {
		alerts = []models.FIMAlert{}
	}

	c.JSON(200, alerts)
}

// GetMITREMappings — GET /api/mitre/mappings
func GetMITREMappings(c *gin.Context) {

	mappings, err := services.GetMITREMappings()
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	if mappings == nil {
		mappings = []map[string]string{}
	}

	c.JSON(200, mappings)
}
