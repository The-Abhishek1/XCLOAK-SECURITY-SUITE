package api

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/middleware"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

const maxSoftwareInventoryRows = 20000

func validInventoryField(text string, limit int, required bool) bool {
	return validPackageText(text, limit) && (!required || strings.TrimSpace(text) != "")
}

func ReceiveServices(c *gin.Context) {
	records, ok := readInventoryUpload[models.Service](c, "service")
	if !ok {
		return
	}
	complete := c.Query("snapshot") == "complete"
	if len(records) == 0 && !complete {
		c.JSON(http.StatusOK, gin.H{"message": "Services Received"})
		return
	}
	if records == nil || len(records) > maxSoftwareInventoryRows {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid service snapshot"})
		return
	}
	seen := make(map[string]bool, len(records))
	for _, row := range records {
		key := strings.ToLower(strings.TrimSpace(row.ServiceName))
		if seen[key] || !validInventoryField(row.ServiceName, 255, true) ||
			!validInventoryField(row.ServiceState, 50, false) || !validInventoryField(row.DisplayName, 512, false) ||
			!validInventoryField(row.StartMode, 50, false) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid or duplicate service record"})
			return
		}
		seen[key] = true
	}
	if err := repositories.SaveServices(c.Request.Context(), agentIDFromContext(c), tenantIDFromContext(c), records); err != nil {
		writeSoftwareUploadError(c, "service", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Services Received", "snapshot_saved": true})
}

func ReceiveDrivers(c *gin.Context) {
	type driverUpload struct {
		models.DriverInventoryRecord
		LegacySize string `json:"size"`
	}
	upload, ok := readInventoryUpload[driverUpload](c, "driver")
	if !ok {
		return
	}
	if len(upload) == 0 && c.Query("snapshot") != "complete" {
		c.JSON(http.StatusOK, gin.H{"message": "Drivers Received"})
		return
	}
	if upload == nil || len(upload) > maxSoftwareInventoryRows {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid driver snapshot"})
		return
	}
	records := make([]models.DriverInventoryRecord, 0, len(upload))
	seen := make(map[string]bool, len(upload))
	for _, item := range upload {
		row := item.DriverInventoryRecord
		if row.SizeBytes == nil && item.LegacySize != "" {
			size, err := strconv.ParseInt(item.LegacySize, 10, 64)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid driver size"})
				return
			}
			row.SizeBytes = &size
		}
		key := strings.ToLower(strings.TrimSpace(row.Name))
		if seen[key] || !validInventoryField(row.Name, 255, true) ||
			!validInventoryField(row.DisplayName, 512, false) || !validInventoryField(row.State, 50, false) ||
			!validInventoryField(row.StartMode, 50, false) || !validInventoryField(row.UsedBy, 4096, false) ||
			(row.SizeBytes != nil && *row.SizeBytes < 0) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid or duplicate driver record"})
			return
		}
		seen[key] = true
		records = append(records, row)
	}
	if err := repositories.SaveDrivers(c.Request.Context(), agentIDFromContext(c), tenantIDFromContext(c), records); err != nil {
		writeSoftwareUploadError(c, "driver", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Drivers Received", "snapshot_saved": true})
}

func ReceiveStartup(c *gin.Context) {
	report, ok := readInventoryPayload[models.StartupSurvey](c, "startup")
	if !ok {
		return
	}
	agent := middleware.AgentFromContext(c)
	if !validStartupSurvey(services.ClassifyOS(agent.OS), report) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid startup inventory survey"})
		return
	}
	if err := repositories.SaveStartupSurvey(c.Request.Context(), agent.ID, agent.TenantID, report); err != nil {
		writeSoftwareUploadError(c, "startup", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Startup Items Received", "survey_saved": true})
}

func validStartupSurvey(platform string, survey models.StartupSurvey) bool {
	var sources []string
	switch platform {
	case "linux":
		sources = []string{"systemd", "xdg-system"}
	case "windows":
		sources = []string{"windows-logon"}
	default:
		return false
	}
	return validSourceInventory(survey, sources, func(_ string, item models.StartupInventoryRecord) bool {
		if !validInventoryField(item.Name, 512, true) || !validInventoryField(item.Location, 2048, false) {
			return false
		}
		switch item.State {
		case "configured", "conditional", "hidden", "enabled", "enabled-runtime":
			return true
		default:
			return false
		}
	})
}

func validSourceInventory[T any](survey models.SourceInventorySurvey[T], sources []string, valid func(string, T) bool) bool {
	if len(survey.Sources) != len(sources) {
		return false
	}
	allowed := make(map[string]bool, len(sources))
	for _, source := range sources {
		allowed[source] = true
	}
	total := 0
	for _, source := range survey.Sources {
		if !allowed[source.Source] {
			return false
		}
		delete(allowed, source.Source)
		switch source.State {
		case "collected":
			if source.Items == nil {
				return false
			}
		case "failed", "unavailable":
			if len(source.Items) != 0 {
				return false
			}
		default:
			return false
		}
		total += len(source.Items)
		if total > maxSoftwareInventoryRows {
			return false
		}
		for _, item := range source.Items {
			if !valid(source.Source, item) {
				return false
			}
		}
	}
	return true
}

func writeSoftwareUploadError(c *gin.Context, kind string, err error) {
	slog.Error("software inventory upload failed", "kind", kind, "agent_id", agentIDFromContext(c), "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to save " + kind + " inventory"})
}

func GetAgentServicesList(c *gin.Context) {
	id, query, asSnapshot, ok := readInventoryQuery(c, maxSoftwareInventoryRows)
	if !ok {
		return
	}
	view, err := repositories.GetServiceInventory(c.Request.Context(), id, tenantIDFromContext(c), query)
	writeSoftwareInventory(c, id, "service", view, err, asSnapshot, 16*time.Minute)
}

func GetAgentStartupItems(c *gin.Context) {
	id, query, asSnapshot, ok := readInventoryQuery(c, maxSoftwareInventoryRows)
	if !ok {
		return
	}
	view, err := repositories.GetStartupInventory(c.Request.Context(), id, tenantIDFromContext(c), query)
	writeSoftwareInventory(c, id, "startup", view, err, asSnapshot, 61*time.Minute)
}

func GetAgentDriversList(c *gin.Context) {
	id, query, asSnapshot, ok := readInventoryQuery(c, maxSoftwareInventoryRows)
	if !ok {
		return
	}
	view, err := repositories.GetDriverInventory(c.Request.Context(), id, tenantIDFromContext(c), query)
	writeSoftwareInventory(c, id, "driver", view, err, asSnapshot, 31*time.Minute)
}

func writeSoftwareInventory[T any](c *gin.Context, id int, kind string, view models.SoftwareInventorySnapshot[T],
	err error, asSnapshot bool, staleAfter time.Duration,
) {
	if err != nil {
		writeInventoryReadError(c, err, id, kind)
		return
	}
	if asSnapshot {
		markInventoryFreshness(&view.InventorySnapshotPage, staleAfter)
		c.JSON(http.StatusOK, view)
		return
	}
	c.JSON(http.StatusOK, view.Rows)
}
