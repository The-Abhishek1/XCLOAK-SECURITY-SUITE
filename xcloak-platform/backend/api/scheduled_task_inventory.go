package api

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/middleware"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

var cronScheduleShape = regexp.MustCompile(`(?i)^(?:@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)|[0-9*/~,\-]+ [0-9*/~,\-]+ [0-9*/~,\-]+ (?:[0-9*/~,\-]|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)+ (?:[0-9*/~,\-]|sun|mon|tue|wed|thu|fri|sat)+)$`)

func ReceiveScheduledTaskSurvey(c *gin.Context) {
	report, ok := readInventoryPayload[models.SourceInventorySurvey[models.ScheduledTaskInventoryRecord]](c, "scheduled tasks")
	if !ok {
		return
	}
	agent := middleware.AgentFromContext(c)
	var sources []string
	switch services.ClassifyOS(agent.OS) {
	case "linux":
		sources = []string{"cron-system", "cron-drop-ins", "cron-spool"}
	case "windows":
		sources = []string{"windows-scheduler"}
	}
	if len(sources) == 0 || !validSourceInventory(report, sources, validScheduledTaskRecord) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid scheduled-task inventory survey"})
		return
	}
	if err := repositories.SaveScheduledTaskSurvey(c.Request.Context(), agent.ID, agent.TenantID, report); err != nil {
		writeSoftwareUploadError(c, "scheduled tasks", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Scheduled Tasks Received", "survey_saved": true})
}

func validScheduledTaskRecord(source string, item models.ScheduledTaskInventoryRecord) bool {
	if !validInventoryField(item.Name, 512, true) || !validInventoryField(item.Location, 2048, true) ||
		!validInventoryField(item.Owner, 255, false) || !validInventoryField(item.Schedule, 255, false) ||
		!validInventoryField(item.State, 32, true) {
		return false
	}
	if source == "windows-scheduler" {
		switch item.State {
		case "ready", "running", "queued", "disabled", "unknown":
			return item.Line == 0 && item.Owner == "" && strings.HasPrefix(item.Location, "\\") && strings.HasSuffix(item.Location, "\\")
		default:
			return false
		}
	}
	if item.Line <= 0 || item.Line > 1048576 || item.State != "configured" ||
		!validInventoryField(item.Owner, 255, true) || !cronScheduleShape.MatchString(item.Schedule) {
		return false
	}
	switch source {
	case "cron-system":
		return item.Location == "/etc/crontab"
	case "cron-drop-ins":
		return strings.HasPrefix(item.Location, "/etc/cron.d/")
	case "cron-spool":
		return strings.HasPrefix(item.Location, "/var/spool/cron/")
	}
	return false
}

func GetAgentScheduledTasksList(c *gin.Context) {
	id, query, asSnapshot, ok := readInventoryQuery(c, maxSoftwareInventoryRows)
	if !ok {
		return
	}
	view, err := repositories.GetScheduledTaskInventory(c.Request.Context(), id, tenantIDFromContext(c), query)
	writeSoftwareInventory(c, id, "scheduled_task", view, err, asSnapshot, 61*time.Minute)
}
