package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func GetScheduledReports(c *gin.Context) {
	tid := tenantIDFromContext(c)
	reports, err := repositories.GetScheduledReports(c.Request.Context(), tid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load Executive email schedules"})
		return
	}
	if !services.HasPermission(c.GetString("role"), tid, "manage_notifications") {
		for i := range reports {
			reports[i].Recipients = []string{}
		}
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, reports)
}

func parseExecutiveSchedule(c *gin.Context) (models.ScheduledReport, bool) {
	var body struct {
		Name       string   `json:"name"`
		ReportType string   `json:"report_type"`
		Schedule   string   `json:"schedule"`
		Recipients []string `json:"recipients"`
		Enabled    bool     `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide valid Executive schedule settings"})
		return models.ScheduledReport{}, false
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || len(name) > 240 || strings.ContainsFunc(name, unicode.IsControl) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enter a schedule name of up to 240 bytes on one line"})
		return models.ScheduledReport{}, false
	}
	if body.ReportType != "" && body.ReportType != "executive" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Executive email schedules send the Executive Security PDF"})
		return models.ScheduledReport{}, false
	}
	schedule := strings.TrimSpace(body.Schedule)
	next, err := services.NextRPESchedule("cron", schedule, time.Now())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return models.ScheduledReport{}, false
	}
	raw, err := json.Marshal(body.Recipients)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid recipient list"})
		return models.ScheduledReport{}, false
	}
	recipients, err := services.ReportRecipients(string(raw))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return models.ScheduledReport{}, false
	}
	report := models.ScheduledReport{TenantID: tenantIDFromContext(c), Name: name, ReportType: "executive", Schedule: schedule,
		Recipients: recipients, Enabled: body.Enabled}
	if report.Enabled {
		report.NextRunAt = &next
	}
	return report, true
}

func CreateScheduledReport(c *gin.Context) {
	req, ok := parseExecutiveSchedule(c)
	if !ok {
		return
	}
	if uid := userIDFromContext(c); uid > 0 {
		req.CreatedBy = &uid
	}
	report, err := repositories.CreateScheduledReport(c.Request.Context(), req, services.ExecutiveReportID, usernameFromContext(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create the schedule"})
		return
	}
	c.JSON(http.StatusCreated, report)
}

func UpdateScheduledReport(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid schedule ID"})
		return
	}
	req, ok := parseExecutiveSchedule(c)
	if !ok {
		return
	}
	req.ID = id
	err = repositories.UpdateScheduledReport(c.Request.Context(), req, usernameFromContext(c))
	respondRPEChange(c, err, "Executive schedule")
}

func PatchScheduledReportStatus(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err != nil || id < 1 || c.ShouldBindJSON(&body) != nil || body.Enabled == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a schedule ID and enabled status"})
		return
	}
	var validationErr error
	err = repositories.ChangeScheduledReportStatus(c.Request.Context(), tenantIDFromContext(c), id, *body.Enabled, usernameFromContext(c),
		func(cron, raw string) (time.Time, error) {
			if _, err := services.ReportRecipients(raw); err != nil {
				validationErr = err
				return time.Time{}, err
			}
			next, err := services.NextRPESchedule("cron", cron, time.Now())
			validationErr = err
			return next, err
		})
	if validationErr != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusBadRequest, gin.H{"error": validationErr.Error()})
		return
	}
	respondRPEChange(c, err, "Executive schedule")
}

func DeleteScheduledReport(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid schedule ID"})
		return
	}
	err = repositories.DeleteScheduledReport(c.Request.Context(), tenantIDFromContext(c), id, usernameFromContext(c))
	respondRPEChange(c, err, "Executive schedule")
}

func SkipOverdueExecutiveRun(c *gin.Context) {
	skipOverdueRPESchedule(c, true)
}

func SkipOverdueComplianceRun(c *gin.Context) {
	skipOverdueRPESchedule(c, false)
}

func skipOverdueRPESchedule(c *gin.Context, executive bool) {
	id, err := strconv.Atoi(c.Param("id"))
	var body struct {
		RunAt time.Time `json:"run_at"`
	}
	if err != nil || id < 1 || c.ShouldBindJSON(&body) != nil || body.RunAt.IsZero() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a schedule ID and the overdue run time"})
		return
	}
	var validationErr error
	next, err := repositories.SkipOverdueRPESchedule(c.Request.Context(), tenantIDFromContext(c), id, executive, body.RunAt, usernameFromContext(c),
		func(frequency, cron string, due, now time.Time) (time.Time, error) {
			run, err := services.NextRPEOccurrence(frequency, cron, due, now)
			validationErr = err
			return run, validationErr
		})
	switch {
	case errors.Is(err, repositories.ErrRPEScheduleRunChanged):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case validationErr != nil:
		c.JSON(http.StatusBadRequest, gin.H{"error": validationErr.Error()})
	case err != nil:
		respondRPEChange(c, err, "report schedule")
	default:
		c.JSON(http.StatusOK, gin.H{"next_run_at": next})
	}
}
