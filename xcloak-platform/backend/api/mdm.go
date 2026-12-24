package api

import (
	"net/http"
	"strconv"

	"database/sql"
	"errors"
	"log/slog"

	"github.com/gin-gonic/gin"

	"xcloak-platform/services"
)

// ── Device endpoints ─────────────────────────────────────────────────────────

// POST /api/mdm/devices
// Enroll or update a device check-in.
func EnrollMDMDevice(c *gin.Context) {
	tenantID := tenantIDFromContext(c)

	var d services.MDMDevice
	if err := c.ShouldBindJSON(&d); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	d.TenantID = tenantID

	if d.UDID == "" || d.Platform == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "udid and platform are required"})
		return
	}

	switch d.Platform {
	case "android", "ios", "windows", "macos":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported device platform"})
		return
	}
	switch d.EnrollmentType {
	case "":
		d.EnrollmentType = "user"
	case "user", "supervised", "corporate", "byod":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported enrollment type"})
		return
	}

	id, err := services.EnrollDevice(d)
	if errors.Is(err, sql.ErrNoRows) {
		err = services.ErrMDMEnrollmentConflict
	}
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "message": "device enrolled"})
}

// GET /api/mdm/devices
// Query params: platform, status, owner_email
func ListMDMDevices(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	platform := c.Query("platform")
	status := c.Query("status")
	ownerEmail := c.Query("owner_email")

	devices, err := services.ListDevices(c.Request.Context(), tenantID, platform, status, ownerEmail)
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"devices": devices, "count": len(devices)})
}

// GET /api/mdm/devices/:id
func GetMDMDevice(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}

	device, _, err := services.GetDevice(c.Request.Context(), tenantID, deviceID)
	if errors.Is(err, sql.ErrNoRows) {
		err = services.ErrMDMDeviceNotFound
	}
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, device)
}

func GetMDMDeviceApps(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}
	snapshot, err := services.GetDeviceAppSnapshot(c.Request.Context(), tenantIDFromContext(c), deviceID)
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, snapshot)
}

func UnenrollMDMDevice(c *gin.Context) {
	changeMDMEnrollment(c, services.MDMUnenrolled)
}

func BlockMDMDevice(c *gin.Context) {
	changeMDMEnrollment(c, services.MDMBlocked)
}

func UnblockMDMDevice(c *gin.Context) {
	changeMDMEnrollment(c, services.MDMEnrolled)
}

func changeMDMEnrollment(c *gin.Context, status services.MDMEnrollmentStatus) {
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}
	err = services.ChangeMDMEnrollment(c.Request.Context(), tenantIDFromContext(c), deviceID, status, usernameFromContext(c), nil)
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": status})
}

func SelfUnenrollMDMDevice(c *gin.Context) {
	agent, ok := selfAgent(c)
	if !ok {
		return
	}
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}
	err = services.ChangeMDMEnrollment(c.Request.Context(), agent.TenantID, deviceID, services.MDMUnenrolled, "mobile agent", agent)
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": services.MDMUnenrolled})
}

func writeMDMError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrMDMDeviceNotFound), errors.Is(err, services.ErrMDMPolicyNotFound),
		errors.Is(err, services.ErrMobileGrantNotFound), errors.Is(err, services.ErrMDMRefreshNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrMDMEnrollmentConflict), errors.Is(err, services.ErrMobileRecoveryUnavailable),
		errors.Is(err, services.ErrMDMRefreshPending), errors.Is(err, services.ErrMDMRefreshCompleted):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		slog.Error("MDM operation failed", "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to complete mobile management request"})
	}
}

// ── Compliance endpoints ──────────────────────────────────────────────────────

func GetMDMDeviceCompliance(c *gin.Context) {
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}
	_, result, err := services.GetDevice(c.Request.Context(), tenantIDFromContext(c), deviceID)
	if errors.Is(err, sql.ErrNoRows) {
		err = services.ErrMDMDeviceNotFound
	}
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

// GET /api/mdm/compliance/summary and POST /api/mdm/compliance/run
func GetMDMComplianceSummary(c *gin.Context) {
	summary, err := services.GetComplianceSummary(c.Request.Context(), tenantIDFromContext(c))
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, summary)
}

func ListMDMPolicies(c *gin.Context) {
	policies, err := services.ListMDMPolicies(c.Request.Context(), tenantIDFromContext(c))
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policies": policies, "count": len(policies)})
}

func SaveMDMPolicy(c *gin.Context) {
	var req struct {
		Name        string                   `json:"name"`
		Description string                   `json:"description"`
		Platforms   []string                 `json:"platforms"`
		IsActive    *bool                    `json:"is_active"`
		Rules       []services.MDMPolicyRule `json:"rules"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid policy data"})
		return
	}
	p := services.MDMPolicy{
		TenantID: tenantIDFromContext(c), Name: req.Name, Description: req.Description,
		Platforms: req.Platforms, IsActive: req.IsActive == nil || *req.IsActive, Rules: req.Rules,
	}
	status := http.StatusCreated
	if c.Request.Method == http.MethodPut {
		id, err := strconv.Atoi(c.Param("id"))
		if err != nil || id <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid policy id"})
			return
		}
		p.ID, status = id, http.StatusOK
	}
	if err := services.ValidateMDMPolicy(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	id, err := services.SaveMDMPolicy(c.Request.Context(), p, usernameFromContext(c))
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(status, gin.H{"id": id})
}

func DeleteMDMPolicy(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid policy id"})
		return
	}
	if err := services.DeleteMDMPolicy(c.Request.Context(), tenantIDFromContext(c), id, usernameFromContext(c)); err != nil {
		writeMDMError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// ── Command endpoints ─────────────────────────────────────────────────────────

// POST /api/mdm/devices/:id/commands
// Body: { "command_type": "lock"|"wipe"|"sync"|"push_profile"|..., "payload": {} }
func QueueMDMCommand(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	userID := userIDFromContext(c)
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}

	var req struct {
		CommandType string         `json:"command_type" binding:"required"`
		Payload     map[string]any `json:"payload"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Payload == nil {
		req.Payload = map[string]any{}
	}

	id, err := services.QueueCommand(tenantID, deviceID, userID, req.CommandType, req.Payload)
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"command_id": id, "status": "pending"})
}

func CancelMDMRefresh(c *gin.Context) {
	deviceID, deviceErr := strconv.Atoi(c.Param("id"))
	commandID, commandErr := strconv.Atoi(c.Param("commandId"))
	if deviceErr != nil || commandErr != nil || deviceID <= 0 || commandID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device or command id"})
		return
	}
	if err := services.CancelMDMRefresh(c.Request.Context(), tenantIDFromContext(c), deviceID, commandID, usernameFromContext(c)); err != nil {
		writeMDMError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// GET /api/mdm/devices/:id/commands
func ListMDMCommands(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}
	limit := 50
	if l, err := strconv.Atoi(c.Query("limit")); err == nil && l > 0 && l <= 200 {
		limit = l
	}

	commands, err := services.ListCommands(c.Request.Context(), deviceID, tenantID, limit)
	if err != nil {
		writeMDMError(c, err)
		return
	}
	if commands == nil {
		commands = []services.MDMCommand{}
	}
	c.JSON(http.StatusOK, gin.H{"commands": commands, "count": len(commands)})
}

// POST /api/mdm/commands/:id/acknowledge
// Called by the device agent after executing a command.
func AcknowledgeMDMCommand(c *gin.Context) {
	commandID, err := strconv.Atoi(c.Param("id"))
	if err != nil || commandID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid command id"})
		return
	}
	agent, ok := selfAgent(c)
	if !ok {
		return
	}
	var req struct {
		Success *bool  `json:"success" binding:"required"`
		ErrMsg  string `json:"error_msg"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "command result must include success"})
		return
	}
	err = services.AcknowledgeCommand(c.Request.Context(), commandID, agent, *req.Success, req.ErrMsg)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "command is unavailable for this device"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to record command result"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "acknowledged"})
}

// ── Profile endpoints ─────────────────────────────────────────────────────────

// GET /api/mdm/profiles
func ListMDMProfiles(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	profiles, err := services.ListProfiles(tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if profiles == nil {
		profiles = []services.MDMProfile{}
	}
	c.JSON(http.StatusOK, gin.H{"profiles": profiles, "count": len(profiles)})
}

// POST /api/mdm/profiles
func CreateMDMProfile(c *gin.Context) {
	tenantID := tenantIDFromContext(c)

	var p services.MDMProfile
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	p.TenantID = tenantID

	if p.Name == "" || p.Platform == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name and platform are required"})
		return
	}

	id, err := services.CreateProfile(p)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id, "message": "profile created"})
}

// POST /api/mdm/profiles/:id/deploy
// Queues push_profile commands for all matching enrolled devices.
func DeployMDMProfile(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	userID := userIDFromContext(c)
	profileID, _ := strconv.Atoi(c.Param("id")) // #nosec G104 -- error is intentionally ignored at this call site

	count, err := services.DeployProfileToDevices(profileID, tenantID, userID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"message":          "profile queued for deployment",
		"devices_targeted": count,
	})
}
