package api

// MDM Mobile — API handlers for the Android/iOS self-enrollment flow.
//
// Enrollment flow:
//  1. Admin: POST /api/mdm/enrollment-tokens  → token string
//  2. Admin shares the token (QR code / email / MDM profile)
//  3. Device: POST /api/mdm/self-enroll        → agent_token + device_id
//  4. Device uses agent_token for all subsequent calls (RequireAgentAuth):
//     - PUT  /api/mdm/devices/:id/checkin        (posture + heartbeat)
//     - GET  /api/mdm/devices/:id/commands/pending
//     - POST /api/mdm/commands/:id/acknowledge  (existing endpoint)
//     - POST /api/mdm/devices/:id/apps          (app inventory)
//     - POST /api/mdm/devices/:id/threat-scan   (sideload scan summary)
//     - POST /api/mdm/devices/:id/logs          (log batch — own auth scheme,
//                                                 distinct from /api/ingest's
//                                                 X-Api-Key/log_sources one)
//     - POST /api/mdm/devices/:id/rotate-token  (self-service token rotation)
//     - POST /api/agents/heartbeat              (existing endpoint)

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// ── Enrollment token management (manage_agents) ──────────────────────────────

// CreateEnrollmentToken issues a grant for a new mobile endpoint.
func CreateEnrollmentToken(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	req := struct {
		Label     string `json:"label"`
		Platform  string `json:"platform"`
		MaxUses   int    `json:"max_uses"`
		ExpiresIn int    `json:"expires_in"`
	}{Label: "Android enrollment", Platform: "android", MaxUses: 1, ExpiresIn: 86400}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid mobile enrollment grant"})
		return
	}
	if len(req.Label) > 120 || req.MaxUses < 1 || req.MaxUses > 1000 || req.ExpiresIn < 1 || req.ExpiresIn > 7*86400 ||
		(req.Platform != "android" && req.Platform != "ios" && req.Platform != "any") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a valid platform, up to 1,000 uses, and an expiry within seven days"})
		return
	}
	writeMobileGrant(c, 0, req.Label, req.Platform, req.MaxUses, time.Duration(req.ExpiresIn)*time.Second)
}

func CreateMDMRecoveryGrant(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}
	writeMobileGrant(c, id, "", "", 0, 0)
}

func writeMobileGrant(c *gin.Context, targetID int, label, platform string, maxUses int, ttl time.Duration) {
	grant, err := services.CreateEnrollmentToken(c.Request.Context(), tenantIDFromContext(c), userIDFromContext(c), targetID,
		label, platform, maxUses, ttl, usernameFromContext(c))
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusCreated, grant)
}

func ListEnrollmentTokens(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	tokens, err := services.ListEnrollmentTokens(c.Request.Context(), tenantIDFromContext(c))
	if err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, tokens)
}

// GetEnrollmentTokenStatus verifies one wizard enrollment without returning its secret.
func GetEnrollmentTokenStatus(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(400, gin.H{"error": "invalid enrollment token ID"})
		return
	}
	tid := tenantIDFromContext(c)
	ctx := c.Request.Context()
	var count int
	var expiresAt sql.NullTime
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT used_count, expires_at FROM mdm_enrollment_tokens WHERE id=$1 AND tenant_id=$2`,
			id, tid).Scan(&count, &expiresAt)
	})
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "enrollment token not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "unable to check mobile enrollment"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(200, gin.H{"used_count": count, "expired": expiresAt.Valid && time.Now().After(expiresAt.Time)})
}

func RevokeEnrollmentToken(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid enrollment grant id"})
		return
	}
	if err := services.RevokeEnrollmentToken(c.Request.Context(), tenantIDFromContext(c), id, usernameFromContext(c)); err != nil {
		writeMDMError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "grant revoked"})
}

// ── Self-enrollment (no user auth, only enrollment token) ─────────────────────

// SelfEnrollDevice — POST /api/mdm/self-enroll
// Called by the mobile agent during first-time setup. Returns an agent_token
// that the device stores in secure storage and uses for all future calls.
func SelfEnrollDevice(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req struct {
		EnrollToken     string `json:"enroll_token"`
		DeviceIdentity  string `json:"device_identity"`
		DeviceName      string `json:"device_name"`
		Model           string `json:"model"`
		Platform        string `json:"platform"`
		OSVersion       string `json:"os_version"`
		BuildVersion    string `json:"build_version"`
		OwnerEmail      string `json:"owner_email"`
		PushToken       string `json:"push_token"` // FCM token for push delivery
		IsEncrypted     *bool  `json:"is_encrypted"`
		HasPasscode     *bool  `json:"has_passcode"`
		IsRooted        *bool  `json:"is_rooted"`
		DevModeOn       *bool  `json:"developer_mode_on"`
		DevModeObserved bool   `json:"developer_mode_observed"`

		SecurityPatchLevel    string   `json:"security_patch_level"`
		AndroidSDKVersion     *int     `json:"android_sdk_version"`
		Manufacturer          string   `json:"manufacturer"`
		Hardware              string   `json:"hardware"`
		USBDebuggingEnabled   *bool    `json:"usb_debugging_enabled"`
		UnknownSourcesEnabled *bool    `json:"unknown_sources_enabled"`
		BatteryLevel          *int     `json:"battery_level"`
		NetworkType           string   `json:"network_type"`
		StorageTotalGB        *float64 `json:"storage_total_gb"`
		StorageFreeGB         *float64 `json:"storage_free_gb"`
		RAMTotalMB            *int     `json:"ram_total_mb"`
		BuildFingerprint      string   `json:"build_fingerprint"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if req.EnrollToken == "" {
		c.JSON(400, gin.H{"error": "enroll_token is required"})
		return
	}
	if !services.ValidMobileDeviceIdentity(req.DeviceIdentity) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "upgrade the mobile agent to enroll with a device identity", "code": "mobile_identity_required"})
		return
	}

	platform := "android"
	if strings.EqualFold(req.Platform, "ios") || strings.HasPrefix(req.DeviceIdentity, "ios-v1:") {
		platform = "ios"
	}

	device := services.MDMDevice{
		DeviceIdentity:  req.DeviceIdentity,
		DeviceName:      req.DeviceName,
		Model:           req.Model,
		Platform:        platform,
		OSVersion:       req.OSVersion,
		BuildVersion:    req.BuildVersion,
		OwnerEmail:      req.OwnerEmail,
		PushToken:       req.PushToken,
		EnrollmentType:  "byod",
		IsEncrypted:     req.IsEncrypted,
		HasPasscode:     req.HasPasscode,
		IsJailbroken:    req.IsRooted,
		DeveloperModeOn: observedDeveloperMode(req.DevModeOn, req.DevModeObserved),

		SecurityPatchLevel:    req.SecurityPatchLevel,
		AndroidSDKVersion:     req.AndroidSDKVersion,
		Manufacturer:          req.Manufacturer,
		Hardware:              req.Hardware,
		USBDebuggingEnabled:   req.USBDebuggingEnabled,
		UnknownSourcesEnabled: req.UnknownSourcesEnabled,
		BatteryLevel:          req.BatteryLevel,
		NetworkType:           req.NetworkType,
		StorageTotalGB:        req.StorageTotalGB,
		StorageFreeGB:         req.StorageFreeGB,
		RAMTotalMB:            req.RAMTotalMB,
		BuildFingerprint:      req.BuildFingerprint,
	}

	result, err := services.SelfEnrollDevice(c.Request.Context(), req.EnrollToken, device)
	switch {
	case errors.Is(err, services.ErrMobileEnrollmentRejected):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	case errors.Is(err, services.ErrMobileRecoveryUnavailable), errors.Is(err, services.ErrMobileIdentityConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	case err != nil:
		slog.Error("mobile device enrollment failed", "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to enroll the device"})
		return
	}

	c.JSON(200, gin.H{
		"device_id":   result.DeviceID,
		"agent_id":    result.AgentID,
		"agent_token": result.AgentToken,
	})
}

// ── Agent-authenticated device operations ─────────────────────────────────────

// MobileDeviceCheckIn — PUT /api/mdm/devices/:id/checkin
// The mobile agent posts posture data on every check-in cycle (default: 5 min).
// Uses RequireAgentAuth — the device's agent_token is validated, then we confirm
// the device_id matches the calling agent before updating.
func MobileDeviceCheckIn(c *gin.Context) {
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(400, gin.H{"error": "invalid device id"})
		return
	}

	agent, ok := selfAgent(c)
	if !ok {
		return
	}

	var req struct {
		DeviceIdentity  string `json:"device_identity"`
		OSVersion       string `json:"os_version"`
		BuildVersion    string `json:"build_version"`
		IsEncrypted     *bool  `json:"is_encrypted"`
		HasPasscode     *bool  `json:"has_passcode"`
		PasscodeOK      *bool  `json:"passcode_compliant"`
		IsRooted        *bool  `json:"is_rooted"`
		DevModeOn       *bool  `json:"developer_mode_on"`
		DevModeObserved bool   `json:"developer_mode_observed"`
		PushToken       string `json:"push_token"`

		SecurityPatchLevel    string   `json:"security_patch_level"`
		AndroidSDKVersion     *int     `json:"android_sdk_version"`
		Manufacturer          string   `json:"manufacturer"`
		Hardware              string   `json:"hardware"`
		BiometricEnrolled     *bool    `json:"biometric_enrolled"`
		USBDebuggingEnabled   *bool    `json:"usb_debugging_enabled"`
		UnknownSourcesEnabled *bool    `json:"unknown_sources_enabled"`
		VPNActive             *bool    `json:"vpn_active"`
		BatteryLevel          *int     `json:"battery_level"`
		BatteryCharging       *bool    `json:"battery_charging"`
		NetworkType           string   `json:"network_type"`
		WifiSSID              string   `json:"wifi_ssid"`
		StorageTotalGB        *float64 `json:"storage_total_gb"`
		StorageFreeGB         *float64 `json:"storage_free_gb"`
		RAMTotalMB            *int     `json:"ram_total_mb"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if req.DeviceIdentity != "" && !services.ValidMobileDeviceIdentity(req.DeviceIdentity) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid Android device identity"})
		return
	}

	d := services.MDMDevice{
		DeviceIdentity:    req.DeviceIdentity,
		OSVersion:         req.OSVersion,
		BuildVersion:      req.BuildVersion,
		IsEncrypted:       req.IsEncrypted,
		HasPasscode:       req.HasPasscode,
		PasscodeCompliant: req.PasscodeOK,
		IsJailbroken:      req.IsRooted,
		DeveloperModeOn:   observedDeveloperMode(req.DevModeOn, req.DevModeObserved),
		PushToken:         req.PushToken,

		SecurityPatchLevel:    req.SecurityPatchLevel,
		AndroidSDKVersion:     req.AndroidSDKVersion,
		Manufacturer:          req.Manufacturer,
		Hardware:              req.Hardware,
		BiometricEnrolled:     req.BiometricEnrolled,
		USBDebuggingEnabled:   req.USBDebuggingEnabled,
		UnknownSourcesEnabled: req.UnknownSourcesEnabled,
		VPNActive:             req.VPNActive,
		BatteryLevel:          req.BatteryLevel,
		BatteryCharging:       req.BatteryCharging,
		NetworkType:           req.NetworkType,
		WifiSSID:              req.WifiSSID,
		StorageTotalGB:        req.StorageTotalGB,
		StorageFreeGB:         req.StorageFreeGB,
		RAMTotalMB:            req.RAMTotalMB,
	}
	err = services.DeviceCheckIn(c.Request.Context(), deviceID, agent, d)
	if errors.Is(err, services.ErrMobileIdentityConflict) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error(), "code": "device_identity_conflict"})
		return
	}
	if errors.Is(err, services.ErrMobileCheckInDenied) {
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		slog.Error("mobile device check-in failed", "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to record device check-in"})
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

// GetPendingMobileCommands claims the next batch for an enrolled agent.
func GetPendingMobileCommands(c *gin.Context) {
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}
	agent, ok := selfAgent(c)
	if !ok {
		return
	}
	cmds, err := services.GetPendingMobileCommands(c.Request.Context(), deviceID, agent)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is unavailable for this agent"})
		return
	}
	if err != nil {
		slog.Error("MDM command claim failed", "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to obtain device commands"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"commands": cmds})
}

// SubmitAppInventory — POST /api/mdm/devices/:id/apps
// The mobile agent uploads the current visible app inventory.
func SubmitAppInventory(c *gin.Context) {
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid device id"})
		return
	}

	agent, ok := selfAgent(c)
	if !ok {
		return
	}

	var req struct {
		Apps            []services.AppInfo `json:"apps"`
		SideloadedCount int                `json:"sideloaded_count"`
		HighRiskCount   int                `json:"high_risk_count"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if len(req.Apps) > 1000 {
		c.JSON(400, gin.H{"error": "app list exceeds 1000 entries"})
		return
	}
	packages := make(map[string]struct{}, len(req.Apps))
	for _, app := range req.Apps {
		if strings.TrimSpace(app.PackageName) == "" {
			c.JSON(400, gin.H{"error": "each app requires a package name"})
			return
		}
		if _, exists := packages[app.PackageName]; exists {
			c.JSON(400, gin.H{"error": "app snapshot contains duplicate package names"})
			return
		}
		packages[app.PackageName] = struct{}{}
	}

	if err := services.SubmitAppInventory(c.Request.Context(), agent, deviceID, req.Apps, req.SideloadedCount, req.HighRiskCount); err != nil {
		if errors.Is(err, services.ErrMDMDeviceNotFound) {
			c.JSON(403, gin.H{"error": "device does not belong to this agent"})
			return
		}
		writeMDMError(c, err)
		return
	}
	c.JSON(200, gin.H{"received": len(req.Apps)})
}

// PostMDMThreatScan — POST /api/mdm/devices/:id/threat-scan
// Older mobile agents post standalone app counts through this endpoint.
func PostMDMThreatScan(c *gin.Context) {
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(400, gin.H{"error": "invalid device id"})
		return
	}

	agent, ok := selfAgent(c)
	if !ok {
		return
	}

	var req struct {
		TotalApps       int `json:"total_apps"`
		SideloadedCount int `json:"sideloaded_count"`
		SystemAppCount  int `json:"system_app_count"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if req.TotalApps <= 0 || req.SystemAppCount < 0 || req.SystemAppCount > req.TotalApps ||
		req.SideloadedCount < 0 || req.SideloadedCount > req.TotalApps-req.SystemAppCount {
		c.JSON(400, gin.H{"error": "app scan counts are empty or inconsistent"})
		return
	}

	if err := services.RecordThreatScan(c.Request.Context(), agent, deviceID, req.TotalApps, req.SideloadedCount, req.SystemAppCount); err != nil {
		if errors.Is(err, services.ErrMDMDeviceNotFound) {
			c.JSON(403, gin.H{"error": "device does not belong to this agent"})
			return
		}
		writeMDMError(c, err)
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

// PostMDMDeviceLogs — POST /api/mdm/devices/:id/logs
// The mobile agent forwards a batch of security-relevant log lines here
// every ~10 minutes, authenticated with its own agent token (distinct from
// the X-Api-Key/log_sources scheme POST /api/ingest uses for external log
// shippers — a mobile agent already has a real per-device credential).
func PostMDMDeviceLogs(c *gin.Context) {
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid device id"})
		return
	}

	tenantID, _ := c.Get("tenant_id")
	tid := int(tenantID.(int))
	agentID := c.GetInt("agent_id")

	linkedDeviceID, err := services.LookupDeviceByAgent(agentID, tid)
	if err != nil || linkedDeviceID != deviceID {
		c.JSON(403, gin.H{"error": "device does not belong to this agent"})
		return
	}

	var req struct {
		LogSource string `json:"log_source"`
		Logs      []struct {
			LogSource   string `json:"log_source"`
			LogMessage  string `json:"log_message"`
			Severity    string `json:"severity"`
			CollectedAt string `json:"collected_at"`
		} `json:"logs"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if len(req.Logs) > 1000 {
		req.Logs = req.Logs[:1000]
	}

	source := req.LogSource
	if source == "" {
		source = "android_agent"
	}

	logs := make([]models.Log, 0, len(req.Logs))
	for _, l := range req.Logs {
		if l.LogMessage == "" {
			continue
		}
		collectedAt := time.Now()
		if parsed, err := time.Parse(time.RFC3339, l.CollectedAt); err == nil {
			collectedAt = parsed
		}
		logSrc := l.LogSource
		if logSrc == "" {
			logSrc = source
		}
		logs = append(logs, models.Log{
			AgentID:     agentID,
			TenantID:    tid,
			LogSource:   logSrc,
			LogMessage:  l.LogMessage,
			CollectedAt: collectedAt,
		})
	}

	if len(logs) == 0 {
		c.JSON(200, gin.H{"received": 0})
		return
	}
	if err := services.SaveLogs(logs); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"received": len(logs)})
}

// PostMDMRotateToken — POST /api/mdm/devices/:id/rotate-token
// Self-service token rotation, distinct from the admin-only
// POST /api/agents/:id/rotate-token — the device rotates its own credential
// (e.g. on a periodic hygiene schedule) using its current, still-valid token
// to authenticate the request. The new token is returned in the response
// body so the device can update its own secure storage immediately; the old
// token stops working the instant this call succeeds.
func PostMDMRotateToken(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	deviceID, err := strconv.Atoi(c.Param("id"))
	if err != nil || deviceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device id"})
		return
	}

	agent, ok := selfAgent(c)
	if !ok {
		return
	}
	linkedDeviceID, err := services.LookupDeviceByAgent(agent.ID, agent.TenantID)
	if err != nil || linkedDeviceID != deviceID {
		c.JSON(http.StatusForbidden, gin.H{"error": "device does not belong to this agent"})
		return
	}

	newToken, _, err := services.RotateAgentToken(c.Request.Context(), agent.ID, agent.TenantID, "self-service:mobile-agent", agent.CredentialDigest)
	if errors.Is(err, repositories.ErrAgentTokenUnchanged) {
		c.JSON(http.StatusConflict, gin.H{"error": "agent credential changed before rotation"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to rotate agent token"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"agent_token": newToken})
}

// Older Android builds used false when the background platform channel was unavailable.
func observedDeveloperMode(enabled *bool, observed bool) *bool {
	if !observed && enabled != nil && !*enabled {
		return nil
	}
	return enabled
}
