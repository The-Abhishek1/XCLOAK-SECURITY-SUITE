package api

import (
	"database/sql"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

type securityStatusCheck struct {
	Key   string `json:"key"`
	State string `json:"state"`
	Value *bool  `json:"value"`
}

// AgentSecurityStatus distinguishes OS observations from response task history.
// Legacy boolean fields expose current measurements only.
type AgentSecurityStatus struct {
	Platform               string                                 `json:"platform"`
	SensorHealth           string                                 `json:"sensor_health"`
	LastSeen               *time.Time                             `json:"last_seen,omitempty"`
	ObservedAt             *time.Time                             `json:"observed_at,omitempty"`
	PostureState           string                                 `json:"posture_state"`
	Checks                 []securityStatusCheck                  `json:"checks"`
	IsolationRequest       *repositories.EndpointIsolationRequest `json:"isolation_request"`
	IsolationRequestStatus string                                 `json:"isolation_request_status,omitempty"`
	ReportedSecurityPatch  *string                                `json:"reported_security_patch,omitempty"`

	EDREnabled       *bool   `json:"edr_enabled"`
	TamperProtection *bool   `json:"tamper_protection"`
	IsIsolated       *bool   `json:"is_isolated"`
	VPNActive        *bool   `json:"vpn_active"`
	IsRooted         *bool   `json:"is_rooted"`
	DeveloperMode    *bool   `json:"developer_mode"`
	SecurityPatch    *string `json:"security_patch"`
	FirewallEnabled  *bool   `json:"firewall_enabled"`
	DiskEncrypted    *bool   `json:"disk_encrypted"`
	SecureBoot       *bool   `json:"secure_boot"`
	TPMPresent       *bool   `json:"tpm_present"`
	AntivirusRunning *bool   `json:"antivirus_running"`
	DefenderStatus   string  `json:"defender_status"`
	PatchStatus      string  `json:"patch_status"`
}

func GetAgentSecurityStatus(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	agentID, err := strconv.ParseInt(c.Param("id"), 10, 32)
	if err != nil || agentID <= 0 {
		c.JSON(400, gin.H{"error": "invalid agent id"})
		return
	}
	evidence, err := repositories.GetEndpointSecurityEvidence(c.Request.Context(), tenantIDFromContext(c), int(agentID))
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "agent not found"})
		return
	}
	if err != nil {
		slog.Error("endpoint security status unavailable", "agent_id", agentID, "error", err)
		c.JSON(500, gin.H{"error": "unable to read agent security status"})
		return
	}
	c.JSON(200, endpointSecurityStatus(evidence, time.Now()))
}

func endpointSecurityStatus(evidence repositories.EndpointSecurityEvidence, now time.Time) AgentSecurityStatus {
	agent, desktop := evidence.Agent, evidence.Desktop
	status := AgentSecurityStatus{
		Platform: agent.PlatformCategory, SensorHealth: services.EndpointHeartbeatState(now, agent),
		PostureState: "unsupported", Checks: []securityStatusCheck{},
		IsolationRequest: evidence.IsolationRequest, DefenderStatus: "unknown", PatchStatus: "unknown",
	}
	if !agent.LastSeen.IsZero() && agent.LastSeen.After(time.Unix(0, 0)) {
		status.LastSeen = &agent.LastSeen
	}
	if evidence.IsolationRequest != nil {
		status.IsolationRequestStatus = evidence.IsolationRequest.Status
	}

	var maxAge time.Duration
	switch status.Platform {
	case "linux", "windows":
		status.ObservedAt, maxAge = evidence.DesktopAt, 12*time.Minute
	case "android":
		status.ObservedAt, maxAge = evidence.MobileAt, 6*time.Minute
	default:
		return status
	}
	status.PostureState = "current"
	switch {
	case status.ObservedAt == nil:
		status.PostureState = "unavailable"
	case status.SensorHealth != "current" || now.Sub(*status.ObservedAt) >= maxAge ||
		(agent.CredentialRotatedAt != nil && status.ObservedAt.Before(*agent.CredentialRotatedAt)):
		status.PostureState = "stale"
	}

	hasMeasurement := false
	add := func(key string, value *bool) *bool {
		state := status.PostureState
		if value == nil || status.ObservedAt == nil {
			state, value = "unavailable", nil
		}
		hasMeasurement = hasMeasurement || value != nil
		status.Checks = append(status.Checks, securityStatusCheck{Key: key, State: state, Value: value})
		if state == "current" {
			return value
		}
		return nil
	}

	switch status.Platform {
	case "linux":
		status.SecureBoot = add("secure_boot", desktop.SecureBoot)
		status.TPMPresent = add("linux_tpm_visible", desktop.TPMPresent)
		disk := desktop.SystemDiskProtected
		if disk != nil && !*disk {
			disk = nil // This probe establishes dm-crypt coverage only when positively observed.
		}
		status.DiskEncrypted = add("linux_root_dmcrypt", disk)
	case "windows":
		status.SecureBoot = add("secure_boot", desktop.SecureBoot)
		status.TPMPresent = add("windows_tpm_present", desktop.TPMPresent)
		status.DiskEncrypted = add("bitlocker_os", desktop.SystemDiskProtected)
		status.FirewallEnabled = add("windows_firewall_profiles", desktop.FirewallProfiles)
		antivirus := add("defender_antivirus", desktop.DefenderAntivirus)
		add("defender_realtime", desktop.DefenderRealTime)
		add("defender_tamper", desktop.DefenderTamper)
		if antivirus != nil {
			status.DefenderStatus = "disabled"
			if *antivirus {
				status.DefenderStatus = "enabled"
			}
		}
	case "android":
		status.DiskEncrypted = add("android_encryption", evidence.MobileEncrypted)
		add("android_screen_lock", evidence.MobileScreenLock)
		status.IsRooted = add("android_root_signal", evidence.MobileRooted)
		status.DeveloperMode = add("android_developer_options", evidence.MobileDeveloper)
		status.VPNActive = add("android_vpn", evidence.MobileVPN)
		add("android_usb_debugging", evidence.MobileUSB)
		if status.ObservedAt != nil && evidence.MobilePatch != nil {
			if _, err := time.Parse(time.DateOnly, *evidence.MobilePatch); err == nil {
				status.ReportedSecurityPatch = evidence.MobilePatch
				hasMeasurement = true
				status.PatchStatus = "stale"
				if status.PostureState == "current" {
					status.SecurityPatch, status.PatchStatus = evidence.MobilePatch, "reported"
				}
			}
		}
	}
	if !hasMeasurement {
		status.PostureState = "unavailable"
	}
	return status
}
