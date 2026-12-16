package models

import "encoding/json"

// DesktopPosture contains tri-state observations. A nil field indicates that
// the agent could not establish a measurement from its supported OS probes.
type LinuxPolicyEvidence struct {
	RegularUIDMin  *int  `json:"regular_uid_min,omitempty"`
	EmptyPasswords *bool `json:"empty_passwords,omitempty"`
}

type WindowsPolicyEvidence struct {
	PasswordComplexity *bool `json:"password_complexity,omitempty"`
	MinimumPassword    *int  `json:"minimum_password,omitempty"`
	LockoutThreshold   *int  `json:"lockout_threshold,omitempty"`
	AdminApprovalMode  *bool `json:"admin_approval_mode,omitempty"`
	HideLastUser       *bool `json:"hide_last_user,omitempty"`
	FirewallDomain     *bool `json:"firewall_domain,omitempty"`
	FirewallPrivate    *bool `json:"firewall_private,omitempty"`
	FirewallPublic     *bool `json:"firewall_public,omitempty"`
	GuestDisabled      *bool `json:"guest_disabled,omitempty"`
	RDPSecurityLayer   *int  `json:"rdp_security_layer,omitempty"`
	RDPNLARequired     *bool `json:"rdp_nla_required,omitempty"`
}

type DesktopPosture struct {
	LinuxPolicy         *LinuxPolicyEvidence   `json:"linux_policy,omitempty"`
	WindowsPolicy       *WindowsPolicyEvidence `json:"windows_policy,omitempty"`
	SecureBoot          *bool                  `json:"secure_boot,omitempty"`
	TPMPresent          *bool                  `json:"tpm_present,omitempty"`
	SystemDiskProtected *bool                  `json:"system_disk_protected,omitempty"`
	FirewallProfiles    *bool                  `json:"firewall_profiles,omitempty"`
	DefenderAntivirus   *bool                  `json:"defender_antivirus,omitempty"`
	DefenderRealTime    *bool                  `json:"defender_realtime,omitempty"`
	DefenderTamper      *bool                  `json:"defender_tamper,omitempty"`
}

type DesktopPostureReport struct {
	DesktopPosture
	AgeSeconds *int `json:"age_seconds"`
}

func ParseDesktopPosture(raw json.RawMessage) *DesktopPostureReport {
	if len(raw) == 0 || len(raw) > 2048 {
		return nil
	}
	var report DesktopPostureReport
	if err := json.Unmarshal(raw, &report); err != nil || report.AgeSeconds == nil || *report.AgeSeconds < 0 || *report.AgeSeconds > 3600 {
		return nil
	}
	return &report
}
