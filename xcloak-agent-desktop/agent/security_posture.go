package agent

import (
	"sync/atomic"
	"time"
)

const intervalSecurityPosture = 10 * time.Minute

type desktopPosture struct {
	LinuxPolicy         *linuxPolicyEvidence   `json:"linux_policy,omitempty"`
	WindowsPolicy       *windowsPolicyEvidence `json:"windows_policy,omitempty"`
	MacOSPolicy         *macosPolicyEvidence   `json:"macos_policy,omitempty"`
	SecureBoot          *bool                  `json:"secure_boot,omitempty"`
	TPMPresent          *bool                  `json:"tpm_present,omitempty"`
	SystemDiskProtected *bool                  `json:"system_disk_protected,omitempty"`
	FirewallProfiles    *bool                  `json:"firewall_profiles,omitempty"`
	DefenderAntivirus   *bool                  `json:"defender_antivirus,omitempty"`
	DefenderRealTime    *bool                  `json:"defender_realtime,omitempty"`
	DefenderTamper      *bool                  `json:"defender_tamper,omitempty"`
}

type postureReading struct {
	desktopPosture
	observedAt time.Time
}

type postureHeartbeat struct {
	desktopPosture
	AgeSeconds int `json:"age_seconds"`
}

var lastDesktopPosture atomic.Pointer[postureReading]

func collectDesktopPosture() {
	values := readDesktopPosture()
	lastDesktopPosture.Store(&postureReading{desktopPosture: values, observedAt: time.Now()})
}

func desktopPostureHeartbeat(now time.Time) *postureHeartbeat {
	reading := lastDesktopPosture.Load()
	if reading == nil {
		return nil
	}
	return &postureHeartbeat{
		desktopPosture: reading.desktopPosture,
		AgeSeconds:     int(max(0, now.Sub(reading.observedAt)) / time.Second),
	}
}
