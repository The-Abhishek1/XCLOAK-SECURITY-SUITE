package services

import (
	"testing"
)

// ── firstMatch / firstMatchInSet ──────────────────────────────────────────────

func TestFirstMatch_Found(t *testing.T) {
	set := map[string]bool{"xserver-xorg": true, "nginx": true}
	candidates := []string{"xserver-xorg", "xorg-x11-server-xorg"}
	if got := firstMatch(set, candidates...); got != "xserver-xorg" {
		t.Errorf("firstMatch = %q, want %q", got, "xserver-xorg")
	}
}

func TestFirstMatch_NotFound(t *testing.T) {
	set := map[string]bool{"nginx": true}
	if got := firstMatch(set, "xserver-xorg", "xorg-x11"); got != "" {
		t.Errorf("firstMatch should return empty, got %q", got)
	}
}

func TestLinuxControlList_AllHaveRequiredFields(t *testing.T) {
	for _, ctrl := range linuxControls {
		if ctrl.ID == "" {
			t.Errorf("linux control missing ID: %+v", ctrl)
		}
		if ctrl.Title == "" {
			t.Errorf("control %s missing Title", ctrl.ID)
		}
		if ctrl.Severity == "" {
			t.Errorf("control %s missing Severity", ctrl.ID)
		}
		if ctrl.Category == "" {
			t.Errorf("control %s missing Category", ctrl.ID)
		}
		if ctrl.Remediation == "" {
			t.Errorf("control %s missing Remediation", ctrl.ID)
		}
		if ctrl.Platform != "linux" {
			t.Errorf("control %s platform = %q, want linux", ctrl.ID, ctrl.Platform)
		}
	}
}

func TestWindowsControlList_AllHaveRequiredFields(t *testing.T) {
	for _, ctrl := range windowsControls {
		if ctrl.ID == "" {
			t.Errorf("windows control missing ID: %+v", ctrl)
		}
		if ctrl.Title == "" {
			t.Errorf("control %s missing Title", ctrl.ID)
		}
		if ctrl.Severity == "" {
			t.Errorf("control %s missing Severity", ctrl.ID)
		}
		if ctrl.Platform != "windows" {
			t.Errorf("control %s platform = %q, want windows", ctrl.ID, ctrl.Platform)
		}
	}
}

func TestLinuxControlIDs_Unique(t *testing.T) {
	seen := make(map[string]bool)
	for _, ctrl := range linuxControls {
		if seen[ctrl.ID] {
			t.Errorf("duplicate linux control ID: %s", ctrl.ID)
		}
		seen[ctrl.ID] = true
	}
}

func TestWindowsControlIDs_Unique(t *testing.T) {
	seen := make(map[string]bool)
	for _, ctrl := range windowsControls {
		if seen[ctrl.ID] {
			t.Errorf("duplicate windows control ID: %s", ctrl.ID)
		}
		seen[ctrl.ID] = true
	}
}

func TestCISScoringRequiresDecisiveEvidence(t *testing.T) {
	onlyUnknown := countCISFindings([]CISFinding{{Status: "unknown"}, {Status: "warn"}})
	if onlyUnknown.Score != nil || onlyUnknown.Assessed != 0 || onlyUnknown.Coverage == nil || *onlyUnknown.Coverage != 0 {
		t.Fatalf("review-only controls produced a measured pass rate: %+v", onlyUnknown)
	}
	mixed := countCISFindings([]CISFinding{{Status: "pass"}, {Status: "fail"}, {Status: "warn"}, {Status: "unknown"}})
	if mixed.Score == nil || *mixed.Score != 50 || mixed.Coverage == nil || *mixed.Coverage != 50 {
		t.Fatalf("unexpected pass rate or coverage: %+v", mixed)
	}
}

func TestLinuxCISControlsRequireEvidence(t *testing.T) {
	for _, f := range checkLinuxControls(cisSnapshot{}) {
		if f.Status != "unknown" {
			t.Fatalf("missing telemetry produced %s for %s", f.Status, f.ID)
		}
	}
	findings := checkLinuxControls(cisSnapshot{
		packages:        map[string]bool{"cups": true},
		services:        map[string]bool{"auditd": true, "ufw": true},
		servicesCurrent: true,
		usersCurrent:    true,
		users:           []agentUser{{username: "root", uid: 0}, {username: "fixture", uid: 0}, {username: "missing", uid: -1}},
	})
	want := map[string]string{
		"CIS-L-2.2.1": "unknown", "CIS-L-2.2.3": "fail", "CIS-L-3.4.1": "warn",
		"CIS-L-4.1.1": "pass", "CIS-L-5.4.2": "fail", "CIS-L-5.4.3": "unknown", "CIS-L-5.4.4": "fail",
	}
	for _, f := range findings {
		if status, ok := want[f.ID]; ok && f.Status != status {
			t.Errorf("%s = %q, want %q", f.ID, f.Status, status)
		}
	}
}
