package services

import (
	"strings"
	"testing"
)

func TestDEIngestTokenGeneration(t *testing.T) {
	t1, h1, p1, err := GenerateDEIngestToken()
	if err != nil {
		t.Fatalf("GenerateDEIngestToken failed: %v", err)
	}
	t2, h2, _, err := GenerateDEIngestToken()
	if err != nil {
		t.Fatalf("second GenerateDEIngestToken failed: %v", err)
	}
	if !strings.HasPrefix(t1, "xclk_de_") || p1 != t1[:14] {
		t.Fatalf("unexpected token format: token=%q prefix=%q", t1, p1)
	}
	if t1 == t2 || h1 == h2 {
		t.Fatalf("expected unique tokens and hashes")
	}
	if HashDEIngestToken(t1) != h1 {
		t.Fatalf("HashDEIngestToken mismatch")
	}
}

func TestMapDesktopPostureControls(t *testing.T) {
	posture := map[string]any{
		"firewall_profiles":     false,
		"defender_antivirus":    true,
		"defender_realtime":     false,
		"defender_tamper":       false,
		"system_disk_protected": true,
		"secure_boot":           true,
		"tpm_present":           true,
		"windows_policy":        map[string]any{"admin_approval_mode": false},
		"macos_policy":          map[string]any{"gatekeeper_enabled": false},
		"linux_policy":          map[string]any{"empty_passwords": true},
	}
	ctrls := MapDesktopPostureControls(posture)
	byName := map[string]DEControlSnapshot{}
	for _, c := range ctrls {
		byName[c.Name] = c
	}
	if len(byName) != 10 {
		t.Fatalf("expected 10 mapped controls, got %d: %+v", len(byName), ctrls)
	}
	if fw := byName["Host Firewall"]; fw.Status != "disabled" || !fw.Tampered {
		t.Fatalf("expected disabled & tampered Host Firewall, got %+v", fw)
	}
	if av := byName["Windows Defender Antivirus"]; av.Status != "active" || av.Tampered {
		t.Fatalf("expected active Windows Defender Antivirus, got %+v", av)
	}
	if rt := byName["Defender Real-Time Protection"]; rt.Status != "disabled" || !rt.Tampered {
		t.Fatalf("expected disabled & tampered Defender Real-Time Protection, got %+v", rt)
	}
	if uac := byName["Windows UAC (Admin Approval)"]; uac.Status != "disabled" || !uac.Tampered {
		t.Fatalf("expected disabled Windows UAC, got %+v", uac)
	}
	if lp := byName["Linux Account Password Policy"]; lp.Status != "degraded" || !lp.Tampered {
		t.Fatalf("expected degraded Linux Account Password Policy, got %+v", lp)
	}
}

func TestExtractDEProcessName(t *testing.T) {
	if p := ExtractDEProcessName("wevtutil cl Security", ""); p != "wevtutil.exe" {
		t.Fatalf("expected wevtutil.exe, got %q", p)
	}
	if p := ExtractDEProcessName("", `EventID 1 Image='C:\Windows\System32\fodhelper.exe'`); p != "fodhelper.exe" {
		t.Fatalf("expected fodhelper.exe from Image=, got %q", p)
	}
	if p := ExtractDEProcessName("shred -u /var/log/auth.log", ""); p != "shred" {
		t.Fatalf("expected shred, got %q", p)
	}
}

func TestComputeDEMitreCoverage(t *testing.T) {
	detected, total, pct := ComputeDEMitreCoverage(map[string]int{
		"T1070.001": 1,
		"T1562.001": 2,
		"T1548.002": 1,
		"T1027.010": 1,
	})
	if total != 11 || detected != 4 || pct != 36 {
		t.Fatalf("expected 4/11 (36%%) including T1548.002, got %d/%d (%d%%)", detected, total, pct)
	}
}
