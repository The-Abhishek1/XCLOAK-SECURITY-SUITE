package services

import (
	"strings"
	"testing"
)

func TestPIIngestTokenGeneration(t *testing.T) {
	t1, h1, p1, err := GeneratePIIngestToken()
	if err != nil {
		t.Fatalf("GeneratePIIngestToken failed: %v", err)
	}
	t2, h2, _, err := GeneratePIIngestToken()
	if err != nil {
		t.Fatalf("second GeneratePIIngestToken failed: %v", err)
	}
	if !strings.HasPrefix(t1, "xclk_pi_") || p1 != t1[:14] {
		t.Fatalf("unexpected token format: token=%q prefix=%q", t1, p1)
	}
	if t1 == t2 || h1 == h2 {
		t.Fatalf("expected unique tokens and hashes")
	}
	if HashPIIngestToken(t1) != h1 {
		t.Fatalf("HashPIIngestToken mismatch")
	}
}

func TestIsRWXProtection(t *testing.T) {
	for _, prot := range []string{"RWX", "rwxp", "ERW", "PAGE_EXECUTE_READWRITE", "execute_readwrite"} {
		if !IsRWXProtection(prot) {
			t.Fatalf("expected %q to be classified as RWX", prot)
		}
	}
	for _, prot := range []string{"RX", "RW", "PAGE_EXECUTE_READ", "PAGE_READWRITE", ""} {
		if IsRWXProtection(prot) {
			t.Fatalf("did not expect %q to be classified as RWX", prot)
		}
	}
}

func TestScoreProcessRiskAndExtractInjectorDetails(t *testing.T) {
	benign := ScoreProcessRisk("systemd", "/sbin/init", "root")
	if benign > 30 {
		t.Fatalf("expected low score for benign process, got %d", benign)
	}
	mal := ScoreProcessRisk("powershell.exe", `powershell.exe -nop -w hidden -enc SQBFAFgA C:\Users\Public\loader.ps1`, "NT AUTHORITY\\SYSTEM")
	if mal < 75 {
		t.Fatalf("expected high risk score for encoded hidden powershell from Public, got %d", mal)
	}

	src, dst, apiCall := ExtractInjectorDetails(
		"Process Injection — CreateRemoteThread (T1055.003)",
		"CreateRemoteThread — injector='C:\\Temp\\loader.exe' target='C:\\Windows\\System32\\svchost.exe' user='CORP\\jdoe'",
	)
	if src != `C:\Temp\loader.exe` || dst != `C:\Windows\System32\svchost.exe` || apiCall != "CreateRemoteThread" {
		t.Fatalf("unexpected ExtractInjectorDetails: src=%q dst=%q api=%q", src, dst, apiCall)
	}
}
