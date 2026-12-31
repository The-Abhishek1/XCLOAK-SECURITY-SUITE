package services

import (
	"strings"
	"testing"
	"time"
)

func TestEncryptDecryptADCredentials(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "test-ad-encryption-key-32-bytes!!")
	orig := ADCredentials{
		LDAPURL:      "ldaps://dc01.corp.local:636",
		BaseDN:       "DC=corp,DC=local",
		BindDN:       "CN=xcloak-ro,OU=ServiceAccounts,DC=corp,DC=local",
		BindPassword: "ReadOnlySecret!2026",
	}
	enc, err := EncryptADCredentials(orig)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if !strings.HasPrefix(enc, "XCLKAD1:") || strings.Contains(enc, orig.BindPassword) {
		t.Fatalf("ciphertext did not wrap/hide bind password")
	}
	dec, err := DecryptADCredentials(enc)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if dec != orig {
		t.Fatalf("round-trip mismatch: got %+v want %+v", dec, orig)
	}
}

func TestParseADFiletimeAndNormalization(t *testing.T) {
	// 2026-01-01T00:00:00Z in Windows FILETIME = (1767225600 + 11644473600) * 10_000_000 = 134116992000000000
	ft := ParseADFiletime("134116992000000000")
	want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !ft.Equal(want) {
		t.Fatalf("ParseADFiletime = %v, want %v", ft, want)
	}
	if !ParseADFiletime("0").IsZero() || !ParseADFiletime("9223372036854775807").IsZero() {
		t.Fatalf("expected zero time for 0 / never sentinel")
	}

	cases := map[string]string{
		"Kerberoasting Detected":     "kerberoasting",
		"AS-REP Roasting Attack":     "as_rep_roasting",
		"DCSync Attack (T1003.006)":  "dcsync",
		"Golden Ticket Forgery":      "golden_ticket",
		"Pass-the-Ticket Anomaly":    "pass_the_ticket",
		"AD Object Enumeration Burst": "ldap_recon",
		"lateral_psexec":             "lateral_psexec",
	}
	for in, exp := range cases {
		if got := NormalizeADAttackType(in); got != exp {
			t.Errorf("NormalizeADAttackType(%q) = %q, want %q", in, got, exp)
		}
	}
}

func TestIsADPrivilegedGroup(t *testing.T) {
	if !isADPrivilegedGroup([]string{"CN=Domain Users,DC=corp,DC=local", "CN=Domain Admins,CN=Users,DC=corp,DC=local"}) {
		t.Fatalf("expected Domain Admins to be recognized as privileged")
	}
	if isADPrivilegedGroup([]string{"CN=Domain Users,DC=corp,DC=local", "CN=Finance,OU=Groups,DC=corp,DC=local"}) {
		t.Fatalf("did not expect standard user groups to be flagged privileged")
	}
}

