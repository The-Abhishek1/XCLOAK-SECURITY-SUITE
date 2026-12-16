package agent

import (
	"encoding/binary"
	"testing"
)

func TestWindowsCompliancePolicyExportRequiresSectionAndValidValues(t *testing.T) {
	text := "[Privilege Rights]\r\nLockoutBadCount = 4\r\n[System Access]\r\n" +
		"PasswordComplexity = 1\r\nMinimumPasswordLength = 14\r\nLockoutBadCount = 0\r\n"
	fixture := []byte{0xff, 0xfe}
	for _, char := range text {
		fixture = binary.LittleEndian.AppendUint16(fixture, uint16(char))
	}
	var policy windowsPolicyEvidence
	parseWindowsAccountPolicy(fixture, &policy)
	if policy.PasswordComplexity == nil || !*policy.PasswordComplexity ||
		policy.MinimumPassword == nil || *policy.MinimumPassword != 14 ||
		policy.LockoutThreshold == nil || *policy.LockoutThreshold != 0 {
		t.Fatalf("incorrect observed Windows policy: %+v", policy)
	}
	var invalid windowsPolicyEvidence
	parseWindowsAccountPolicy([]byte("[System Access]\nPasswordComplexity=2\nLockoutBadCount=0\nLockoutBadCount=8\n"), &invalid)
	if invalid.PasswordComplexity != nil || invalid.LockoutThreshold != nil {
		t.Fatalf("malformed account policy appeared usable: %+v", invalid)
	}
}

func TestLinuxComplianceEvidenceDoesNotTreatUnreadablePasswordsAsSecure(t *testing.T) {
	passwd := []byte("root:x:0:0::/root:/bin/bash\nuser:x:1200:1200::/home/user:/bin/bash\n")
	if value := linuxEmptyPasswords(passwd, nil); value != nil {
		t.Fatal("an unreadable shadow file established password status")
	}
	for _, sample := range []struct {
		shadow string
		want   bool
	}{
		{"root:!:::::::\nuser::::::::\n", true},
		{"root:!:::::::\nuser:!:::::::\n", false},
	} {
		if value := linuxEmptyPasswords(passwd, []byte(sample.shadow)); value == nil || *value != sample.want {
			t.Fatalf("incorrect empty-password observation: %v, want %v", value, sample.want)
		}
	}
	if minimum := readLinuxRegularUIDMin([]byte("# UID_MIN 1000\nUID_MIN 2000 # host policy\n")); minimum == nil || *minimum != 2000 {
		t.Fatalf("endpoint UID_MIN not recognized: %v", minimum)
	}
}
