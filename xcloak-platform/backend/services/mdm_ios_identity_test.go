package services

import (
	"strings"
	"testing"
)

func TestValidMobileDeviceIdentity_AndroidAndIOS(t *testing.T) {
	hex64 := strings.Repeat("a1", 32)
	valid := []string{
		"android-v1:" + hex64,
		"ios-v1:" + hex64,
	}
	for _, id := range valid {
		if !ValidMobileDeviceIdentity(id) {
			t.Errorf("expected %q to be valid mobile device identity", id)
		}
	}

	invalid := []string{
		"",
		"macos-v1:" + hex64,
		"ios-v1:short",
		"ios-v1:" + strings.Repeat("A", 64), // uppercase rejected
		"android-v2:" + hex64,
	}
	for _, id := range invalid {
		if ValidMobileDeviceIdentity(id) {
			t.Errorf("expected %q to be rejected", id)
		}
	}
}
