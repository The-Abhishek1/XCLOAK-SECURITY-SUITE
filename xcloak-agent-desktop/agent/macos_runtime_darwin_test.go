//go:build darwin

package agent

import (
	"testing"
)

func TestMacOSNativeCollectorsSmoke(t *testing.T) {
	// Exercise non-privileged native macOS system collectors on real Darwin runners (e.g. GitHub Actions macos-latest).
	hb := map[string]any{}
	enrichHeartbeat(hb)
	if _, ok := hb["storage_total_gb"]; !ok {
		t.Fatalf("expected storage_total_gb in macOS heartbeat, got %+v", hb)
	}

	svcs, err := readServiceInventory(1)
	if err != nil {
		t.Fatalf("readServiceInventory failed on macOS: %v", err)
	}
	if len(svcs) == 0 {
		t.Fatal("expected at least one launchd service on macOS")
	}

	posture := readDesktopPosture()
	if posture.MacOSPolicy == nil {
		t.Fatal("expected MacOSPolicy to be populated on macOS")
	}
}
