//go:build darwin

package agent

import (
	"context"
	"os/exec"
	"time"
)

func applyDesktopPolicy(mode string, _, _ bool) (string, error) {
	if mode == "monitor" {
		return "monitoring", nil
	}
	// Enforcing removable disk write blocks on macOS requires an MDM configuration
	// profile (com.apple.systemuiserver / DiskArbitration); report honestly.
	return "unsupported", nil
}

func readDesktopUSBDevices() ([]desktopUSBDevice, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "system_profiler", "SPUSBDataType", "-json").Output()
	if err != nil {
		return nil, err
	}
	return parseMacOSUSBProfilerJSON(out)
}
