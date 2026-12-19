//go:build darwin

package agent

import (
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// enrichHeartbeat adds macOS-specific telemetry to the heartbeat payload.
func enrichHeartbeat(data map[string]any) {
	var volume unix.Statfs_t
	if err := unix.Statfs("/", &volume); err == nil && volume.Blocks > 0 {
		const gib = 1 << 30
		data["storage_free_gb"] = float64(volume.Bavail) * float64(volume.Bsize) / gib
		data["storage_total_gb"] = float64(volume.Blocks) * float64(volume.Bsize) / gib
	}

	if out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output(); err == nil {
		if l1, l5, l15, ok := parseMacOSLoadAvg(string(out)); ok {
			data["load_avg_1m"] = l1
			data["load_avg_5m"] = l5
			data["load_avg_15m"] = l15
		}
	}

	if out, err := exec.Command("who").Output(); err == nil {
		count := 0
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(line) != "" {
				count++
			}
		}
		data["logged_in_users"] = count
	}

	if out, err := exec.Command("sysctl", "-n", "kern.num_files").Output(); err == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil {
			data["open_fds"] = v
		}
	}
}
