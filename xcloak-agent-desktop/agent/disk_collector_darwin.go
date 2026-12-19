//go:build darwin

package agent

import (
	"encoding/json"
	"log/slog"
	"os/exec"
)

// CollectDiskUsage gathers macOS local volume capacities via `df -kP` and ships
// them to /api/agents/disk_usage.
func CollectDiskUsage(agentID int) {
	out, err := exec.Command("df", "-kP").Output()
	if err != nil {
		slog.Error("failed running df on macOS", "err", err)
		return
	}
	usages := parseMacOSDiskDF(agentID, string(out))
	if len(usages) == 0 {
		slog.Debug("no macOS disk mounts to report")
		return
	}
	body, _ := json.Marshal(usages)
	resp, err := authPost("/api/agents/disk_usage", body)
	if err != nil {
		slog.Error("failed sending macOS disk usage", "err", err)
		return
	}
	defer resp.Body.Close()
	slog.Info("macos disk usage sent", "mounts", len(usages))
}
