//go:build darwin

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"time"

	"xcloak-agent-desktop/models"
)

func readServiceInventory(agentID int) ([]models.Service, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "launchctl", "list").Output()
	if err != nil {
		return nil, fmt.Errorf("launchctl list failed: %w", err)
	}
	return parseMacOSLaunchctlList(agentID, string(out)), nil
}
