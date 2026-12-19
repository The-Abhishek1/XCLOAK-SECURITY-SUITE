//go:build darwin

package agent

import (
	"context"
	"os/exec"
	"time"
)

func readDriverInventory() ([]driverInventoryRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "kmutil", "showloaded", "--list-only").Output()
	if err != nil {
		out, err = exec.CommandContext(ctx, "kextstat", "-l").Output()
		if err != nil {
			return nil, err
		}
	}
	return parseMacOSKextstat(string(out)), nil
}
