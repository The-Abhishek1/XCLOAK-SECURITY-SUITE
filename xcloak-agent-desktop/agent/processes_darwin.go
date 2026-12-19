//go:build darwin

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// CollectProcesses captures running processes on macOS via BSD ps and ships them.
func CollectProcesses(agentID int) error {
	processCollectionMu.Lock()
	defer processCollectionMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	summaryOut, err := exec.CommandContext(ctx, "ps", "-axo", "pid=,ppid=,user=,%cpu=,%mem=,comm=").Output()
	if err != nil {
		return fmt.Errorf("ps summary failed: %w", err)
	}
	argsOut, _ := exec.CommandContext(ctx, "ps", "-axo", "pid=,args=").Output()

	procs, err := parseMacOSProcesses(agentID, string(summaryOut), string(argsOut))
	if err != nil {
		return err
	}
	return sendProcessSnapshot(procs)
}
