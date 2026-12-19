//go:build darwin

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// CollectConnections collects active TCP and UDP sockets on macOS via lsof -F.
func CollectConnections(agentID int) error {
	connectionCollectionMu.Lock()
	defer connectionCollectionMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP", "-iUDP", "-F", "pcnPtTn").Output()
	if err != nil && len(out) == 0 {
		return fmt.Errorf("lsof connection scan failed: %w", err)
	}
	conns := parseMacOSLsof(agentID, string(out))
	return uploadConnectionSnapshot(conns)
}
