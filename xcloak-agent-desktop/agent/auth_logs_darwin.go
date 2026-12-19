//go:build darwin

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"sync"
	"time"
)

var macOSAuthLogMu sync.Mutex

// CollectAuthLogs queries macOS Unified Logging for authentication, privilege
// escalation, and SSH events over the recent window and ships them with
// deterministic EventUIDs so backend deduplication prevents duplicates.
func CollectAuthLogs(agentID int) error {
	macOSAuthLogMu.Lock()
	defer macOSAuthLogMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	predicate := `process == "sshd" OR process == "sudo" OR process == "su" OR process == "loginwindow" OR process == "SecurityAgent" OR subsystem == "com.apple.Authorization"`
	out, err := exec.CommandContext(
		ctx,
		"log", "show",
		"--style", "ndjson",
		"--last", "3m",
		"--predicate", predicate,
	).Output()
	if err != nil {
		return fmt.Errorf("macos unified log query failed: %w", err)
	}

	logs := parseMacOSUnifiedLogNDJSON(agentID, string(out))
	if len(logs) == 0 {
		return nil
	}
	if len(logs) > 500 {
		logs = logs[len(logs)-500:]
	}
	return uploadAuthLogs(logs)
}
