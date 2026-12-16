//go:build windows

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"xcloak-agent-desktop/models"
)

var windowsAuthLogMu sync.Mutex

// CollectAuthLogs shares one checkpoint across autonomous and on-demand collection.
func CollectAuthLogs(agentID int) error {
	windowsAuthLogMu.Lock()
	defer windowsAuthLogMu.Unlock()
	return collectWindowsAuthLogs(agentID, authLogCheckpointPath(agentID, "windows-security"), queryWindowsSecurity, func(logs []models.Log) error {
		return uploadAuthLogs(logs)
	})
}

func queryWindowsSecurity(filter string, limit int, newestFirst bool) ([]windowsSecurityEvent, error) {
	return queryWindowsEventLog("Security", filter, limit, newestFirst)
}

func queryWindowsEventLog(channel, filter string, limit int, newestFirst bool) ([]windowsSecurityEvent, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "wevtutil", "qe", channel,
		"/q:"+filter, "/c:"+strconv.Itoa(limit), "/rd:"+strconv.FormatBool(newestFirst), "/f:xml", "/e:Events", "/uni:true",
	).Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("query Windows %s log: %w", channel, ctx.Err())
		}
		return nil, fmt.Errorf("query Windows %s log: %w", channel, err)
	}
	return decodeWindowsSecurity(output)
}
