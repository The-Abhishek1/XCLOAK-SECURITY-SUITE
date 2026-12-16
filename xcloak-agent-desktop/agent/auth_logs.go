//go:build !windows

package agent

// CollectAuthLogs shares the autonomous collector's receipt checkpoint so a
// manual request only sends records that still need delivery.
func CollectAuthLogs(agentID int) error {
	return collectAuthLogsTail(agentID)
}
