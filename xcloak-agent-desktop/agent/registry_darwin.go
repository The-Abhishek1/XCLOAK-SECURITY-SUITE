//go:build darwin

package agent

// CollectRegistryPersistence is a no-op on macOS (Windows Registry only).
// macOS persistence mechanisms (LaunchDaemons, LaunchAgents, crontabs) are
// collected by CollectStartup and CollectScheduledTasks.
func CollectRegistryPersistence(_ int) {}
