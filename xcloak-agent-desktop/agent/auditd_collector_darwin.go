//go:build darwin

package agent

// CollectAuditEvents is a no-op on macOS; OpenBSM auditd is deprecated in
// modern macOS in favor of Unified Logging (collected by auth_logs_darwin.go)
// and Apple's Endpoint Security system extension framework.
func CollectAuditEvents(_ int) {}
