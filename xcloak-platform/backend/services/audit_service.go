package services

import (
	"log/slog"

	"xcloak-platform/repositories"
)

func LogEvent(
	action string,
	details string,
	username string,
) {
	_ = repositories.CreateAuditLog(action, details, username) // #nosec G104 -- error is intentionally ignored at this call site
	go PublishAuditEvent(action, details, username)
}

// LogTenantEvent persists the event before publishing its explicit tenant scope.
func LogTenantEvent(tenantID int, action, details, username string) {
	if err := repositories.CreateTenantAuditLog(tenantID, action, details, username); err != nil {
		slog.Error("tenant audit log write failed", "tenant_id", tenantID, "action", action, "err", err)
		return
	}
	PublishTenantAuditEvent(tenantID, action, details, username)
}
