package api

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"xcloak-platform/services"
)

// GetOnboardingStatus returns real, backend-derived setup milestones (enrolled
// agents, starter-pack counts, SMTP & AI configuration) for the Dashboard
// Getting Started card and Settings panel.
func GetOnboardingStatus(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	status, err := services.GetOnboardingChecklistStatus(c.Request.Context(), tenantID)
	if err != nil {
		slog.Warn("onboarding status unavailable", "tenant_id", tenantID, "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to load onboarding status"})
		return
	}
	c.JSON(http.StatusOK, status)
}

// LoadStarterPack idempotently seeds the built-in YARA, Correlation, Threat
// Actor, Public Feed, Hunt Template, draft Playbook, and draft Firewall rules
// for the caller's tenant. Safe to run repeatedly.
func LoadStarterPack(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	inserted, err := services.SeedStarterPack(c.Request.Context(), tenantID)
	if err != nil {
		slog.Error("starter pack seed failed", "tenant_id", tenantID, "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "unable to load starter pack"})
		return
	}
	status, _ := services.GetOnboardingChecklistStatus(c.Request.Context(), tenantID) // #nosec G104 -- error is intentionally ignored at this call site
	c.JSON(http.StatusOK, gin.H{
		"message":  "Starter packs loaded safely (playbooks and firewall templates are disabled until you enable them).",
		"inserted": inserted,
		"status":   status,
	})
}
