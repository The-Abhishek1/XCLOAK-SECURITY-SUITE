package middleware

import (
	"strings"

	"github.com/gin-gonic/gin"
	"xcloak-platform/services"
)

// isSaasGuardExempt returns true for routes that must remain accessible even
// when a tenant's trial has expired or subscription is suspended (so the user
// can still log in, view their billing state, upgrade/pay, or log out).
func isSaasGuardExempt(path string) bool {
	return path == "/api/health" ||
		path == "/api/health/deep" ||
		strings.HasPrefix(path, "/api/auth/") ||
		strings.HasPrefix(path, "/api/billing/") ||
		strings.HasPrefix(path, "/api/license/") ||
		strings.HasPrefix(path, "/api/platform/") ||
		path == "/api/stte/license" ||
		path == "/api/stte/license/activate"
}

func extractTenantID(val any) (int, bool) {
	switch v := val.(type) {
	case int:
		return v, v > 0
	case int64:
		return int(v), v > 0
	case float64:
		return int(v), v > 0
	default:
		return 0, false
	}
}

// SaasGuard blocks tenants whose subscription is suspended, cancelled, or
// whose trial has expired. When SaaS mode is disabled, this is a no-op.
// Must run AFTER auth middleware populates tenant_id (or via EnforceSaasAccess).
func SaasGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !services.SaasModeEnabled() || isSaasGuardExempt(c.Request.URL.Path) {
			c.Next()
			return
		}
		tenantID, ok := c.Get("tenant_id")
		if !ok {
			c.Next()
			return
		}
		tid, ok := extractTenantID(tenantID)
		if !ok {
			c.Next()
			return
		}
		if !services.CheckTenantAccess(tid) {
			c.AbortWithStatusJSON(402, gin.H{
				"error": "subscription_required",
				"message": "Your subscription has expired or been suspended. " +
					"Please upgrade your plan in Settings -> Billing to continue using XCloak.",
			})
			return
		}
		c.Next()
	}
}

// CheckSaasAccessInMiddleware runs the SaasGuard check inline inside
// RequireAuth / RequireAgentAuth immediately after tenant_id is established,
// guaranteeing enforcement even when routes attach auth per-route.
func CheckSaasAccessInMiddleware(c *gin.Context, tenantID int) bool {
	if !services.SaasModeEnabled() || tenantID <= 0 || isSaasGuardExempt(c.Request.URL.Path) {
		return true
	}
	if isAdmin, _ := c.Get("is_platform_admin"); isAdmin == true {
		return true
	}
	if !services.CheckTenantAccess(tenantID) {
		c.AbortWithStatusJSON(402, gin.H{
			"error": "subscription_required",
			"message": "Your subscription has expired or been suspended. " +
				"Please upgrade your plan in Settings -> Billing to continue using XCloak.",
		})
		return false
	}
	if feat := requiredFeatureForPath(c.Request.URL.Path); feat != "" {
		if !services.IsFeatureEnabled(tenantID, feat) {
			c.AbortWithStatusJSON(402, gin.H{
				"error":   "feature_not_included",
				"feature": feat,
				"message": "This feature requires a higher XCloak plan or commercial license tier.",
			})
			return false
		}
	}
	return true
}

// requiredFeatureForPath maps gated API route prefixes to their canonical
// entitlement feature flag (matching services.FeaturesForTier and the README
// Community / Starter / Growth / Pro pricing matrix).
func requiredFeatureForPath(path string) string {
	switch {
	// Starter+ ($149/mo)
	case strings.HasPrefix(path, "/api/yara/"):
		return "yara"
	case strings.HasPrefix(path, "/api/dpi/"):
		return "dpi"
	case strings.HasPrefix(path, "/api/scheduled-reports"), strings.HasPrefix(path, "/api/rpe/schedules"):
		return "pdf_reports"
	// Growth+ ($399/mo)
	case strings.HasPrefix(path, "/api/pb/"), strings.HasPrefix(path, "/api/soar/"):
		return "soar"
	case strings.HasPrefix(path, "/api/mdm/"), strings.HasPrefix(path, "/api/mdme/"):
		return "mdm"
	case strings.HasPrefix(path, "/api/compliance/"), strings.HasPrefix(path, "/api/fce/"), strings.HasPrefix(path, "/api/rpe/"):
		return "compliance"
	// Pro+ ($999/mo)
	case strings.HasPrefix(path, "/api/custom-roles"):
		return "custom_roles"
	case strings.HasPrefix(path, "/api/stte/backups"):
		return "backup"
	default:
		return ""
	}
}

// RequireFeature gates an endpoint behind an entitlement feature flag
// (checked against either the active SaaS subscription plan or the active
// self-hosted signed license when enforcement is enabled).
func RequireFeature(feature string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if isAdmin, _ := c.Get("is_platform_admin"); isAdmin == true && !services.SaasModeEnabled() {
			// Platform admins on self-hosted instances still see entitlements via
			// IsFeatureEnabled so license tiers are respected consistently.
		}
		tidVal, _ := c.Get("tenant_id")
		tid, _ := extractTenantID(tidVal)
		if !services.IsFeatureEnabled(tid, feature) {
			c.AbortWithStatusJSON(402, gin.H{
				"error":   "feature_not_included",
				"feature": feature,
				"message": "This feature requires a higher XCloak plan or commercial license tier.",
			})
			return
		}
		c.Next()
	}
}
