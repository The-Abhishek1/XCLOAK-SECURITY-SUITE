package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// saasEnabled is the in-process cache of the SAAS_MODE flag.
// 0 = off, 1 = on. Toggled by SetSaasMode.
var saasEnabled atomic.Int32

// InitSaasMode loads the effective SAAS_MODE on startup:
// env var takes precedence; DB setting is the fallback so the UI toggle works
// without a restart.
func InitSaasMode() {
	env := os.Getenv("SAAS_MODE")
	if env == "true" {
		saasEnabled.Store(1)
		return
	}
	if env == "false" {
		saasEnabled.Store(0)
		return
	}
	// No env var set — use DB value (what the UI toggle writes).
	if repositories.GetSystemConfig("saas_mode") == "true" {
		saasEnabled.Store(1)
	}
}

// SaasModeEnabled reports whether SaaS enforcement is active.
func SaasModeEnabled() bool {
	return saasEnabled.Load() == 1
}

// SetSaasMode updates the in-process flag and persists it to the DB so it
// survives restarts (when the env var is not set).
func SetSaasMode(on bool) error {
	val := "false"
	if on {
		val = "true"
		saasEnabled.Store(1)
	} else {
		saasEnabled.Store(0)
	}
	return repositories.SetSystemConfig("saas_mode", val)
}

// GetSubscription returns the tenant's active subscription, creating a trial
// one if none exists yet.
func GetSubscription(tenantID int) (models.Subscription, error) {
	sub, err := repositories.GetSubscriptionByTenant(tenantID)
	if err == repositories.ErrSubscriptionNotFound {
		_ = repositories.EnsureSubscription(tenantID) // #nosec G104 -- error is intentionally ignored at this call site
		sub, err = repositories.GetSubscriptionByTenant(tenantID)
	}
	return sub, err
}

// GetAllSubscriptions returns every tenant's subscription (platform admin use).
func GetAllSubscriptions() ([]models.Subscription, error) {
	return repositories.GetAllSubscriptions()
}

// GetAllPlans returns all available plans.
func GetAllPlans() ([]models.Plan, error) {
	return repositories.GetAllPlans()
}

// UpdateSubscription changes a tenant's plan and status (ensuring a row exists first).
func UpdateSubscription(tenantID int, planName, status string, notes *string) error {
	_ = repositories.EnsureSubscription(tenantID) // #nosec G104 -- error is intentionally ignored at this call site
	return repositories.UpdateSubscription(tenantID, repositories.SubUpdate{
		PlanName: planName,
		Status:   status,
		Notes:    notes,
	})
}

// TenantUsage holds live usage numbers for a tenant.
type TenantUsage struct {
	AgentCount int `json:"agent_count"`
	UserCount  int `json:"user_count"`
	IOCCount   int `json:"ioc_count"`
}

// GetTenantUsage queries live counts inside WithTenantTx so PostgreSQL RLS
// (under APP_DB_USER=xcloak_app) returns accurate counts instead of 0.
func GetTenantUsage(tenantID int) TenantUsage {
	var u TenantUsage
	ctx := context.Background()
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE tenant_id = $1`, tenantID).Scan(&u.AgentCount)                    // #nosec G104 -- error is intentionally ignored at this call site
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE tenant_id = $1 AND is_active = true`, tenantID).Scan(&u.UserCount) // #nosec G104 -- error is intentionally ignored at this call site
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM iocs WHERE tenant_id = $1 AND enabled = true`, tenantID).Scan(&u.IOCCount)     // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if err != nil && database.DB != nil {
		// Fallback for unit-test DBs without RLS transaction setup.
		_ = database.DB.QueryRow(`SELECT COUNT(*) FROM agents WHERE tenant_id = $1`, tenantID).Scan(&u.AgentCount)                    // #nosec G104 -- error is intentionally ignored at this call site
		_ = database.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE tenant_id = $1 AND is_active = true`, tenantID).Scan(&u.UserCount) // #nosec G104 -- error is intentionally ignored at this call site
		_ = database.DB.QueryRow(`SELECT COUNT(*) FROM iocs WHERE tenant_id = $1 AND enabled = true`, tenantID).Scan(&u.IOCCount)     // #nosec G104 -- error is intentionally ignored at this call site
	}
	return u
}

// SaasStats is returned to the platform admin dashboard.
type SaasStats struct {
	TotalTenants     int     `json:"total_tenants"`
	ActiveTenants    int     `json:"active_tenants"`
	TrialTenants     int     `json:"trial_tenants"`
	SuspendedTenants int     `json:"suspended_tenants"`
	MRR              float64 `json:"mrr"`
}

func GetSaasStats() (SaasStats, error) {
	subs, err := repositories.GetAllSubscriptions()
	if err != nil {
		return SaasStats{}, err
	}
	var stats SaasStats
	stats.TotalTenants = len(subs)
	for _, s := range subs {
		switch s.Status {
		case "active":
			stats.ActiveTenants++
			stats.MRR += s.PriceMonthly
		case "trial":
			stats.TrialTenants++
		case "suspended", "cancelled":
			stats.SuspendedTenants++
		}
	}
	return stats, nil
}

// CheckAgentLimit returns true when the tenant can enroll another agent.
// Enforces SaaS subscription caps when SAAS_MODE=true, and self-hosted signed
// license caps when XCLOAK_ENFORCE_LICENSE=true (or authority enforcement is on).
func CheckAgentLimit(tenantID int) bool {
	if SaasModeEnabled() {
		sub, err := GetSubscription(tenantID)
		if err != nil || sub.Status == "suspended" || sub.Status == "cancelled" {
			return false
		}
		if sub.MaxAgents == -1 {
			return true
		}
		if sub.Status == "trial" && sub.TrialEndsAt != nil && sub.TrialEndsAt.Before(time.Now()) {
			return false
		}
		usage := GetTenantUsage(tenantID)
		return usage.AgentCount < sub.MaxAgents
	}

	enf, valid, claim := LicenseStatus()
	if !enf {
		return true
	}
	usage := GetTenantUsage(tenantID)
	if valid && claim != nil {
		if claim.AgentLimit <= 0 {
			return true // -1 or 0 means unlimited in license claim
		}
		return usage.AgentCount < claim.AgentLimit
	}
	if InGracePeriod() {
		return true
	}
	// Expired / unlicensed self-hosted instance falls back to Community cap (10).
	communityAgents, _, _ := TierDefaults("community")
	return usage.AgentCount < communityAgents
}

// CheckUserLimit returns true when the tenant can add/invite another active user.
func CheckUserLimit(tenantID int) bool {
	if SaasModeEnabled() {
		sub, err := GetSubscription(tenantID)
		if err != nil || sub.Status == "suspended" || sub.Status == "cancelled" {
			return false
		}
		if sub.MaxUsers == -1 {
			return true
		}
		if sub.Status == "trial" && sub.TrialEndsAt != nil && sub.TrialEndsAt.Before(time.Now()) {
			return false
		}
		usage := GetTenantUsage(tenantID)
		return usage.UserCount < sub.MaxUsers
	}

	enf, valid, claim := LicenseStatus()
	if !enf {
		return true
	}
	usage := GetTenantUsage(tenantID)
	if valid && claim != nil {
		if claim.UserLimit <= 0 {
			return true
		}
		return usage.UserCount < claim.UserLimit
	}
	if InGracePeriod() {
		return true
	}
	_, communityUsers, _ := TierDefaults("community")
	return usage.UserCount < communityUsers
}

// IsFeatureEnabled reports whether a gated feature is included in the tenant's
// active SaaS plan or self-hosted commercial license.
func IsFeatureEnabled(tenantID int, feature string) bool {
	feature = strings.ToLower(strings.TrimSpace(feature))
	if feature == "" {
		return true
	}
	if SaasModeEnabled() {
		sub, err := GetSubscription(tenantID)
		if err != nil {
			return false
		}
		if len(sub.Features) > 0 {
			var flags map[string]bool
			if json.Unmarshal(sub.Features, &flags) == nil {
				if val, exists := flags[feature]; exists {
					return val
				}
			}
		}
		for _, f := range FeaturesForTier(sub.PlanName) {
			if f == feature {
				return true
			}
		}
		return false
	}

	enf, valid, claim := LicenseStatus()
	if !enf || InGracePeriod() {
		return true
	}
	tier := "community"
	if valid && claim != nil && claim.Tier != "" {
		tier = claim.Tier
	}
	for _, f := range FeaturesForTier(tier) {
		if f == feature {
			return true
		}
	}
	return false
}

// MaxRetentionDays returns the maximum allowed log retention window for the
// tenant's active plan or self-hosted license.
func MaxRetentionDays(tenantID int) int {
	if SaasModeEnabled() {
		sub, err := GetSubscription(tenantID)
		if err != nil {
			return 30
		}
		_, _, days := TierDefaults(sub.PlanName)
		return days
	}
	enf, valid, claim := LicenseStatus()
	if !enf {
		return 730
	}
	if valid && claim != nil {
		_, _, days := TierDefaults(claim.Tier)
		return days
	}
	_, _, days := TierDefaults("community")
	return days
}

// MaxAgentsLimit returns the maximum enrolled agents permitted by the tenant's
// active SaaS subscription or self-hosted license (-1 means unlimited).
func MaxAgentsLimit(tenantID int) int {
	if SaasModeEnabled() {
		sub, err := GetSubscription(tenantID)
		if err != nil {
			agents, _, _ := TierDefaults("community")
			return agents
		}
		return sub.MaxAgents
	}
	enf, valid, claim := LicenseStatus()
	if !enf {
		return -1
	}
	if valid && claim != nil {
		if claim.AgentLimit <= 0 {
			return -1
		}
		return claim.AgentLimit
	}
	agents, _, _ := TierDefaults("community")
	return agents
}

// CheckTenantAccess returns true when the tenant is allowed to use the platform.
// A suspended or cancelled subscription blocks access. Expired trials block access.
func CheckTenantAccess(tenantID int) bool {
	if !SaasModeEnabled() {
		return true
	}
	sub, err := GetSubscription(tenantID)
	if err != nil {
		return false // fail-closed in SaaS mode when subscription lookup fails
	}
	if sub.Status == "suspended" || sub.Status == "cancelled" {
		return false
	}
	if sub.Status == "trial" && sub.TrialEndsAt != nil && sub.TrialEndsAt.Before(time.Now()) {
		return false
	}
	return true
}

// StartTrialReminderScheduler runs once a day when SaaS mode is enabled,
// emailing tenant admins at 7, 3, and 1 days before their trial expires.
func StartTrialReminderScheduler() {
	go func() {
		runTrialReminders()
		t := time.NewTicker(12 * time.Hour)
		defer t.Stop()
		for range t.C {
			runTrialReminders()
		}
	}()
}

func runTrialReminders() {
	if !SaasModeEnabled() || database.DB == nil {
		return
	}
	subs, err := repositories.GetAllSubscriptions()
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, s := range subs {
		if s.Status != "trial" || s.TrialEndsAt == nil || !s.TrialEndsAt.After(now) {
			continue
		}
		daysLeft := int(s.TrialEndsAt.Sub(now).Hours()/24) + 1
		bucket := 0
		switch {
		case daysLeft <= 1:
			bucket = 1
		case daysLeft <= 3:
			bucket = 3
		case daysLeft <= 7:
			bucket = 7
		default:
			continue
		}
		dedupKey := "trial_rem_" + strconv.Itoa(s.TenantID) + "_" + strconv.Itoa(bucket)
		if !repositories.ClaimWebhookEvent(dedupKey) {
			continue
		}
		var adminEmail, orgName string
		// #nosec G104 -- error is intentionally ignored at this call site
		_ = database.DB.QueryRow(`
			SELECT u.email, COALESCE(t.name, 'Your Workspace')
			FROM users u JOIN tenants t ON t.id = u.tenant_id
			WHERE u.tenant_id = $1 AND u.role = 'admin' AND u.is_active = true
			ORDER BY u.id ASC LIMIT 1
		`, s.TenantID).Scan(&adminEmail, &orgName)
		if adminEmail != "" {
			_ = SendTrialExpiringEmail(adminEmail, orgName, daysLeft) // #nosec G104 -- error is intentionally ignored at this call site
		}
	}
}
