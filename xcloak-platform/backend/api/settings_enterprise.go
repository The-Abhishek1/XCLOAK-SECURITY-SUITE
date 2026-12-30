package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// ── helpers ───────────────────────────────────────────────────────────────────

const currentAppVersion = "1.2.2"

type releaseCheckCache struct {
	mu            sync.Mutex
	checkedAt     time.Time
	latestVersion string
	releaseURL    string
	releaseName   string
	releaseNotes  string
	status        string // "ok" | "offline" | "disabled"
}

var stteReleaseCache releaseCheckCache

func runningAppVersion() string {
	if v := strings.TrimSpace(os.Getenv("XCLOAK_RELEASE_VERSION")); v != "" {
		return strings.TrimPrefix(v, "v")
	}
	return currentAppVersion
}

func parseSemverParts(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+"); idx != -1 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 {
			out[i] = n
		}
	}
	return out
}

func isNewerSemver(latest, current string) bool {
	l := parseSemverParts(latest)
	c := parseSemverParts(current)
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

func fetchLatestAppRelease(force bool) (latestVersion, releaseURL, releaseName, releaseNotes, checkStatus string, checkedAt *time.Time) {
	current := runningAppVersion()
	if strings.EqualFold(strings.TrimSpace(os.Getenv("XCLOAK_DISABLE_UPDATE_CHECK")), "true") {
		return current, "https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases", "", "", "disabled", nil
	}

	stteReleaseCache.mu.Lock()
	defer stteReleaseCache.mu.Unlock()

	if !force && !stteReleaseCache.checkedAt.IsZero() && time.Since(stteReleaseCache.checkedAt) < 6*time.Hour {
		ts := stteReleaseCache.checkedAt
		return stteReleaseCache.latestVersion, stteReleaseCache.releaseURL, stteReleaseCache.releaseName, stteReleaseCache.releaseNotes, stteReleaseCache.status, &ts
	}

	repo := strings.TrimSpace(os.Getenv("XCLOAK_RELEASE_REPO"))
	if repo == "" {
		repo = "The-Abhishek1/XCLOAK-SECURITY-SUITE"
	}
	apiURL := "https://api.github.com/repos/" + repo + "/releases?per_page=15"
	req, err := http.NewRequest(http.MethodGet, apiURL, nil) // #nosec G704 -- URL is GitHub API for admin-configured XCLOAK_RELEASE_REPO
	if err != nil {
		return current, "https://github.com/" + repo + "/releases", "", "", "offline", nil
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "XCloak-Security-Suite/"+current)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req) // #nosec G704 -- request URL is the GitHub releases API
	if err != nil {
		return current, "https://github.com/" + repo + "/releases", "", "", "offline", nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return current, "https://github.com/" + repo + "/releases", "", "", "offline", nil
	}

	var releases []struct {
		TagName    string `json:"tag_name"`
		Name       string `json:"name"`
		HTMLURL    string `json:"html_url"`
		Body       string `json:"body"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return current, "https://github.com/" + repo + "/releases", "", "", "offline", nil
	}

	bestVer := current
	bestURL := "https://github.com/" + repo + "/releases"
	bestName := ""
	bestBody := ""
	found := false
	for _, r := range releases {
		if r.Draft || r.Prerelease {
			continue
		}
		if !strings.HasPrefix(r.TagName, "v") {
			continue // skip Helm chart tags such as xcloak-1.0.0
		}
		ver := strings.TrimPrefix(r.TagName, "v")
		if !found || isNewerSemver(ver, bestVer) {
			found = true
			bestVer = ver
			if r.HTMLURL != "" {
				bestURL = r.HTMLURL
			}
			bestName = r.Name
			if len(r.Body) > 600 {
				bestBody = r.Body[:600] + "…"
			} else {
				bestBody = r.Body
			}
		}
	}

	now := time.Now().UTC()
	stteReleaseCache.checkedAt = now
	stteReleaseCache.latestVersion = bestVer
	stteReleaseCache.releaseURL = bestURL
	stteReleaseCache.releaseName = bestName
	stteReleaseCache.releaseNotes = bestBody
	stteReleaseCache.status = "ok"
	return bestVer, bestURL, bestName, bestBody, "ok", &now
}

func stteID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()+int64(cryptoRandIntn(9999)))
}

func stteNullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func stteAudit(tid int, action, section, actor, details string) {
	db := database.DB
	if db == nil {
		return
	}
	db.Exec(`INSERT INTO stte_audit (tenant_id,action,section,actor,details) VALUES ($1,$2,$3,$4,$5)`, // #nosec G104 -- error is intentionally ignored at this call site
		tid, action, section, actor, details)
}

// ── table init ────────────────────────────────────────────────────────────────

func InitSTTETables() {
	db := database.DB
	if db == nil {
		return
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS stte_org (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL UNIQUE,
			org_name TEXT NOT NULL DEFAULT 'My Organization',
			display_name TEXT,
			logo_url TEXT,
			domain TEXT,
			timezone TEXT DEFAULT 'UTC',
			locale TEXT DEFAULT 'en-US',
			date_format TEXT DEFAULT 'YYYY-MM-DD',
			contact_email TEXT,
			support_email TEXT,
			max_agents INTEGER DEFAULT 1000,
			data_retention_days INTEGER DEFAULT 365,
			require_mfa BOOLEAN DEFAULT FALSE,
			maintenance_mode BOOLEAN DEFAULT FALSE,
			custom_css TEXT,
			updated_by TEXT,
			updated_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS stte_ai_config (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			provider TEXT NOT NULL,
			model TEXT NOT NULL,
			api_key_masked TEXT,
			endpoint TEXT,
			enabled BOOLEAN DEFAULT FALSE,
			is_default BOOLEAN DEFAULT FALSE,
			max_tokens INTEGER DEFAULT 4096,
			temperature REAL DEFAULT 0.3,
			use_for TEXT DEFAULT '[]',
			rate_limit_rpm INTEGER DEFAULT 100,
			monthly_budget_usd REAL DEFAULT 0,
			updated_by TEXT,
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(tenant_id, provider))`,

		`ALTER TABLE stte_ai_config ADD COLUMN IF NOT EXISTS api_key_secret TEXT`,
		`CREATE TABLE IF NOT EXISTS stte_ai_guardrails (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL UNIQUE,
			require_approval_for_actions BOOLEAN DEFAULT TRUE,
			rbac_enabled BOOLEAN DEFAULT TRUE,
			data_masking_enabled BOOLEAN DEFAULT TRUE,
			hallucination_warnings BOOLEAN DEFAULT TRUE,
			audit_all_queries BOOLEAN DEFAULT TRUE,
			max_context_length INTEGER DEFAULT 8192,
			monthly_budget_usd REAL DEFAULT 0,
			max_tokens_per_request INTEGER DEFAULT 2048,
			allowed_roles TEXT DEFAULT '["admin","analyst","manager"]',
			blocked_topics TEXT DEFAULT '[]',
			pii_masking_fields TEXT DEFAULT '["ssn","credit_card","password"]',
			updated_by TEXT,
			updated_at TIMESTAMP DEFAULT NOW())`,

		`ALTER TABLE stte_ai_guardrails ADD COLUMN IF NOT EXISTS monthly_budget_usd REAL DEFAULT 0`,
		`ALTER TABLE stte_ai_guardrails ADD COLUMN IF NOT EXISTS max_tokens_per_request INTEGER DEFAULT 2048`,

		`CREATE TABLE IF NOT EXISTS stte_backups (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			backup_id TEXT NOT NULL UNIQUE,
			backup_type TEXT NOT NULL DEFAULT 'full',
			status TEXT NOT NULL DEFAULT 'completed',
			size_bytes BIGINT DEFAULT 0,
			duration_secs INTEGER DEFAULT 0,
			storage_path TEXT,
			encryption TEXT DEFAULT 'AES-256',
			tables_included TEXT DEFAULT '[]',
			triggered_by TEXT NOT NULL DEFAULT 'system',
			error_message TEXT,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS stte_backup_config (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL UNIQUE,
			enabled BOOLEAN DEFAULT TRUE,
			schedule_type TEXT DEFAULT 'daily',
			schedule_time TEXT DEFAULT '02:00',
			retention_days INTEGER DEFAULT 30,
			backup_type TEXT DEFAULT 'full',
			encrypt BOOLEAN DEFAULT TRUE,
			storage TEXT DEFAULT 'local',
			s3_bucket TEXT,
			storage_region TEXT DEFAULT 'us-east-1',
			storage_endpoint TEXT,
			storage_prefix TEXT DEFAULT 'xcloak-backups',
			storage_access_key TEXT,
			storage_secret_enc TEXT,
			storage_secret_masked TEXT,
			storage_sas_enc TEXT,
			storage_sas_masked TEXT,
			last_run_at TIMESTAMP,
			next_run_at TIMESTAMP,
			updated_by TEXT,
			updated_at TIMESTAMP DEFAULT NOW())`,

		`ALTER TABLE stte_backup_config ADD COLUMN IF NOT EXISTS storage_region TEXT DEFAULT 'us-east-1'`,
		`ALTER TABLE stte_backup_config ADD COLUMN IF NOT EXISTS storage_endpoint TEXT`,
		`ALTER TABLE stte_backup_config ADD COLUMN IF NOT EXISTS storage_prefix TEXT DEFAULT 'xcloak-backups'`,
		`ALTER TABLE stte_backup_config ADD COLUMN IF NOT EXISTS storage_access_key TEXT`,
		`ALTER TABLE stte_backup_config ADD COLUMN IF NOT EXISTS storage_secret_enc TEXT`,
		`ALTER TABLE stte_backup_config ADD COLUMN IF NOT EXISTS storage_secret_masked TEXT`,
		`ALTER TABLE stte_backup_config ADD COLUMN IF NOT EXISTS storage_sas_enc TEXT`,
		`ALTER TABLE stte_backup_config ADD COLUMN IF NOT EXISTS storage_sas_masked TEXT`,

		`CREATE TABLE IF NOT EXISTS stte_updates (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			version TEXT NOT NULL,
			release_type TEXT DEFAULT 'patch',
			title TEXT NOT NULL,
			description TEXT,
			release_notes TEXT,
			status TEXT DEFAULT 'available',
			applied_by TEXT,
			applied_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS stte_license (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL UNIQUE,
			license_key TEXT,
			tier TEXT NOT NULL DEFAULT 'community',
			seats_total INTEGER DEFAULT 5,
			seats_used INTEGER DEFAULT 0,
			agents_total INTEGER DEFAULT 25,
			agents_used INTEGER DEFAULT 0,
			features TEXT DEFAULT '[]',
			valid_from DATE,
			valid_until DATE,
			issued_to TEXT,
			issued_by TEXT DEFAULT 'XCloak Security',
			support_tier TEXT DEFAULT 'community',
			is_trial BOOLEAN DEFAULT FALSE,
			trial_expires_at TIMESTAMP,
			activated_at TIMESTAMP,
			updated_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS stte_agents_config (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL UNIQUE,
			offline_threshold_mins INTEGER DEFAULT 15,
			auto_deregister_days INTEGER DEFAULT 90,
			heartbeat_interval_secs INTEGER DEFAULT 60,
			max_log_batch INTEGER DEFAULT 1000,
			enable_fim BOOLEAN DEFAULT TRUE,
			enable_process_monitoring BOOLEAN DEFAULT TRUE,
			enable_network_monitoring BOOLEAN DEFAULT TRUE,
			enrollment_token_ttl_hours INTEGER DEFAULT 48,
			require_signed_binaries BOOLEAN DEFAULT FALSE,
			updated_by TEXT,
			updated_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS stte_audit (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			action TEXT NOT NULL,
			section TEXT NOT NULL DEFAULT 'general',
			actor TEXT NOT NULL,
			details TEXT,
			ip_address TEXT,
			created_at TIMESTAMP DEFAULT NOW())`,
	}
	for _, s := range stmts {
		db.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
}

// ── Org Settings ──────────────────────────────────────────────────────────────

func GetSTTEOrg(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	policy, err := repositories.GetSecurityPolicy(tid)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to read organization security policy"})
		return
	}

	row := db.QueryRow(`SELECT org_name,display_name,logo_url,domain,timezone,locale,date_format,
		contact_email,support_email,max_agents,data_retention_days,maintenance_mode,updated_at
		FROM stte_org WHERE tenant_id=$1`, tidStr)

	var name, tz, locale, fmt2 string
	var disp, logo, domain, contact, support, updatedAt *string
	var maxAgents, retDays int
	var maint bool

	planMaxAgents := services.MaxAgentsLimit(tid)
	planMaxRetention := services.MaxRetentionDays(tid)
	defaultAgents := planMaxAgents
	if defaultAgents <= 0 {
		defaultAgents = 1000
	}
	defaultRetention := 365
	if planMaxRetention > 0 && defaultRetention > planMaxRetention {
		defaultRetention = planMaxRetention
	}

	if err := row.Scan(&name, &disp, &logo, &domain, &tz, &locale, &fmt2,
		&contact, &support, &maxAgents, &retDays, &maint, &updatedAt); err != nil {
		// return defaults aligned to active license tier
		c.JSON(http.StatusOK, gin.H{
			"org_name": "XCloak Security", "display_name": "XCloak Security Suite",
			"timezone": "UTC", "locale": "en-US", "date_format": "YYYY-MM-DD",
			"max_agents": defaultAgents, "plan_max_agents": planMaxAgents,
			"data_retention_days": defaultRetention, "plan_max_retention_days": planMaxRetention,
			"require_mfa": policy.MFARequired, "maintenance_mode": false,
		})
		return
	}
	if planMaxAgents > 0 && maxAgents > planMaxAgents {
		maxAgents = planMaxAgents
	}
	if planMaxRetention > 0 && retDays > planMaxRetention {
		retDays = planMaxRetention
	}
	c.JSON(http.StatusOK, gin.H{
		"org_name": name, "display_name": disp, "logo_url": logo, "domain": domain,
		"timezone": tz, "locale": locale, "date_format": fmt2,
		"contact_email": contact, "support_email": support,
		"max_agents": maxAgents, "plan_max_agents": planMaxAgents,
		"data_retention_days": retDays, "plan_max_retention_days": planMaxRetention,
		"require_mfa": policy.MFARequired, "maintenance_mode": maint, "updated_at": updatedAt,
	})
}

func PatchSTTEOrg(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body map[string]interface{}
	if err := c.BindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}

	// upsert
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO stte_org (tenant_id,org_name,updated_by) VALUES ($1,'My Organization',$2)
		ON CONFLICT (tenant_id) DO NOTHING`, tidStr, actor)

	setClauses := []string{}
	args := []interface{}{}
	i := 1
	stringFields := []string{"org_name", "display_name", "logo_url", "domain", "timezone", "locale",
		"date_format", "contact_email", "support_email", "custom_css"}
	intFields := []string{"max_agents", "data_retention_days"}
	// Keep the legacy require_mfa response field for older readers. Only
	// Security Policy can update it, so stale general settings cannot change MFA.
	boolFields := []string{"maintenance_mode"}

	for _, f := range stringFields {
		if v, ok := body[f]; ok {
			setClauses = append(setClauses, fmt.Sprintf("%s=$%d", f, i))
			args = append(args, v)
			i++
		}
	}
	for _, f := range intFields {
		if v, ok := body[f]; ok {
			if f == "max_agents" {
				if num, okNum := v.(float64); okNum {
					if int(num) < 1 {
						c.JSON(http.StatusBadRequest, gin.H{"error": "max_agents must be at least 1"})
						return
					}
					planMax := services.MaxAgentsLimit(tid)
					if planMax > 0 && int(num) > planMax {
						c.JSON(http.StatusPaymentRequired, gin.H{
							"error":   fmt.Sprintf("Your active plan allows up to %d agents. Upgrade your license in Settings → System → Licensing.", planMax),
							"code":    "agent_limit_exceeded",
							"upgrade": "/settings?tab=licensing",
						})
						return
					}
				}
			}
			if f == "data_retention_days" {
				if num, okNum := v.(float64); okNum {
					maxDays := services.MaxRetentionDays(tid)
					if int(num) > maxDays {
						c.JSON(http.StatusPaymentRequired, gin.H{
							"error":   "retention_limit_exceeded",
							"message": fmt.Sprintf("Your plan allows up to %d days of log retention.", maxDays),
						})
						return
					}
				}
			}
			setClauses = append(setClauses, fmt.Sprintf("%s=$%d", f, i))
			args = append(args, v)
			i++
		}
	}
	for _, f := range boolFields {
		if v, ok := body[f]; ok {
			setClauses = append(setClauses, fmt.Sprintf("%s=$%d", f, i))
			args = append(args, v)
			i++
		}
	}
	if len(setClauses) > 0 {
		setClauses = append(setClauses, fmt.Sprintf("updated_by=$%d", i), fmt.Sprintf("updated_at=NOW()"))
		args = append(args, actor)
		args = append(args, tidStr)
		db.Exec(fmt.Sprintf("UPDATE stte_org SET %s WHERE tenant_id=$%d", // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
			strings.Join(setClauses, ","), i+1), args...) // #nosec G104 -- error is intentionally ignored at this call site
	}
	stteAudit(tid, "org_updated", "general", actor, "Organization settings updated")
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// ── AI Config ─────────────────────────────────────────────────────────────────

func GetSTTEAIConfig(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	providers := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT provider,model,api_key_masked,endpoint,enabled,is_default,
		max_tokens,temperature,use_for,rate_limit_rpm,monthly_budget_usd,updated_at
		FROM stte_ai_config WHERE tenant_id=$1 ORDER BY is_default DESC, provider`, tidStr)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var prov, model string
			var key, ep, useFor, ua *string
			var enabled, isDefault bool
			var maxTok, rpmLimit int
			var temp, budget float64
			if err := rows.Scan(&prov, &model, &key, &ep, &enabled, &isDefault,
				&maxTok, &temp, &useFor, &rpmLimit, &budget, &ua); err == nil {
				providers = append(providers, map[string]interface{}{
					"provider": prov, "model": model, "api_key_masked": key, "endpoint": ep,
					"enabled": enabled, "is_default": isDefault, "max_tokens": maxTok,
					"temperature": temp, "use_for": useFor, "rate_limit_rpm": rpmLimit,
					"monthly_budget_usd": budget, "updated_at": ua,
				})
			}
		}
	}

	// guardrails
	var guardrails map[string]interface{}
	gr := db.QueryRow(`SELECT require_approval_for_actions,rbac_enabled,data_masking_enabled,
		hallucination_warnings,audit_all_queries,max_context_length,
		COALESCE(monthly_budget_usd,0),COALESCE(max_tokens_per_request,2048),
		allowed_roles,pii_masking_fields
		FROM stte_ai_guardrails WHERE tenant_id=$1`, tidStr)
	var reqApproval, rbacEn, masking, hallWarn, auditQ bool
	var maxCtx, maxTokReq int
	var monthlyBudget float64
	var allowedRoles, piiFields *string
	if err := gr.Scan(&reqApproval, &rbacEn, &masking, &hallWarn, &auditQ, &maxCtx, &monthlyBudget, &maxTokReq, &allowedRoles, &piiFields); err == nil {
		rolesOut := []string{"admin", "analyst", "manager"}
		if allowedRoles != nil && strings.TrimSpace(*allowedRoles) != "" {
			var parsed []string
			if err := json.Unmarshal([]byte(*allowedRoles), &parsed); err == nil {
				rolesOut = parsed
			} else {
				parts := strings.Split(*allowedRoles, ",")
				clean := make([]string, 0, len(parts))
				for _, p := range parts {
					if s := strings.TrimSpace(p); s != "" {
						clean = append(clean, s)
					}
				}
				if len(clean) > 0 {
					rolesOut = clean
				}
			}
		}
		guardrails = map[string]interface{}{
			"require_approval_for_actions": reqApproval, "rbac_enabled": rbacEn,
			"data_masking_enabled": masking, "hallucination_warnings": hallWarn,
			"audit_all_queries": auditQ, "max_context_length": maxCtx,
			"monthly_budget_usd": monthlyBudget, "max_tokens_per_request": maxTokReq,
			"allowed_roles": rolesOut, "pii_masking_fields": piiFields,
		}
	} else {
		guardrails = map[string]interface{}{
			"require_approval_for_actions": true, "rbac_enabled": true,
			"data_masking_enabled": true, "hallucination_warnings": true,
			"audit_all_queries": true, "max_context_length": 8192,
			"monthly_budget_usd": 0, "max_tokens_per_request": 2048,
			"allowed_roles": []string{"admin", "analyst", "manager"},
		}
	}

	c.JSON(http.StatusOK, gin.H{"providers": providers, "guardrails": guardrails})
}

func PatchSTTEAIConfig(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body struct {
		Provider  string   `json:"provider"`
		Model     string   `json:"model"`
		APIKey    string   `json:"api_key"`
		Endpoint  string   `json:"endpoint"`
		Enabled   *bool    `json:"enabled"`
		IsDefault *bool    `json:"is_default"`
		MaxTokens int      `json:"max_tokens"`
		Temp      float64  `json:"temperature"`
		RPMLimit  int      `json:"rate_limit_rpm"`
		Budget    *float64 `json:"monthly_budget_usd"`
		// guardrails
		RequireApproval    *bool    `json:"require_approval_for_actions"`
		RBACEnabled        *bool    `json:"rbac_enabled"`
		DataMasking        *bool    `json:"data_masking_enabled"`
		HallucinationWarn  *bool    `json:"hallucination_warnings"`
		AuditAllQueries    *bool    `json:"audit_all_queries"`
		MaxContextLength   *int     `json:"max_context_length"`
		MaxTokensPerReq    *int     `json:"max_tokens_per_request"`
		AllowedRoles       []string `json:"allowed_roles"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	if body.Provider != "" {
		// Validate custom external LLM endpoints against SSRF (allow local Ollama/local provider endpoints).
		provLower := strings.ToLower(strings.TrimSpace(body.Provider))
		if strings.TrimSpace(body.Endpoint) != "" && provLower != "ollama" && provLower != "local" {
			if err := services.CheckURL(strings.TrimSpace(body.Endpoint)); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid AI endpoint: " + err.Error()})
				return
			}
		}
		masked := ""
		encryptedKey := ""
		if body.APIKey != "" {
			if len(body.APIKey) > 8 {
				masked = body.APIKey[:4] + "****" + body.APIKey[len(body.APIKey)-4:]
			} else {
				masked = "****"
			}
			if enc, err := services.EncryptTOTPSecret(body.APIKey); err == nil {
				encryptedKey = enc
			} else {
				encryptedKey = body.APIKey
			}
		}
		if body.IsDefault != nil && *body.IsDefault {
			db.Exec(`UPDATE stte_ai_config SET is_default=FALSE WHERE tenant_id=$1 AND provider<>$2`, tidStr, body.Provider) // #nosec G104 -- error is intentionally ignored at this call site
		}
		maxTokens := body.MaxTokens
		if maxTokens <= 0 {
			maxTokens = 4096
		}
		temp := body.Temp
		if temp <= 0 {
			temp = 0.3
		}
		rpmLimit := body.RPMLimit
		if rpmLimit <= 0 {
			rpmLimit = 100
		}
		budgetVal := 0.0
		if body.Budget != nil {
			budgetVal = *body.Budget
		}
		db.Exec(`INSERT INTO stte_ai_config (tenant_id,provider,model,api_key_masked,api_key_secret,endpoint,enabled,is_default,max_tokens,temperature,rate_limit_rpm,monthly_budget_usd,updated_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			ON CONFLICT (tenant_id,provider) DO UPDATE SET
				model=CASE WHEN EXCLUDED.model <> '' THEN EXCLUDED.model ELSE stte_ai_config.model END,
				api_key_masked=COALESCE(EXCLUDED.api_key_masked, stte_ai_config.api_key_masked),
				api_key_secret=COALESCE(EXCLUDED.api_key_secret, stte_ai_config.api_key_secret),
				endpoint=COALESCE(EXCLUDED.endpoint, stte_ai_config.endpoint),
				enabled=EXCLUDED.enabled,
				is_default=CASE WHEN $18 THEN EXCLUDED.is_default ELSE stte_ai_config.is_default END,
				max_tokens=CASE WHEN $14 > 0 THEN $14 ELSE stte_ai_config.max_tokens END,
				temperature=CASE WHEN $15 > 0 THEN $15 ELSE stte_ai_config.temperature END,
				rate_limit_rpm=CASE WHEN $16 > 0 THEN $16 ELSE stte_ai_config.rate_limit_rpm END,
				monthly_budget_usd=CASE WHEN $17 > 0 THEN $17 ELSE stte_ai_config.monthly_budget_usd END,
				updated_by=EXCLUDED.updated_by, updated_at=NOW()`,
			tidStr, body.Provider, body.Model, stteNullStr(masked), stteNullStr(encryptedKey), stteNullStr(body.Endpoint),
			body.Enabled != nil && *body.Enabled,
			body.IsDefault != nil && *body.IsDefault,
			maxTokens, temp, rpmLimit, budgetVal, actor,
			body.MaxTokens, body.Temp, body.RPMLimit, budgetVal, body.IsDefault != nil)
	}

	// guardrails update
	if body.RequireApproval != nil || body.RBACEnabled != nil || body.DataMasking != nil ||
		body.HallucinationWarn != nil || body.AuditAllQueries != nil ||
		body.MaxContextLength != nil || body.MaxTokensPerReq != nil ||
		(body.Provider == "" && body.Budget != nil) || len(body.AllowedRoles) > 0 {
		db.Exec(`INSERT INTO stte_ai_guardrails (tenant_id,updated_by) VALUES ($1,$2)
			ON CONFLICT (tenant_id) DO NOTHING`, tidStr, actor)
		if body.RequireApproval != nil {
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`UPDATE stte_ai_guardrails SET require_approval_for_actions=$1,updated_by=$2,updated_at=NOW()
				WHERE tenant_id=$3`, *body.RequireApproval, actor, tidStr)
		}
		if body.RBACEnabled != nil {
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`UPDATE stte_ai_guardrails SET rbac_enabled=$1,updated_by=$2,updated_at=NOW()
				WHERE tenant_id=$3`, *body.RBACEnabled, actor, tidStr)
		}
		if body.DataMasking != nil {
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`UPDATE stte_ai_guardrails SET data_masking_enabled=$1,updated_by=$2,updated_at=NOW()
				WHERE tenant_id=$3`, *body.DataMasking, actor, tidStr)
		}
		if body.HallucinationWarn != nil {
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`UPDATE stte_ai_guardrails SET hallucination_warnings=$1,updated_by=$2,updated_at=NOW()
				WHERE tenant_id=$3`, *body.HallucinationWarn, actor, tidStr)
		}
		if body.AuditAllQueries != nil {
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`UPDATE stte_ai_guardrails SET audit_all_queries=$1,updated_by=$2,updated_at=NOW()
				WHERE tenant_id=$3`, *body.AuditAllQueries, actor, tidStr)
		}
		if body.MaxContextLength != nil && *body.MaxContextLength > 0 {
			db.Exec(`UPDATE stte_ai_guardrails SET max_context_length=$1,updated_by=$2,updated_at=NOW()
				WHERE tenant_id=$3`, *body.MaxContextLength, actor, tidStr)
		}
		if body.Provider == "" && body.Budget != nil && *body.Budget >= 0 {
			db.Exec(`UPDATE stte_ai_guardrails SET monthly_budget_usd=$1,updated_by=$2,updated_at=NOW()
				WHERE tenant_id=$3`, *body.Budget, actor, tidStr)
		}
		if body.MaxTokensPerReq != nil && *body.MaxTokensPerReq > 0 {
			db.Exec(`UPDATE stte_ai_guardrails SET max_tokens_per_request=$1,updated_by=$2,updated_at=NOW()
				WHERE tenant_id=$3`, *body.MaxTokensPerReq, actor, tidStr)
		}
		if len(body.AllowedRoles) > 0 {
			clean := make([]string, 0, len(body.AllowedRoles))
			for _, r := range body.AllowedRoles {
				if s := strings.TrimSpace(r); s != "" {
					clean = append(clean, s)
				}
			}
			if encoded, err := json.Marshal(clean); err == nil {
				db.Exec(`UPDATE stte_ai_guardrails SET allowed_roles=$1,updated_by=$2,updated_at=NOW()
					WHERE tenant_id=$3`, string(encoded), actor, tidStr)
			}
		}
	}

	stteAudit(tid, "ai_config_updated", "ai", actor, fmt.Sprintf("provider:%s", body.Provider))
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// ── Backups ───────────────────────────────────────────────────────────────────

func maskBackupSecret(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if len(raw) <= 8 {
		return "****"
	}
	return raw[:4] + "****" + raw[len(raw)-4:]
}

func loadBackupCloudConfig(tidStr string) (services.BackupCloudConfig, bool) {
	db := database.DB
	cfg := services.BackupCloudConfig{Provider: "local", Region: "us-east-1", Prefix: "xcloak-backups"}
	encrypt := true
	if db == nil {
		return cfg, encrypt
	}
	var storage, bucket, region, endpoint, prefix, accessKey, secretEnc, sasEnc *string
	row := db.QueryRow(`SELECT COALESCE(encrypt, TRUE), COALESCE(storage, 'local'),
		s3_bucket, storage_region, storage_endpoint, storage_prefix,
		storage_access_key, storage_secret_enc, storage_sas_enc
		FROM stte_backup_config WHERE tenant_id=$1`, tidStr)
	if err := row.Scan(&encrypt, &storage, &bucket, &region, &endpoint, &prefix, &accessKey, &secretEnc, &sasEnc); err != nil {
		return cfg, encrypt
	}
	if storage != nil && *storage != "" {
		cfg.Provider = *storage
	}
	if bucket != nil {
		cfg.Bucket = *bucket
	}
	if region != nil && *region != "" {
		cfg.Region = *region
	}
	if endpoint != nil {
		cfg.Endpoint = *endpoint
	}
	if prefix != nil {
		cfg.Prefix = *prefix
	}
	if accessKey != nil {
		cfg.AccessKey = *accessKey
	}
	if secretEnc != nil && *secretEnc != "" {
		if dec, err := services.DecryptTOTPSecret(*secretEnc); err == nil {
			cfg.SecretKey = dec
		} else {
			cfg.SecretKey = *secretEnc
		}
	}
	if sasEnc != nil && *sasEnc != "" {
		if dec, err := services.DecryptTOTPSecret(*sasEnc); err == nil {
			cfg.SASURL = dec
		} else {
			cfg.SASURL = *sasEnc
		}
	}
	return cfg, encrypt
}

func GetSTTEBackups(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	var cfg map[string]interface{}
	cr := db.QueryRow(`SELECT enabled,schedule_type,schedule_time,retention_days,backup_type,
		encrypt,storage,s3_bucket,storage_region,storage_endpoint,storage_prefix,
		storage_access_key,storage_secret_masked,storage_sas_masked,last_run_at,next_run_at
		FROM stte_backup_config WHERE tenant_id=$1`, tidStr)
	var en, enc bool
	var stype, stime, btype, storage string
	var retDays int
	var bucket, region, endpoint, prefix, accessKey, secretMasked, sasMasked, lastRun, nextRun *string
	if err := cr.Scan(&en, &stype, &stime, &retDays, &btype, &enc, &storage,
		&bucket, &region, &endpoint, &prefix, &accessKey, &secretMasked, &sasMasked,
		&lastRun, &nextRun); err == nil {
		cfg = map[string]interface{}{
			"enabled": en, "schedule_type": stype, "schedule_time": stime,
			"retention_days": retDays, "backup_type": btype, "encrypt": enc,
			"storage": storage, "s3_bucket": bucket, "storage_region": region,
			"storage_endpoint": endpoint, "storage_prefix": prefix,
			"storage_access_key":    accessKey,
			"storage_secret_masked": secretMasked,
			"storage_sas_masked":    sasMasked,
			"last_run_at":           lastRun, "next_run_at": nextRun,
		}
	} else {
		cfg = map[string]interface{}{
			"enabled": true, "schedule_type": "daily", "schedule_time": "02:00",
			"retention_days": 30, "backup_type": "full", "encrypt": true, "storage": "local",
			"storage_region": "us-east-1", "storage_prefix": "xcloak-backups",
		}
	}

	jobs := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT backup_id,backup_type,status,size_bytes,duration_secs,
		storage_path,triggered_by,error_message,created_at FROM stte_backups WHERE tenant_id=$1
		ORDER BY created_at DESC LIMIT 20`, tidStr)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, btype2, status, by string
			var size int64
			var dur int
			var storagePath, errMsg, ca *string
			if err := rows.Scan(&id, &btype2, &status, &size, &dur, &storagePath, &by, &errMsg, &ca); err == nil {
				localAvailable := false
				if storagePath != nil && *storagePath != "" && !strings.Contains(*storagePath, "://") {
					if _, err := os.Stat(*storagePath); err == nil {
						localAvailable = true
					}
				}
				jobs = append(jobs, map[string]interface{}{
					"backup_id": id, "backup_type": btype2, "status": status,
					"size_bytes": size, "size_human": formatBytes(size),
					"duration_secs": dur, "storage_path": storagePath,
					"local_downloadable": localAvailable,
					"triggered_by":       by, "error_message": errMsg, "created_at": ca,
				})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"config": cfg, "jobs": jobs})
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func runPostgresDump(ctx context.Context, outPath string) error {
	dbHost := strings.TrimSpace(os.Getenv("DB_HOST"))
	if dbHost == "" {
		dbHost = "127.0.0.1"
	}
	dbPort := strings.TrimSpace(os.Getenv("DB_PORT"))
	if dbPort == "" {
		dbPort = "5432"
	}
	dbUser := strings.TrimSpace(os.Getenv("DB_USER"))
	dbName := strings.TrimSpace(os.Getenv("DB_NAME"))
	dbPass := os.Getenv("DB_PASSWORD")
	if dbUser == "" || dbName == "" {
		return fmt.Errorf("DB_USER/DB_NAME not configured in backend environment")
	}

	f, err := os.Create(outPath) // #nosec G703 G304 -- outPath is a server-generated backup path under BACKUP_DIR
	if err != nil {
		return fmt.Errorf("could not create dump file: %w", err)
	}
	defer f.Close()

	var stderr bytes.Buffer
	if pgDumpBin, lookErr := exec.LookPath("pg_dump"); lookErr == nil {
		cmd := exec.CommandContext(ctx, pgDumpBin, "--format=custom", "--compress=6", "-h", dbHost, "-p", dbPort, "-U", dbUser, "-d", dbName) // #nosec G702 G204 -- pg_dump binary comes from LookPath; args are server DB settings
		cmd.Env = append(os.Environ(), "PGPASSWORD="+dbPass)
		cmd.Stdout = f
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("pg_dump failed: %v: %s", err, strings.TrimSpace(stderr.String()))
		}
		return nil
	}

	// Dev fallback when running backend directly on host without pg_dump installed
	container := os.Getenv("POSTGRES_CONTAINER")
	if container == "" {
		container = "xcloak-postgres"
	}
	cmd := exec.CommandContext(ctx, "docker", "exec", container, "pg_dump", "--format=custom", "-U", dbUser, "-d", dbName) // #nosec G702 G204 -- docker/pg_dump args are server configuration, not request input
	cmd.Stdout = f
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pg_dump failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// PostSTTEBackupTrigger runs pg_dump (over TCP using postgresql-client), optionally encrypts
// with AES-256-GCM, saves locally, and uploads to AWS S3 / GCS / Azure Blob when configured.
func PostSTTEBackupTrigger(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	id := stteID("STTE-BKP")
	start := time.Now()
	cloudCfg, encrypt := loadBackupCloudConfig(tidStr)

	backupDir := strings.TrimSpace(os.Getenv("BACKUP_DIR"))
	if backupDir == "" {
		backupDir = "backups"
	}
	if err := os.MkdirAll(backupDir, 0750); err != nil { // #nosec G703 -- backupDir is BACKUP_DIR or the local backups default
		msg := "backup failed: could not create backups directory: " + err.Error()
		// #nosec G104 -- error is intentionally ignored at this call site
		db.Exec(`INSERT INTO stte_backups (tenant_id,backup_id,backup_type,status,triggered_by,error_message)
			VALUES ($1,$2,'full','failed',$3,$4)`, tidStr, id, actor, msg)
		c.JSON(http.StatusInternalServerError, gin.H{"error": msg})
		return
	}

	rawPath := filepath.Join(backupDir, id+".dump")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	if err := runPostgresDump(ctx, rawPath); err != nil {
		os.Remove(rawPath) // #nosec G703 G104 -- rawPath is backupDir + server-generated id
		dur := int(time.Since(start).Seconds())
		msg := err.Error()
		// #nosec G104 -- error is intentionally ignored at this call site
		db.Exec(`INSERT INTO stte_backups (tenant_id,backup_id,backup_type,status,duration_secs,triggered_by,error_message)
			VALUES ($1,$2,'full','failed',$3,$4,$5)`, tidStr, id, dur, actor, msg)
		stteAudit(tid, "backup_failed", "system", actor, msg)
		c.JSON(http.StatusInternalServerError, gin.H{"error": msg})
		return
	}

	finalPath := rawPath
	finalName := id + ".dump"
	encryptionLabel := "none"

	if encrypt {
		plain, readErr := os.ReadFile(rawPath) // #nosec G703 G304 -- rawPath is backupDir + server-generated id
		if readErr != nil {
			os.Remove(rawPath) // #nosec G703 G104 -- rawPath is backupDir + server-generated id
			msg := "backup encryption read failed: " + readErr.Error()
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`INSERT INTO stte_backups (tenant_id,backup_id,backup_type,status,triggered_by,error_message)
				VALUES ($1,$2,'full','failed',$3,$4)`, tidStr, id, actor, msg)
			c.JSON(http.StatusInternalServerError, gin.H{"error": msg})
			return
		}
		encBytes, encErr := services.EncryptBackupBytes(plain)
		if encErr != nil {
			os.Remove(rawPath) // #nosec G703 G104 -- rawPath is backupDir + server-generated id
			msg := "backup encryption failed: " + encErr.Error()
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`INSERT INTO stte_backups (tenant_id,backup_id,backup_type,status,triggered_by,error_message)
				VALUES ($1,$2,'full','failed',$3,$4)`, tidStr, id, actor, msg)
			c.JSON(http.StatusInternalServerError, gin.H{"error": msg})
			return
		}
		finalName = id + ".dump.enc"
		finalPath = filepath.Join(backupDir, finalName)
		if writeErr := os.WriteFile(finalPath, encBytes, 0600); writeErr != nil { // #nosec G703 -- finalPath is backupDir + server-generated id
			// #nosec G104 G703 -- finalPath is backupDir + server-generated id
			msg := "backup write failed: " + writeErr.Error()
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`INSERT INTO stte_backups (tenant_id,backup_id,backup_type,status,triggered_by,error_message)
				VALUES ($1,$2,'full','failed',$3,$4)`, tidStr, id, actor, msg)
			c.JSON(http.StatusInternalServerError, gin.H{"error": msg})
			return
		}
		os.Remove(rawPath) // #nosec G703 G104 -- rawPath is backupDir + server-generated id
		encryptionLabel = "AES-256-GCM"
	}

	storageRecorded := finalPath
	if cloudCfg.Provider != "" && cloudCfg.Provider != "local" {
		payload, readErr := os.ReadFile(finalPath) // #nosec G703 G304 -- finalPath is backupDir + server-generated id
		if readErr != nil {
			msg := "could not read backup archive for upload: " + readErr.Error()
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`INSERT INTO stte_backups (tenant_id,backup_id,backup_type,status,triggered_by,error_message)
				VALUES ($1,$2,'full','failed',$3,$4)`, tidStr, id, actor, msg)
			c.JSON(http.StatusInternalServerError, gin.H{"error": msg})
			return
		}
		remoteURI, upErr := services.UploadBackupToCloud(ctx, cloudCfg, finalName, payload)
		if upErr != nil {
			dur := int(time.Since(start).Seconds())
			msg := upErr.Error()
			// #nosec G104 -- error is intentionally ignored at this call site
			db.Exec(`INSERT INTO stte_backups (tenant_id,backup_id,backup_type,status,duration_secs,storage_path,triggered_by,error_message)
				VALUES ($1,$2,'full','failed',$3,$4,$5,$6)`, tidStr, id, dur, finalPath, actor, msg)
			stteAudit(tid, "backup_upload_failed", "system", actor, msg)
			c.JSON(http.StatusBadGateway, gin.H{"error": msg})
			return
		}
		storageRecorded = remoteURI
	}

	var size int64
	if info, statErr := os.Stat(finalPath); statErr == nil { // #nosec G703 -- finalPath is backupDir + server-generated id
		size = info.Size()
	}
	dur := int(time.Since(start).Seconds())

	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO stte_backups (tenant_id,backup_id,backup_type,status,size_bytes,duration_secs,storage_path,encryption,triggered_by)
		VALUES ($1,$2,'full','completed',$3,$4,$5,$6,$7)`, tidStr, id, size, dur, storageRecorded, encryptionLabel, actor)
	db.Exec(`UPDATE stte_backup_config SET last_run_at=NOW() WHERE tenant_id=$1`, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	stteAudit(tid, "backup_triggered", "system", actor, fmt.Sprintf("backup_id:%s storage:%s size:%d", id, storageRecorded, size))
	c.JSON(http.StatusOK, gin.H{
		"backup_id": id, "status": "completed", "size_bytes": size,
		"duration_secs": dur, "storage_path": storageRecorded, "encryption": encryptionLabel,
	})
}

// PostSTTEBackupTest verifies cloud backup credentials (using submitted fields, falling back to saved encrypted secrets).
func PostSTTEBackupTest(c *gin.Context) {
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	var body struct {
		Storage   string `json:"storage"`
		Bucket    string `json:"s3_bucket"`
		Region    string `json:"storage_region"`
		Endpoint  string `json:"storage_endpoint"`
		Prefix    string `json:"storage_prefix"`
		AccessKey string `json:"storage_access_key"`
		SecretKey string `json:"storage_secret"`
		SASURL    string `json:"storage_sas_url"`
	}
	_ = c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	saved, _ := loadBackupCloudConfig(tidStr)
	cfg := saved
	if body.Storage != "" {
		cfg.Provider = body.Storage
	}
	if body.Bucket != "" {
		cfg.Bucket = body.Bucket
	}
	if body.Region != "" {
		cfg.Region = body.Region
	}
	if body.Endpoint != "" {
		cfg.Endpoint = body.Endpoint
	}
	if body.Prefix != "" {
		cfg.Prefix = body.Prefix
	}
	if body.AccessKey != "" {
		cfg.AccessKey = body.AccessKey
	}
	if strings.TrimSpace(body.SecretKey) != "" {
		cfg.SecretKey = strings.TrimSpace(body.SecretKey)
	}
	if strings.TrimSpace(body.SASURL) != "" {
		cfg.SASURL = strings.TrimSpace(body.SASURL)
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	if err := services.TestBackupCloudConnection(ctx, cfg); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "message": fmt.Sprintf("Connected successfully to %s storage target.", strings.ToUpper(cfg.Provider))})
}

// GetSTTEBackupDownload streams a local backup archive to platform admins.
func GetSTTEBackupDownload(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	backupID := strings.TrimSpace(c.Param("id"))
	if backupID == "" || strings.ContainsAny(backupID, `/\..`) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid backup id"})
		return
	}

	var storagePath string
	if err := db.QueryRow(`SELECT COALESCE(storage_path, '') FROM stte_backups WHERE tenant_id=$1 AND backup_id=$2`, tidStr, backupID).Scan(&storagePath); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "backup not found"})
		return
	}
	if storagePath == "" || strings.Contains(storagePath, "://") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "this backup is stored remotely (" + storagePath + ") — download directly from your cloud bucket"})
		return
	}
	if _, err := os.Stat(storagePath); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "local backup file is no longer on disk"})
		return
	}
	c.FileAttachment(storagePath, filepath.Base(storagePath))
}

func PatchSTTEBackupConfig(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body map[string]interface{}
	c.BindJSON(&body)                                                                                                                 // #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO stte_backup_config (tenant_id,updated_by) VALUES ($1,$2) ON CONFLICT (tenant_id) DO NOTHING`, tidStr, actor) // #nosec G104 -- error is intentionally ignored at this call site

	if v, ok := body["enabled"]; ok {
		db.Exec(`UPDATE stte_backup_config SET enabled=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, v, actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["schedule_type"]; ok {
		db.Exec(`UPDATE stte_backup_config SET schedule_type=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, v, actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["schedule_time"]; ok {
		db.Exec(`UPDATE stte_backup_config SET schedule_time=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, v, actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["retention_days"]; ok {
		db.Exec(`UPDATE stte_backup_config SET retention_days=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, v, actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["encrypt"]; ok {
		db.Exec(`UPDATE stte_backup_config SET encrypt=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, v, actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["storage"].(string); ok && v != "" {
		db.Exec(`UPDATE stte_backup_config SET storage=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, v, actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["s3_bucket"].(string); ok {
		db.Exec(`UPDATE stte_backup_config SET s3_bucket=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, stteNullStr(strings.TrimSpace(v)), actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["storage_region"].(string); ok {
		db.Exec(`UPDATE stte_backup_config SET storage_region=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, stteNullStr(strings.TrimSpace(v)), actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["storage_endpoint"].(string); ok {
		db.Exec(`UPDATE stte_backup_config SET storage_endpoint=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, stteNullStr(strings.TrimSpace(v)), actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["storage_prefix"].(string); ok {
		db.Exec(`UPDATE stte_backup_config SET storage_prefix=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, stteNullStr(strings.TrimSpace(v)), actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["storage_access_key"].(string); ok {
		db.Exec(`UPDATE stte_backup_config SET storage_access_key=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3`, stteNullStr(strings.TrimSpace(v)), actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	}
	if v, ok := body["storage_secret"].(string); ok && strings.TrimSpace(v) != "" {
		raw := strings.TrimSpace(v)
		enc, err := services.EncryptTOTPSecret(raw)
		if err != nil {
			enc = raw
		}
		db.Exec(`UPDATE stte_backup_config SET storage_secret_enc=$1,storage_secret_masked=$2,updated_by=$3,updated_at=NOW() WHERE tenant_id=$4`, // #nosec G104 -- error is intentionally ignored at this call site
			enc, maskBackupSecret(raw), actor, tidStr)
	}
	if v, ok := body["storage_sas_url"].(string); ok && strings.TrimSpace(v) != "" {
		raw := strings.TrimSpace(v)
		enc, err := services.EncryptTOTPSecret(raw)
		if err != nil {
			enc = raw
		}
		db.Exec(`UPDATE stte_backup_config SET storage_sas_enc=$1,storage_sas_masked=$2,updated_by=$3,updated_at=NOW() WHERE tenant_id=$4`, // #nosec G104 -- error is intentionally ignored at this call site
			enc, maskBackupSecret(raw), actor, tidStr)
	}
	stteAudit(tid, "backup_config_updated", "system", actor, "Backup configuration updated")
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// ── Updates ───────────────────────────────────────────────────────────────────

func GetSTTEUpdates(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	current := runningAppVersion()

	// Ensure the running release version is recorded once in history.
	if db != nil {
		var exists int
		if db.QueryRow(`SELECT COUNT(*) FROM stte_updates WHERE tenant_id=$1 AND version=$2`, tidStr, current).Scan(&exists) == nil && exists == 0 {
			// #nosec G104 -- error is intentionally ignored at this call site
			_, _ = db.Exec(`INSERT INTO stte_updates (tenant_id, version, release_type, title, description, status, applied_by, applied_at)
				VALUES ($1, $2, 'stable', $3, 'Active self-hosted deployment release', 'completed', 'system', NOW())`,
				tidStr, current, "XCloak Security Suite v"+current)
		}
	}

	history := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT version,release_type,title,description,status,applied_by,applied_at,created_at
		FROM stte_updates WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 20`, tidStr)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var ver, rtype, title, status string
			var desc, appliedBy, appliedAt, ca *string
			if err := rows.Scan(&ver, &rtype, &title, &desc, &status, &appliedBy, &appliedAt, &ca); err == nil {
				history = append(history, map[string]interface{}{
					"version": ver, "release_type": rtype, "title": title, "description": desc,
					"status": status, "applied_by": appliedBy, "applied_at": appliedAt, "created_at": ca,
				})
			}
		}
	}

	latest, relURL, relName, relNotes, status, checkedAt := fetchLatestAppRelease(false)
	updateAvail := status == "ok" && isNewerSemver(latest, current)
	resp := gin.H{
		"current_version":     current,
		"latest_version":      latest,
		"update_available":    updateAvail,
		"release_url":         relURL,
		"release_name":        relName,
		"release_notes":       relNotes,
		"check_status":        status,
		"upgrade_command":     "sudo xcloak-setup upgrade",
		"auto_update_command": "sudo xcloak-setup auto-update enable",
		"channel":             "stable",
		"history":             history,
	}
	if checkedAt != nil {
		resp["last_checked"] = checkedAt.Format(time.RFC3339)
	}
	c.JSON(http.StatusOK, resp)
}

func PostSTTECheckUpdates(c *gin.Context) {
	current := runningAppVersion()
	latest, relURL, relName, relNotes, status, checkedAt := fetchLatestAppRelease(true)
	updateAvail := status == "ok" && isNewerSemver(latest, current)

	msg := fmt.Sprintf("You are up to date on v%s.", current)
	if status == "disabled" {
		msg = "Online update checks are disabled (XCLOAK_DISABLE_UPDATE_CHECK=true)."
	} else if status == "offline" {
		msg = "Could not reach GitHub Releases (air-gapped or offline network). You can still upgrade from a downloaded release bundle."
	} else if updateAvail {
		msg = fmt.Sprintf("Update available: v%s → v%s. Run 'sudo xcloak-setup upgrade' on your host.", current, latest)
	}

	resp := gin.H{
		"update_available":    updateAvail,
		"current_version":     current,
		"latest_version":      latest,
		"release_url":         relURL,
		"release_name":        relName,
		"release_notes":       relNotes,
		"check_status":        status,
		"upgrade_command":     "sudo xcloak-setup upgrade",
		"auto_update_command": "sudo xcloak-setup auto-update enable",
		"message":             msg,
	}
	if checkedAt != nil {
		resp["last_checked"] = checkedAt.Format(time.RFC3339)
	}
	c.JSON(http.StatusOK, resp)
}

// ── License ───────────────────────────────────────────────────────────────────

func GetSTTELicense(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	row := db.QueryRow(`SELECT license_key,tier,seats_total,seats_used,agents_total,agents_used,
		features,valid_from,valid_until,issued_to,support_tier,is_trial,activated_at
		FROM stte_license WHERE tenant_id=$1`, tidStr)

	var tier, support string
	var seatsTotal, seatsUsed, agentsTotal, agentsUsed int
	var isTrial bool
	var key, features, validFrom, validUntil, issuedTo, activatedAt *string

	usage := services.GetTenantUsage(tid)
	liveSeatsUsed := usage.UserCount
	liveAgentsUsed := usage.AgentCount
	snap := services.GetActiveLicenseSnapshot()

	if err := row.Scan(&key, &tier, &seatsTotal, &seatsUsed, &agentsTotal, &agentsUsed,
		&features, &validFrom, &validUntil, &issuedTo, &support, &isTrial, &activatedAt); err != nil {
		defaultSeats := 3
		defaultAgents := 10
		defaultFeatures := services.FeaturesForTier(snap.Tier)
		if !snap.Enforcement {
			defaultSeats = -1
			defaultAgents = -1
			defaultFeatures = services.FeaturesForTier("enterprise")
		}
		c.JSON(http.StatusOK, gin.H{
			"tier": snap.Tier, "seats_total": defaultSeats, "seats_used": liveSeatsUsed,
			"agents_total": defaultAgents, "agents_used": liveAgentsUsed, "is_trial": false,
			"support_tier": snap.Tier, "features": defaultFeatures,
			"enforcement": snap.Enforcement, "valid": snap.Valid,
			"in_grace_period": snap.InGracePeriod, "grace_days_left": snap.GraceDaysLeft,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"license_key": key, "tier": tier,
		"seats_total": seatsTotal, "seats_used": liveSeatsUsed,
		"agents_total": agentsTotal, "agents_used": liveAgentsUsed,
		"features": features, "valid_from": validFrom, "valid_until": validUntil,
		"issued_to": issuedTo, "support_tier": support,
		"is_trial": isTrial, "activated_at": activatedAt,
		"enforcement": snap.Enforcement, "valid": snap.Valid,
		"in_grace_period": snap.InGracePeriod, "grace_days_left": snap.GraceDaysLeft,
	})
}

func PostSTTELicenseActivate(c *gin.Context) {
	if services.SaasModeEnabled() {
		if isPlatformAdmin, _ := c.Get("is_platform_admin"); isPlatformAdmin != true {
			c.JSON(http.StatusForbidden, gin.H{"error": "platform admin access required to activate licenses in SaaS mode"})
			return
		}
	}
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body struct {
		LicenseKey string `json:"license_key"`
	}
	if err := c.BindJSON(&body); err != nil || strings.TrimSpace(body.LicenseKey) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "license_key required"})
		return
	}

	claim, err := services.ActivateLocalLicense(body.LicenseKey)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	masked := strings.TrimSpace(body.LicenseKey)
	if len(masked) > 12 {
		masked = masked[:8] + "…****…" + masked[len(masked)-4:]
	}
	featuresJSON, _ := json.Marshal(services.FeaturesForTier(claim.Tier)) // #nosec G104 -- error is intentionally ignored at this call site

	_, err = db.Exec(`INSERT INTO stte_license (tenant_id,license_key,tier,seats_total,seats_used,
		agents_total,agents_used,features,valid_from,valid_until,issued_to,support_tier,activated_at)
		VALUES ($1,$2,$3,$4,0,$5,0,$6,$7,$8,$9,$3,NOW())
		ON CONFLICT (tenant_id) DO UPDATE SET
			license_key=$2,tier=$3,seats_total=$4,agents_total=$5,
			features=$6,valid_from=$7,valid_until=$8,issued_to=$9,support_tier=$3,activated_at=NOW()`,
		tidStr, masked, claim.Tier, claim.UserLimit, claim.AgentLimit, string(featuresJSON),
		claim.IssuedAt, claim.ExpiresAt, claim.CustomerName)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist license: " + err.Error()})
		return
	}
	stteAudit(tid, "license_activated", "system", actor, fmt.Sprintf("key:%s tier:%s", masked, claim.Tier))
	c.JSON(http.StatusOK, gin.H{
		"status": "activated", "tier": claim.Tier,
		"seats_total": claim.UserLimit, "agents_total": claim.AgentLimit,
		"valid_until": claim.ExpiresAt.Format("2006-01-02"),
		"features":    services.FeaturesForTier(claim.Tier),
	})
}

// ── Agent Config ──────────────────────────────────────────────────────────────

func GetSTTEAgentsConfig(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	row := db.QueryRow(`SELECT offline_threshold_mins,auto_deregister_days,heartbeat_interval_secs,
		max_log_batch,enable_fim,enable_process_monitoring,enable_network_monitoring,
		enrollment_token_ttl_hours,require_signed_binaries
		FROM stte_agents_config WHERE tenant_id=$1`, tidStr)

	var offlineMins, deregDays, hbSecs, maxBatch, ttl int
	var fim, proc, net, signed bool

	if err := row.Scan(&offlineMins, &deregDays, &hbSecs, &maxBatch, &fim, &proc, &net, &ttl, &signed); err != nil {
		c.JSON(http.StatusOK, gin.H{
			"offline_threshold_mins": 15, "auto_deregister_days": 90,
			"heartbeat_interval_secs": 60, "max_log_batch": 1000,
			"enable_fim": true, "enable_process_monitoring": true, "enable_network_monitoring": true,
			"enrollment_token_ttl_hours": 48, "require_signed_binaries": false,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"offline_threshold_mins": offlineMins, "auto_deregister_days": deregDays,
		"heartbeat_interval_secs": hbSecs, "max_log_batch": maxBatch,
		"enable_fim": fim, "enable_process_monitoring": proc, "enable_network_monitoring": net,
		"enrollment_token_ttl_hours": ttl, "require_signed_binaries": signed,
	})
}

func PatchSTTEAgentsConfig(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body map[string]interface{}
	c.BindJSON(&body)                                                                                                                 // #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO stte_agents_config (tenant_id,updated_by) VALUES ($1,$2) ON CONFLICT (tenant_id) DO NOTHING`, tidStr, actor) // #nosec G104 -- error is intentionally ignored at this call site

	fields := []string{"offline_threshold_mins", "auto_deregister_days", "heartbeat_interval_secs",
		"max_log_batch", "enable_fim", "enable_process_monitoring", "enable_network_monitoring",
		"enrollment_token_ttl_hours", "require_signed_binaries"}
	for _, f := range fields {
		if v, ok := body[f]; ok {
			db.Exec(fmt.Sprintf("UPDATE stte_agents_config SET %s=$1,updated_by=$2,updated_at=NOW() WHERE tenant_id=$3", f), // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
				v, actor, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
		}
	}
	stteAudit(tid, "agents_config_updated", "security", actor, "Agent configuration updated")
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// ── Audit ─────────────────────────────────────────────────────────────────────

func GetSTTEAudit(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	limit := parseLimit(c, 100)

	entries := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT action,section,actor,details,ip_address,created_at
		FROM stte_audit WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tidStr, limit)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var action, section, actor string
			var details, ip, ca *string
			if err := rows.Scan(&action, &section, &actor, &details, &ip, &ca); err == nil {
				entries = append(entries, map[string]interface{}{
					"action": action, "section": section, "actor": actor,
					"details": details, "ip_address": ip, "created_at": ca,
				})
			}
		}
	}
	c.JSON(http.StatusOK, entries)
}
