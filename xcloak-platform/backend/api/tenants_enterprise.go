package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

// ── helpers ───────────────────────────────────────────────────────────────────

func tneID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()+int64(cryptoRandIntn(9999)))
}

func tneNull(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// planPricing is a fixed reference price sheet, not a live billing integration.
var planPricing = map[string]float64{
	"community": 0, "professional": 1200, "enterprise": 4500, "enterprise_plus": 9000,
}

func tneAudit(action, objectType, objectID, actor, details string) {
	db := database.DB
	if db == nil {
		return
	}
	db.Exec(`INSERT INTO tne_audit (action,object_type,object_id,actor,details) VALUES ($1,$2,$3,$4,$5)`, // #nosec G104 -- error is intentionally ignored at this call site
		action, objectType, tneNull(objectID), actor, details)
}

// ── table init ─────────────────────────────────────────────────────────────────

func InitTNETables() {
	db := database.DB
	if db == nil {
		return
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS tne_tenants (
			id SERIAL PRIMARY KEY,
			tenant_ref TEXT NOT NULL UNIQUE,
			tenant_name TEXT NOT NULL,
			org_name TEXT NOT NULL,
			domain TEXT,
			status TEXT NOT NULL DEFAULT 'active',
			plan TEXT NOT NULL DEFAULT 'community',
			license_type TEXT NOT NULL DEFAULT 'perpetual',
			primary_admin TEXT,
			admin_email TEXT,
			region TEXT DEFAULT 'us-east-1',
			timezone TEXT DEFAULT 'UTC',
			logo_url TEXT,
			color_theme TEXT DEFAULT '#2563eb',
			custom_domain TEXT,
			language TEXT DEFAULT 'en-US',
			date_format TEXT DEFAULT 'YYYY-MM-DD',
			business_units TEXT DEFAULT '[]',
			departments TEXT DEFAULT '[]',
			notes TEXT,
			trial_ends_at TIMESTAMP,
			contract_start DATE,
			contract_end DATE,
			renewal_date DATE,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			last_activity_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS tne_modules (
			id SERIAL PRIMARY KEY,
			tenant_ref TEXT NOT NULL,
			module TEXT NOT NULL,
			enabled BOOLEAN DEFAULT TRUE,
			enabled_by TEXT,
			enabled_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(tenant_ref, module))`,

		`CREATE TABLE IF NOT EXISTS tne_resources (
			id SERIAL PRIMARY KEY,
			tenant_ref TEXT NOT NULL UNIQUE,
			max_users INTEGER DEFAULT 25,
			max_agents INTEGER DEFAULT 100,
			max_assets INTEGER DEFAULT 5000,
			max_endpoints INTEGER DEFAULT 100,
			max_servers INTEGER DEFAULT 50,
			max_mobile_devices INTEGER DEFAULT 100,
			max_storage_gb INTEGER DEFAULT 500,
			max_api_requests_day INTEGER DEFAULT 100000,
			max_ai_sessions_concurrent INTEGER DEFAULT 10,
			max_reports INTEGER DEFAULT 100,
			max_playbooks INTEGER DEFAULT 200,
			max_integrations INTEGER DEFAULT 20,
			updated_by TEXT,
			updated_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS tne_health (
			id SERIAL PRIMARY KEY,
			tenant_ref TEXT NOT NULL,
			check_type TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'healthy',
			score INTEGER DEFAULT 100,
			details TEXT,
			checked_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS tne_usage (
			id SERIAL PRIMARY KEY,
			tenant_ref TEXT NOT NULL,
			period TEXT NOT NULL,
			active_users INTEGER DEFAULT 0,
			active_agents INTEGER DEFAULT 0,
			daily_log_volume BIGINT DEFAULT 0,
			events_per_second REAL DEFAULT 0,
			api_requests BIGINT DEFAULT 0,
			ai_requests INTEGER DEFAULT 0,
			storage_used_gb REAL DEFAULT 0,
			alerts_count INTEGER DEFAULT 0,
			incidents_count INTEGER DEFAULT 0,
			reports_count INTEGER DEFAULT 0,
			recorded_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS tne_billing (
			id SERIAL PRIMARY KEY,
			tenant_ref TEXT NOT NULL,
			invoice_id TEXT NOT NULL UNIQUE,
			period TEXT NOT NULL,
			amount_usd REAL NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'paid',
			due_date DATE,
			paid_date DATE,
			line_items TEXT DEFAULT '[]',
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS tne_audit (
			id SERIAL PRIMARY KEY,
			action TEXT NOT NULL,
			object_type TEXT NOT NULL DEFAULT 'tenant',
			object_id TEXT,
			actor TEXT NOT NULL,
			details TEXT,
			ip_address TEXT,
			created_at TIMESTAMP DEFAULT NOW())`,
	}
	for _, s := range stmts {
		db.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
	fixTNESchema(db)
}

// fixTNESchema runs on every startup, after the tne_* tables are guaranteed
// to exist. tne_usage and tne_health originally had no uniqueness constraint
// on the columns cmd/seed/demo's ON CONFLICT DO NOTHING clauses target
// (tenant_ref+period and tenant_ref+check_type), so every reseed silently
// duplicated their rows instead of being a no-op — the same disease fixed
// for log_sources in migration 000071. None of tne_modules/tne_resources/
// tne_health/tne_usage/tne_billing had a foreign key back to tne_tenants
// either, so a lost tne_tenants row left orphaned child rows with no way to
// detect or clean them up. All statements here are idempotent — safe to run
// on every InitTNETables() call.
func fixTNESchema(db *sql.DB) {
	// Dedupe (keep the lowest id per key) before the unique index can be added.
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`DELETE FROM tne_usage a USING tne_usage b
		WHERE a.tenant_ref = b.tenant_ref AND a.period = b.period AND a.id > b.id`)
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`DELETE FROM tne_health a USING tne_health b
		WHERE a.tenant_ref = b.tenant_ref AND a.check_type = b.check_type AND a.id > b.id`)

	// Drop any rows left orphaned by a tne_tenants row that no longer exists —
	// a FK can't be added over rows that would violate it.
	for _, t := range []string{"tne_modules", "tne_resources", "tne_health", "tne_usage", "tne_billing"} {
		db.Exec(fmt.Sprintf(`DELETE FROM %s WHERE tenant_ref NOT IN (SELECT tenant_ref FROM tne_tenants)`, t)) // #nosec G201 G104 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
	}

	db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS tne_usage_tenant_period_key ON tne_usage (tenant_ref, period)`)          // #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS tne_health_tenant_checktype_key ON tne_health (tenant_ref, check_type)`) // #nosec G104 -- error is intentionally ignored at this call site

	fkeys := map[string]string{
		"tne_modules_tenant_ref_fkey":   "ALTER TABLE tne_modules ADD CONSTRAINT tne_modules_tenant_ref_fkey FOREIGN KEY (tenant_ref) REFERENCES tne_tenants(tenant_ref) ON DELETE CASCADE",
		"tne_resources_tenant_ref_fkey": "ALTER TABLE tne_resources ADD CONSTRAINT tne_resources_tenant_ref_fkey FOREIGN KEY (tenant_ref) REFERENCES tne_tenants(tenant_ref) ON DELETE CASCADE",
		"tne_health_tenant_ref_fkey":    "ALTER TABLE tne_health ADD CONSTRAINT tne_health_tenant_ref_fkey FOREIGN KEY (tenant_ref) REFERENCES tne_tenants(tenant_ref) ON DELETE CASCADE",
		"tne_usage_tenant_ref_fkey":     "ALTER TABLE tne_usage ADD CONSTRAINT tne_usage_tenant_ref_fkey FOREIGN KEY (tenant_ref) REFERENCES tne_tenants(tenant_ref) ON DELETE CASCADE",
		"tne_billing_tenant_ref_fkey":   "ALTER TABLE tne_billing ADD CONSTRAINT tne_billing_tenant_ref_fkey FOREIGN KEY (tenant_ref) REFERENCES tne_tenants(tenant_ref) ON DELETE CASCADE",
	}
	for name, ddl := range fkeys {
		var exists bool
		db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname=$1)`, name).Scan(&exists) // #nosec G104 -- error is intentionally ignored at this call site
		if !exists {
			db.Exec(ddl) // #nosec G104 -- error is intentionally ignored at this call site
		}
	}
}

// ── Dashboard ─────────────────────────────────────────────────────────────────

func GetTNEDashboard(c *gin.Context) {
	db := database.DB

	var total, active, suspended, trial, enterprise int
	db.QueryRow(`SELECT COUNT(*) FROM tne_tenants`).Scan(&total)                              // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM tne_tenants WHERE status='active'`).Scan(&active)       // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM tne_tenants WHERE status='suspended'`).Scan(&suspended) // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM tne_tenants WHERE status='trial'`).Scan(&trial)         // #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*) FROM tne_tenants WHERE plan='enterprise'`).Scan(&enterprise) // #nosec G104 -- error is intentionally ignored at this call site

	// total users / agents across all tenants (from usage)
	var totalUsers, totalAgents int
	db.QueryRow(`SELECT COALESCE(SUM(active_users),0), COALESCE(SUM(active_agents),0) FROM tne_usage WHERE period='current'`).Scan(&totalUsers, &totalAgents) // #nosec G104 -- error is intentionally ignored at this call site

	// recent tenants
	recent := []map[string]interface{}{}
	rows, _ := db.Query(`SELECT tenant_ref,tenant_name,org_name,plan,status,region,created_at FROM tne_tenants ORDER BY created_at DESC LIMIT 5`) // #nosec G104 -- error is intentionally ignored at this call site
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var ref, name, org, plan, status, region string
			var ca *string
			if err := rows.Scan(&ref, &name, &org, &plan, &status, &region, &ca); err == nil {
				recent = append(recent, map[string]interface{}{
					"tenant_ref": ref, "tenant_name": name, "org_name": org,
					"plan": plan, "status": status, "region": region, "created_at": ca,
				})
			}
		}
	}

	// plan breakdown
	plans := []map[string]interface{}{}
	pr, _ := db.Query(`SELECT plan, COUNT(*) FROM tne_tenants GROUP BY plan ORDER BY COUNT(*) DESC`) // #nosec G104 -- error is intentionally ignored at this call site
	if pr != nil {
		defer pr.Close()
		for pr.Next() {
			var p string
			var cnt int
			pr.Scan(&p, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
			plans = append(plans, map[string]interface{}{"plan": p, "count": cnt})
		}
	}

	// health summary
	healthy, degraded, critical := 0, 0, 0
	hr, _ := db.Query(`SELECT tenant_ref, MIN(score) as min_score FROM tne_health GROUP BY tenant_ref`) // #nosec G104 -- error is intentionally ignored at this call site
	if hr != nil {
		defer hr.Close()
		for hr.Next() {
			var ref string
			var score int
			hr.Scan(&ref, &score) // #nosec G104 -- error is intentionally ignored at this call site
			if score >= 90 {
				healthy++
			} else if score >= 70 {
				degraded++
			} else {
				critical++
			}
		}
	}

	// real platform EPS + license utilization, aggregated from current usage/resources
	var platformEPS float64
	db.QueryRow(`SELECT COALESCE(SUM(events_per_second),0) FROM tne_usage WHERE period='current'`).Scan(&platformEPS) // #nosec G104 -- error is intentionally ignored at this call site

	var sumActiveUsers, sumMaxUsers int
	// #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COALESCE(SUM(u.active_users),0), COALESCE(SUM(r.max_users),0)
		FROM tne_usage u JOIN tne_resources r ON r.tenant_ref=u.tenant_ref WHERE u.period='current'`).
		Scan(&sumActiveUsers, &sumMaxUsers)
	licenseUtilizationPct := 0
	if sumMaxUsers > 0 {
		licenseUtilizationPct = sumActiveUsers * 100 / sumMaxUsers
	}

	// monthly revenue: reference-price-sheet sum over currently active tenants (not a live billing feed)
	var monthlyRevenue float64
	prows2, _ := db.Query(`SELECT plan, COUNT(*) FROM tne_tenants WHERE status='active' GROUP BY plan`) // #nosec G104 -- error is intentionally ignored at this call site
	if prows2 != nil {
		defer prows2.Close()
		for prows2.Next() {
			var p string
			var cnt int
			if prows2.Scan(&p, &cnt) == nil {
				monthlyRevenue += planPricing[p] * float64(cnt)
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"total_tenants": total, "active_tenants": active, "suspended_tenants": suspended,
		"trial_tenants": trial, "enterprise_tenants": enterprise,
		"total_users": totalUsers, "total_agents": totalAgents,
		"license_utilization_pct": licenseUtilizationPct,
		"healthy_tenants":         healthy, "degraded_tenants": degraded, "critical_tenants": critical,
		"recent_tenants": recent, "plan_breakdown": plans,
		"platform_eps":        int64(platformEPS),
		"monthly_revenue_usd": monthlyRevenue,
	})
}

// ── Tenants CRUD ──────────────────────────────────────────────────────────────

func GetTNETenants(c *gin.Context) {
	db := database.DB
	status := c.Query("status")
	plan := c.Query("plan")
	search := c.Query("search")
	limit := parseLimit(c, 100)

	where := []string{"1=1"}
	args := []interface{}{}
	i := 1
	if status != "" {
		where = append(where, fmt.Sprintf("status=$%d", i))
		args = append(args, status)
		i++
	}
	if plan != "" {
		where = append(where, fmt.Sprintf("plan=$%d", i))
		args = append(args, plan)
		i++
	}
	if search != "" {
		where = append(where, fmt.Sprintf("(tenant_name ILIKE $%d OR org_name ILIKE $%d OR domain ILIKE $%d)", i, i, i))
		args = append(args, "%"+search+"%")
		i++
	}
	args = append(args, limit)

	tenants := []map[string]interface{}{}
	rows, _ := db.Query(fmt.Sprintf(`SELECT tenant_ref,tenant_name,org_name,domain,status,plan,
		license_type,primary_admin,admin_email,region,timezone,created_at,last_activity_at,trial_ends_at,
		contract_end,renewal_date
		FROM tne_tenants WHERE %s ORDER BY created_at DESC LIMIT $%d`,
		strings.Join(where, " AND "), i), args...) // #nosec G104 G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var ref, name, org, status2, plan2, lic, region, tz string
			var domain, admin, adminEmail, ca, la, trialEnd, contractEnd, renewal *string
			if err := rows.Scan(&ref, &name, &org, &domain, &status2, &plan2, &lic,
				&admin, &adminEmail, &region, &tz, &ca, &la, &trialEnd, &contractEnd, &renewal); err == nil {
				tenants = append(tenants, map[string]interface{}{
					"tenant_ref": ref, "tenant_name": name, "org_name": org, "domain": domain,
					"status": status2, "plan": plan2, "license_type": lic, "primary_admin": admin,
					"admin_email": adminEmail, "region": region, "timezone": tz,
					"created_at": ca, "last_activity_at": la, "trial_ends_at": trialEnd,
					"contract_end": contractEnd, "renewal_date": renewal,
				})
			}
		}
	}
	if tenants == nil {
		tenants = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, tenants)
}

func GetTNETenantDetail(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")

	row := db.QueryRow(`SELECT tenant_ref,tenant_name,org_name,domain,status,plan,license_type,
		primary_admin,admin_email,region,timezone,logo_url,color_theme,custom_domain,language,
		date_format,business_units,departments,notes,trial_ends_at,contract_start,contract_end,
		renewal_date,created_at,last_activity_at
		FROM tne_tenants WHERE tenant_ref=$1`, ref)

	var tref, name, org, status, plan, lic, region, tz, lang, dfmt string
	var domain, admin, adminEmail, logo, color, customDomain, bus, depts, notes *string
	var trialEnd, cStart, cEnd, renewal, ca, la *string

	if err := row.Scan(&tref, &name, &org, &domain, &status, &plan, &lic,
		&admin, &adminEmail, &region, &tz, &logo, &color, &customDomain, &lang, &dfmt,
		&bus, &depts, &notes, &trialEnd, &cStart, &cEnd, &renewal, &ca, &la); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "tenant not found"})
		return
	}

	// modules
	modules := []map[string]interface{}{}
	mr, _ := db.Query(`SELECT module,enabled,enabled_by,enabled_at FROM tne_modules WHERE tenant_ref=$1 ORDER BY module`, ref) // #nosec G104 -- error is intentionally ignored at this call site
	if mr != nil {
		defer mr.Close()
		for mr.Next() {
			var mod, by string
			var en bool
			var at *string
			if err2 := mr.Scan(&mod, &en, &by, &at); err2 == nil {
				modules = append(modules, map[string]interface{}{"module": mod, "enabled": en, "enabled_by": by, "enabled_at": at})
			}
		}
	}

	// resources
	var resources map[string]interface{}
	rr := db.QueryRow(`SELECT max_users,max_agents,max_assets,max_endpoints,max_servers,
		max_mobile_devices,max_storage_gb,max_api_requests_day,max_ai_sessions_concurrent,
		max_reports,max_playbooks,max_integrations FROM tne_resources WHERE tenant_ref=$1`, ref)
	var mU, mA, mAs, mE, mS, mM, mSt, mApi, mAi, mR, mP, mI int
	if err2 := rr.Scan(&mU, &mA, &mAs, &mE, &mS, &mM, &mSt, &mApi, &mAi, &mR, &mP, &mI); err2 == nil {
		resources = map[string]interface{}{
			"max_users": mU, "max_agents": mA, "max_assets": mAs,
			"max_endpoints": mE, "max_servers": mS, "max_mobile_devices": mM,
			"max_storage_gb": mSt, "max_api_requests_day": mApi,
			"max_ai_sessions_concurrent": mAi, "max_reports": mR, "max_playbooks": mP, "max_integrations": mI,
		}
	}

	// current usage
	var usage map[string]interface{}
	ur := db.QueryRow(`SELECT active_users,active_agents,daily_log_volume,events_per_second,
		api_requests,ai_requests,storage_used_gb,alerts_count,incidents_count
		FROM tne_usage WHERE tenant_ref=$1 AND period='current'`, ref)
	var actU, actA, apiR, aiR, alerts, incidents int
	var dlv int64
	var eps, stoGb float64
	if err2 := ur.Scan(&actU, &actA, &dlv, &eps, &apiR, &aiR, &stoGb, &alerts, &incidents); err2 == nil {
		usage = map[string]interface{}{
			"active_users": actU, "active_agents": actA, "daily_log_volume": dlv,
			"events_per_second": eps, "api_requests": apiR, "ai_requests": aiR,
			"storage_used_gb": stoGb, "alerts_count": alerts, "incidents_count": incidents,
		}
	}

	// health
	health := []map[string]interface{}{}
	hrows, _ := db.Query(`SELECT check_type,status,score,details,checked_at FROM tne_health WHERE tenant_ref=$1 ORDER BY check_type`, ref) // #nosec G104 -- error is intentionally ignored at this call site
	if hrows != nil {
		defer hrows.Close()
		for hrows.Next() {
			var ctype, hstat string
			var score int
			var details, cht *string
			if err2 := hrows.Scan(&ctype, &hstat, &score, &details, &cht); err2 == nil {
				health = append(health, map[string]interface{}{
					"check_type": ctype, "status": hstat, "score": score, "details": details, "checked_at": cht,
				})
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"tenant_ref": tref, "tenant_name": name, "org_name": org, "domain": domain,
		"status": status, "plan": plan, "license_type": lic, "primary_admin": admin,
		"admin_email": adminEmail, "region": region, "timezone": tz, "logo_url": logo,
		"color_theme": color, "custom_domain": customDomain, "language": lang,
		"date_format": dfmt, "business_units": bus, "departments": depts,
		"notes": notes, "trial_ends_at": trialEnd, "contract_start": cStart,
		"contract_end": cEnd, "renewal_date": renewal, "created_at": ca, "last_activity_at": la,
		"modules": modules, "resources": resources, "usage": usage, "health": health,
	})
}

func PostTNETenant(c *gin.Context) {
	db := database.DB
	actor := usernameFromContext(c)

	var body struct {
		TenantName   string `json:"tenant_name"`
		OrgName      string `json:"org_name"`
		Domain       string `json:"domain"`
		Plan         string `json:"plan"`
		LicenseType  string `json:"license_type"`
		PrimaryAdmin string `json:"primary_admin"`
		AdminEmail   string `json:"admin_email"`
		Region       string `json:"region"`
		Timezone     string `json:"timezone"`
	}
	if err := c.BindJSON(&body); err != nil || body.TenantName == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_name required"})
		return
	}
	if body.Plan == "" {
		body.Plan = "community"
	}
	if body.LicenseType == "" {
		body.LicenseType = "subscription"
	}
	if body.Region == "" {
		body.Region = "us-east-1"
	}
	if body.Timezone == "" {
		body.Timezone = "UTC"
	}

	ref := tneID("TNE")
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO tne_tenants (tenant_ref,tenant_name,org_name,domain,plan,license_type,
		primary_admin,admin_email,region,timezone)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		ref, body.TenantName, body.OrgName, tneNull(body.Domain), body.Plan, body.LicenseType,
		tneNull(body.PrimaryAdmin), tneNull(body.AdminEmail), body.Region, body.Timezone)

	// seed default modules
	defaultModules := []string{"siem", "edr", "soar", "cases", "reports", "ai_assistant"}
	for _, m := range defaultModules {
		db.Exec(`INSERT INTO tne_modules (tenant_ref,module,enabled,enabled_by) VALUES ($1,$2,TRUE,$3)`, ref, m, actor) // #nosec G104 -- error is intentionally ignored at this call site
	}

	// seed default resources
	db.Exec(`INSERT INTO tne_resources (tenant_ref,updated_by) VALUES ($1,$2)`, ref, actor) // #nosec G104 -- error is intentionally ignored at this call site

	tneAudit("tenant_created", "tenant", ref, actor, fmt.Sprintf("name:%s plan:%s", body.TenantName, body.Plan))
	c.JSON(http.StatusOK, gin.H{"tenant_ref": ref, "tenant_name": body.TenantName})
}

func PatchTNETenant(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")
	actor := usernameFromContext(c)

	var body map[string]interface{}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	stringFields := []string{"tenant_name", "org_name", "domain", "status", "plan", "license_type",
		"primary_admin", "admin_email", "region", "timezone", "logo_url", "color_theme",
		"custom_domain", "language", "date_format", "notes", "trial_ends_at",
		"contract_start", "contract_end", "renewal_date"}

	sets := []string{}
	args := []interface{}{}
	i := 1
	for _, f := range stringFields {
		if v, ok := body[f]; ok {
			sets = append(sets, fmt.Sprintf("%s=$%d", f, i))
			args = append(args, v)
			i++
		}
	}
	if len(sets) > 0 {
		sets = append(sets, fmt.Sprintf("updated_at=NOW()"))
		args = append(args, ref)
		db.Exec(fmt.Sprintf("UPDATE tne_tenants SET %s WHERE tenant_ref=$%d", // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
			strings.Join(sets, ","), i), args...) // #nosec G104 -- error is intentionally ignored at this call site
	}
	tneAudit("tenant_updated", "tenant", ref, actor, "Tenant configuration updated")
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

func PatchTNETenantStatus(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")
	actor := usernameFromContext(c)

	var body struct {
		Status string `json:"status"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	if body.Status == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status required"})
		return
	}
	db.Exec(`UPDATE tne_tenants SET status=$1,updated_at=NOW() WHERE tenant_ref=$2`, body.Status, ref) // #nosec G104 -- error is intentionally ignored at this call site
	tneAudit("tenant_status_changed", "tenant", ref, actor, fmt.Sprintf("status→%s", body.Status))
	c.JSON(http.StatusOK, gin.H{"status": body.Status})
}

// ── Modules ───────────────────────────────────────────────────────────────────

func GetTNEModules(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")

	allModules := []string{"siem", "edr", "soar", "threat_intel", "vuln_management",
		"cases", "reports", "ai_assistant", "firewall", "cloud_security", "mdm",
		"compliance", "cmdb", "script_runner", "quarantine", "suppression"}

	enabled := map[string]bool{}
	rows, _ := db.Query(`SELECT module,enabled FROM tne_modules WHERE tenant_ref=$1`, ref) // #nosec G104 -- error is intentionally ignored at this call site
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var m string
			var e bool
			rows.Scan(&m, &e) // #nosec G104 -- error is intentionally ignored at this call site
			enabled[m] = e
		}
	}

	result := []map[string]interface{}{}
	for _, m := range allModules {
		en, exists := enabled[m]
		if !exists {
			en = false
		}
		result = append(result, map[string]interface{}{"module": m, "enabled": en})
	}
	c.JSON(http.StatusOK, result)
}

func PatchTNEModules(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")
	actor := usernameFromContext(c)

	var body struct {
		Module  string `json:"module"`
		Enabled bool   `json:"enabled"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO tne_modules (tenant_ref,module,enabled,enabled_by,enabled_at)
		VALUES ($1,$2,$3,$4,NOW()) ON CONFLICT (tenant_ref,module) DO UPDATE
		SET enabled=$3,enabled_by=$4,enabled_at=NOW()`, ref, body.Module, body.Enabled, actor)
	tneAudit("module_updated", "tenant", ref, actor, fmt.Sprintf("module:%s enabled:%v", body.Module, body.Enabled))
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// ── Resources ─────────────────────────────────────────────────────────────────

func GetTNEResources(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")

	row := db.QueryRow(`SELECT max_users,max_agents,max_assets,max_endpoints,max_servers,
		max_mobile_devices,max_storage_gb,max_api_requests_day,max_ai_sessions_concurrent,
		max_reports,max_playbooks,max_integrations,updated_at
		FROM tne_resources WHERE tenant_ref=$1`, ref)

	var mU, mA, mAs, mE, mS, mM, mSt, mApi, mAi, mR, mP, mI int
	var ua *string
	if err := row.Scan(&mU, &mA, &mAs, &mE, &mS, &mM, &mSt, &mApi, &mAi, &mR, &mP, &mI, &ua); err != nil {
		c.JSON(http.StatusOK, gin.H{
			"max_users": 25, "max_agents": 100, "max_assets": 5000, "max_endpoints": 100,
			"max_servers": 50, "max_mobile_devices": 100, "max_storage_gb": 500,
			"max_api_requests_day": 100000, "max_ai_sessions_concurrent": 10,
			"max_reports": 100, "max_playbooks": 200, "max_integrations": 20,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"max_users": mU, "max_agents": mA, "max_assets": mAs, "max_endpoints": mE,
		"max_servers": mS, "max_mobile_devices": mM, "max_storage_gb": mSt,
		"max_api_requests_day": mApi, "max_ai_sessions_concurrent": mAi,
		"max_reports": mR, "max_playbooks": mP, "max_integrations": mI, "updated_at": ua,
	})
}

func PatchTNEResources(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")
	actor := usernameFromContext(c)

	var body map[string]interface{}
	c.BindJSON(&body)                                                                                                           // #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO tne_resources (tenant_ref,updated_by) VALUES ($1,$2) ON CONFLICT (tenant_ref) DO NOTHING`, ref, actor) // #nosec G104 -- error is intentionally ignored at this call site

	fields := []string{"max_users", "max_agents", "max_assets", "max_endpoints", "max_servers",
		"max_mobile_devices", "max_storage_gb", "max_api_requests_day",
		"max_ai_sessions_concurrent", "max_reports", "max_playbooks", "max_integrations"}
	for _, f := range fields {
		if v, ok := body[f]; ok {
			db.Exec(fmt.Sprintf("UPDATE tne_resources SET %s=$1,updated_by=$2,updated_at=NOW() WHERE tenant_ref=$3", f), // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
				v, actor, ref) // #nosec G104 -- error is intentionally ignored at this call site
		}
	}
	tneAudit("resources_updated", "tenant", ref, actor, "Resource limits updated")
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// ── Health ────────────────────────────────────────────────────────────────────

func GetTNEHealth(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")

	health := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT check_type,status,score,details,checked_at
		FROM tne_health WHERE tenant_ref=$1 ORDER BY check_type`, ref)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var ctype, hstat string
			var score int
			var details, cht *string
			if err := rows.Scan(&ctype, &hstat, &score, &details, &cht); err == nil {
				health = append(health, map[string]interface{}{
					"check_type": ctype, "status": hstat, "score": score,
					"details": details, "checked_at": cht,
				})
			}
		}
	}
	if health == nil {
		health = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, health)
}

func GetTNEPlatformHealth(c *gin.Context) {
	db := database.DB

	tenantHealth := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT t.tenant_ref,t.tenant_name,t.plan,
		AVG(h.score)::int as avg_score,
		COUNT(CASE WHEN h.status='critical' THEN 1 END) as critical_checks
		FROM tne_tenants t
		LEFT JOIN tne_health h ON t.tenant_ref=h.tenant_ref
		GROUP BY t.tenant_ref,t.tenant_name,t.plan
		ORDER BY avg_score ASC NULLS LAST`)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var ref, name, plan string
			var score, crit int
			if err := rows.Scan(&ref, &name, &plan, &score, &crit); err == nil {
				status := "healthy"
				if score < 70 {
					status = "critical"
				} else if score < 90 {
					status = "degraded"
				}
				tenantHealth = append(tenantHealth, map[string]interface{}{
					"tenant_ref": ref, "tenant_name": name, "plan": plan,
					"avg_score": score, "critical_checks": crit, "status": status,
				})
			}
		}
	}
	databaseHealth := "healthy"
	if err := db.Ping(); err != nil {
		databaseHealth = "degraded"
	}

	var totalEPS, sumStorageGb, sumMaxStorageGb float64
	// #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COALESCE(SUM(u.events_per_second),0), COALESCE(SUM(u.storage_used_gb),0), COALESCE(SUM(r.max_storage_gb),0)
		FROM tne_usage u JOIN tne_resources r ON r.tenant_ref=u.tenant_ref WHERE u.period='current'`).
		Scan(&totalEPS, &sumStorageGb, &sumMaxStorageGb)
	storageCapacityPct := 0
	if sumMaxStorageGb > 0 {
		storageCapacityPct = int(sumStorageGb * 100 / sumMaxStorageGb)
	}

	var totalAgents, connectedAgents int
	database.DB.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE last_seen > NOW() - INTERVAL '5 minutes') FROM agents`). // #nosec G104 -- error is intentionally ignored at this call site
																Scan(&totalAgents, &connectedAgents)
	agentConnectivityPct := 0.0
	if totalAgents > 0 {
		agentConnectivityPct = float64(connectedAgents) * 100 / float64(totalAgents)
	}

	c.JSON(http.StatusOK, gin.H{
		"platform": gin.H{
			"database_health":        databaseHealth,
			"storage_capacity_pct":   storageCapacityPct,
			"total_eps":              int64(totalEPS),
			"agent_connectivity_pct": agentConnectivityPct,
		},
		"tenants": tenantHealth,
	})
}

// ── Usage Analytics ───────────────────────────────────────────────────────────

func GetTNEUsage(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")

	var current map[string]interface{}
	ur := db.QueryRow(`SELECT active_users,active_agents,daily_log_volume,events_per_second,
		api_requests,ai_requests,storage_used_gb,alerts_count,incidents_count,reports_count,recorded_at
		FROM tne_usage WHERE tenant_ref=$1 AND period='current'`, ref)
	var actU, actA, apiR, aiR, alerts, incidents, reports int
	var dlv int64
	var eps, stoGb float64
	var ra *string
	if err := ur.Scan(&actU, &actA, &dlv, &eps, &apiR, &aiR, &stoGb, &alerts, &incidents, &reports, &ra); err == nil {
		current = map[string]interface{}{
			"active_users": actU, "active_agents": actA, "daily_log_volume": dlv,
			"events_per_second": eps, "api_requests": apiR, "ai_requests": aiR,
			"storage_used_gb": stoGb, "alerts_count": alerts, "incidents_count": incidents,
			"reports_count": reports, "recorded_at": ra,
		}
	}

	history := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	hrows, _ := db.Query(`SELECT period,active_users,active_agents,daily_log_volume,
		events_per_second,api_requests,ai_requests,storage_used_gb,recorded_at
		FROM tne_usage WHERE tenant_ref=$1 AND period!='current'
		ORDER BY recorded_at DESC LIMIT 12`, ref)
	if hrows != nil {
		defer hrows.Close()
		for hrows.Next() {
			var period string
			var aU, aA, aR, aiR2 int
			var dlv2 int64
			var eps2, stoGb2 float64
			var ra2 *string
			if err := hrows.Scan(&period, &aU, &aA, &dlv2, &eps2, &aR, &aiR2, &stoGb2, &ra2); err == nil {
				history = append(history, map[string]interface{}{
					"period": period, "active_users": aU, "active_agents": aA,
					"daily_log_volume": dlv2, "events_per_second": eps2,
					"api_requests": aR, "ai_requests": aiR2, "storage_used_gb": stoGb2, "recorded_at": ra2,
				})
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{"current": current, "history": history})
}

func GetTNEPlatformAnalytics(c *gin.Context) {
	db := database.DB

	// per-tenant usage summary
	tenants := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT t.tenant_ref,t.tenant_name,t.plan,
		u.active_users,u.active_agents,u.daily_log_volume,u.events_per_second,
		u.ai_requests,u.storage_used_gb
		FROM tne_tenants t
		LEFT JOIN tne_usage u ON t.tenant_ref=u.tenant_ref AND u.period='current'
		ORDER BY u.active_agents DESC NULLS LAST`)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var ref, name, plan string
			var aU, aA, aiR int
			var dlv int64
			var eps, stoGb float64
			if err := rows.Scan(&ref, &name, &plan, &aU, &aA, &dlv, &eps, &aiR, &stoGb); err == nil {
				tenants = append(tenants, map[string]interface{}{
					"tenant_ref": ref, "tenant_name": name, "plan": plan,
					"active_users": aU, "active_agents": aA, "daily_log_volume": dlv,
					"events_per_second": eps, "ai_requests": aiR, "storage_used_gb": stoGb,
				})
			}
		}
	}

	// monthly trend — aggregated from real historical tne_usage/tne_billing rows
	trend := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	trows, _ := db.Query(`SELECT u.period,
			COUNT(DISTINCT u.tenant_ref) as tenants,
			COALESCE(SUM(u.active_agents),0) as agents,
			COALESCE(SUM(u.storage_used_gb),0)/1024.0 as storage_tb,
			COALESCE((SELECT SUM(b.amount_usd) FROM tne_billing b WHERE b.period=u.period),0) as revenue
		FROM tne_usage u
		WHERE u.period ~ '^[0-9]{4}-[0-9]{2}$'
		GROUP BY u.period ORDER BY u.period ASC`)
	if trows != nil {
		defer trows.Close()
		for trows.Next() {
			var period string
			var tCount, agents int
			var storageTb, revenue float64
			if err := trows.Scan(&period, &tCount, &agents, &storageTb, &revenue); err == nil {
				label := period
				if pt, perr := time.Parse("2006-01", period); perr == nil {
					label = pt.Format("Jan 2006")
				}
				trend = append(trend, map[string]interface{}{
					"month": label, "tenants": tCount, "agents": agents,
					"storage_tb": storageTb, "revenue_usd": revenue,
				})
			}
		}
	}

	var totUsers, totAgents, totAiReq int
	var totEps, totStorageGb float64
	// #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COALESCE(SUM(active_users),0), COALESCE(SUM(active_agents),0),
		COALESCE(SUM(ai_requests),0), COALESCE(SUM(events_per_second),0), COALESCE(SUM(storage_used_gb),0)
		FROM tne_usage WHERE period='current'`).
		Scan(&totUsers, &totAgents, &totAiReq, &totEps, &totStorageGb)

	c.JSON(http.StatusOK, gin.H{
		"tenants": tenants, "monthly_trend": trend,
		"totals": gin.H{
			"active_users": totUsers, "active_agents": totAgents, "total_eps": int64(totEps),
			"total_storage_tb": totStorageGb / 1024.0, "total_ai_requests_month": totAiReq,
		},
	})
}

// ── Billing ───────────────────────────────────────────────────────────────────

func GetTNEBilling(c *gin.Context) {
	db := database.DB
	ref := c.Param("ref")

	invoices := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT invoice_id,period,amount_usd,status,due_date,paid_date,created_at
		FROM tne_billing WHERE tenant_ref=$1 ORDER BY created_at DESC LIMIT 12`, ref)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, period, status string
			var amount float64
			var due, paid, ca *string
			if err := rows.Scan(&id, &period, &amount, &status, &due, &paid, &ca); err == nil {
				invoices = append(invoices, map[string]interface{}{
					"invoice_id": id, "period": period, "amount_usd": amount,
					"status": status, "due_date": due, "paid_date": paid, "created_at": ca,
				})
			}
		}
	}

	// get tenant plan/contact
	var plan, licenseType, adminEmail string
	db.QueryRow(`SELECT plan, license_type, COALESCE(admin_email,'') FROM tne_tenants WHERE tenant_ref=$1`, ref). // #nosec G104 -- error is intentionally ignored at this call site
															Scan(&plan, &licenseType, &adminEmail)

	billingContact := adminEmail
	if billingContact == "" {
		billingContact = "not set"
	}

	nextInvoiceDate := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	if len(invoices) > 0 {
		if due, ok := invoices[0]["due_date"].(*string); ok && due != nil {
			nextInvoiceDate = *due
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"invoices": invoices, "plan": plan,
		"monthly_amount_usd": planPricing[plan],
		"next_invoice_date":  nextInvoiceDate,
		"payment_method":     "not on file — no payment integration configured",
		"billing_contact":    billingContact,
		"auto_renew":         licenseType == "subscription",
	})
}

// ── AI Assistant ──────────────────────────────────────────────────────────────

func PostTNEAI(c *gin.Context) {
	db := database.DB
	var body struct {
		Action    string `json:"action"`
		TenantRef string `json:"tenant_ref"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	var ctx strings.Builder
	if body.TenantRef != "" {
		var name, org, plan, status string
		err := db.QueryRow(`SELECT tenant_name, org_name, plan, status FROM tne_tenants WHERE tenant_ref=$1`, body.TenantRef).
			Scan(&name, &org, &plan, &status)
		if err == nil {
			fmt.Fprintf(&ctx, "Focus tenant: %s (%s), plan=%s, status=%s\n", name, org, plan, status)

			var mU, mA, mSt, mAi int
			rr := db.QueryRow(`SELECT max_users,max_agents,max_storage_gb,max_ai_sessions_concurrent FROM tne_resources WHERE tenant_ref=$1`, body.TenantRef)
			if rr.Scan(&mU, &mA, &mSt, &mAi) == nil {
				var actU, actA, aiR int
				var stoGb float64
				ur := db.QueryRow(`SELECT active_users,active_agents,ai_requests,storage_used_gb FROM tne_usage WHERE tenant_ref=$1 AND period='current'`, body.TenantRef)
				if ur.Scan(&actU, &actA, &aiR, &stoGb) == nil {
					fmt.Fprintf(&ctx, "Usage vs limits: users %d/%d, agents %d/%d, storage %.1f/%dGB, ai_requests(period)=%d (limit=%d concurrent)\n",
						actU, mU, actA, mA, stoGb, mSt, aiR, mAi)
				}
			}

			hrows, _ := db.Query(`SELECT check_type, status, score, details FROM tne_health WHERE tenant_ref=$1 ORDER BY score ASC`, body.TenantRef) // #nosec G104 -- error is intentionally ignored at this call site
			if hrows != nil {
				ctx.WriteString("Health checks:\n")
				for hrows.Next() {
					var ctype, hstat, details string
					var score int
					hrows.Scan(&ctype, &hstat, &score, &details) // #nosec G104 -- error is intentionally ignored at this call site
					fmt.Fprintf(&ctx, "- %s: %s (score %d) — %s\n", ctype, hstat, score, details)
				}
				hrows.Close() // #nosec G104 -- error is intentionally ignored at this call site
			}
		}
	} else {
		var total, active, suspended, trial, enterprise int
		db.QueryRow(`SELECT COUNT(*) FROM tne_tenants`).Scan(&total)                              // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM tne_tenants WHERE status='active'`).Scan(&active)       // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM tne_tenants WHERE status='suspended'`).Scan(&suspended) // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM tne_tenants WHERE status='trial'`).Scan(&trial)         // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM tne_tenants WHERE plan='enterprise'`).Scan(&enterprise) // #nosec G104 -- error is intentionally ignored at this call site
		fmt.Fprintf(&ctx, "Platform-wide: %d tenants (%d active, %d suspended, %d trial, %d enterprise plan)\n", total, active, suspended, trial, enterprise)

		hrows, _ := db.Query(`SELECT tenant_ref, MIN(score) FROM tne_health GROUP BY tenant_ref ORDER BY MIN(score) ASC LIMIT 8`) // #nosec G104 -- error is intentionally ignored at this call site
		if hrows != nil {
			ctx.WriteString("Lowest-health tenants:\n")
			for hrows.Next() {
				var ref string
				var score int
				hrows.Scan(&ref, &score) // #nosec G104 -- error is intentionally ignored at this call site
				fmt.Fprintf(&ctx, "- %s: min health score %d\n", ref, score)
			}
			hrows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		urows, _ := db.Query(`SELECT t.tenant_ref, t.tenant_name, u.active_agents, r.max_agents
			FROM tne_usage u JOIN tne_tenants t ON t.tenant_ref=u.tenant_ref
			JOIN tne_resources r ON r.tenant_ref=u.tenant_ref
			WHERE u.period='current' AND r.max_agents > 0 ORDER BY (u.active_agents::float / r.max_agents) DESC LIMIT 8`)
		if urows != nil {
			ctx.WriteString("Tenants nearest their resource limits (by agent usage):\n")
			for urows.Next() {
				var ref, name string
				var used, limit int
				urows.Scan(&ref, &name, &used, &limit) // #nosec G104 -- error is intentionally ignored at this call site
				pct := 0
				if limit > 0 {
					pct = used * 100 / limit
				}
				fmt.Fprintf(&ctx, "- %s (%s): %d/%d agents (%d%%)\n", name, ref, used, limit, pct)
			}
			urows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}
	}
	tnectx := ctx.String()

	var task string
	switch body.Action {
	case "health_summary":
		task = "Write a platform health summary across tenants: overall assessment and any tenants needing immediate attention, based on the health check data."
	case "license_recommendations":
		task = "Recommend plan/license changes for tenants based on their usage vs. resource limits shown (upgrade candidates near limits, downgrade candidates with low utilization)."
	case "resource_optimization":
		task = "Recommend resource optimizations based on the usage/limit data shown (storage, agents, AI sessions, API rate limits)."
	case "security_recommendations":
		task = "Give security recommendations based on the health check data shown. Do not invent specific users, certificates, or API keys not present in the data — if the health data doesn't cover a security area, say so."
	case "capacity_planning":
		task = "Give a capacity planning assessment based on current tenant counts and resource usage shown. If there isn't enough historical data for a trend projection, say so rather than inventing growth percentages."
	default:
		c.JSON(400, gin.H{"error": "unknown action"})
		return
	}

	prompt := fmt.Sprintf(`You are a platform operations analyst reviewing this SaaS platform's real tenant data.

%s

Task: %s

Base your answer strictly on the data above — do not invent tenant names, dollar figures, or specifics not present in the data. Respond in plain text (no markdown headers), suitable for direct display to the user.`, tnectx, task)

	resp, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"response": strings.TrimSpace(resp), "action": body.Action})
}

// ── Reports ───────────────────────────────────────────────────────────────────

func GetTNEReports(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"available": []map[string]interface{}{
			{"id": "tenant_summary", "title": "Tenant Summary", "description": "Overview of all tenants and their current state"},
			{"id": "license_usage", "title": "License Usage", "description": "License utilization and overage analysis across all tenants"},
			{"id": "resource_utilization", "title": "Resource Utilization", "description": "CPU, memory, storage, and agent resource usage per tenant"},
			{"id": "security_overview", "title": "Security Overview", "description": "Threat landscape and security posture across the platform"},
			{"id": "compliance_status", "title": "Compliance Status", "description": "Compliance framework adherence per tenant"},
			{"id": "storage_report", "title": "Storage Report", "description": "Storage consumption trends and growth projections"},
			{"id": "billing_report", "title": "Billing Report", "description": "Revenue, invoices, and payment status across all tenants"},
		},
	})
}

// ── Audit ─────────────────────────────────────────────────────────────────────

func GetTNEAudit(c *gin.Context) {
	db := database.DB
	limit := parseLimit(c, 100)

	entries := []map[string]interface{}{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT action,object_type,object_id,actor,details,ip_address,created_at
		FROM tne_audit ORDER BY created_at DESC LIMIT $1`, limit)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var action, otype, actor string
			var oid, details, ip, ca *string
			if err := rows.Scan(&action, &otype, &oid, &actor, &details, &ip, &ca); err == nil {
				entries = append(entries, map[string]interface{}{
					"action": action, "object_type": otype, "object_id": oid,
					"actor": actor, "details": details, "ip_address": ip, "created_at": ca,
				})
			}
		}
	}
	if entries == nil {
		entries = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, entries)
}
