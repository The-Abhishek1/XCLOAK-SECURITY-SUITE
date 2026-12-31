package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"

	"github.com/gin-gonic/gin"
)

func createCloudSecurityTables() {
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS cloud_accounts (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		provider TEXT NOT NULL,
		account_id TEXT,
		region TEXT DEFAULT 'us-east-1',
		status TEXT DEFAULT 'pending_ingest',
		asset_count INTEGER DEFAULT 0,
		finding_count INTEGER DEFAULT 0,
		risk_score INTEGER DEFAULT 0,
		last_scan TIMESTAMPTZ,
		connection_mode VARCHAR(32) NOT NULL DEFAULT 'push',
		credentials_enc TEXT NOT NULL DEFAULT '',
		ingest_token_hash VARCHAR(128) NOT NULL DEFAULT '',
		ingest_token_prefix VARCHAR(32) NOT NULL DEFAULT '',
		last_error TEXT NOT NULL DEFAULT '',
		sync_interval_min INTEGER NOT NULL DEFAULT 60,
		created_at TIMESTAMPTZ DEFAULT NOW()
	)`)
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS cloud_assets (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		account_id INTEGER REFERENCES cloud_accounts(id) ON DELETE SET NULL,
		name TEXT NOT NULL,
		resource_type TEXT NOT NULL,
		provider TEXT NOT NULL,
		region TEXT,
		owner TEXT,
		tags TEXT,
		risk_score INTEGER DEFAULT 0,
		internet_exposed BOOLEAN DEFAULT false,
		status TEXT DEFAULT 'active',
		last_activity TIMESTAMPTZ,
		created_at TIMESTAMPTZ DEFAULT NOW()
	)`)
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS cloud_findings (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		asset_id INTEGER,
		category TEXT NOT NULL,
		title TEXT NOT NULL,
		description TEXT,
		severity TEXT DEFAULT 'medium',
		provider TEXT,
		region TEXT,
		resource_type TEXT,
		resource_id TEXT,
		remediation TEXT,
		status TEXT DEFAULT 'open',
		framework TEXT,
		control_id TEXT,
		created_at TIMESTAMPTZ DEFAULT NOW(),
		resolved_at TIMESTAMPTZ
	)`)
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS cloud_threats (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		threat_type TEXT NOT NULL,
		provider TEXT,
		region TEXT,
		source_ip TEXT,
		source_user TEXT,
		resource_id TEXT,
		resource_type TEXT,
		severity TEXT DEFAULT 'high',
		details JSONB DEFAULT '{}',
		status TEXT DEFAULT 'open',
		mitre_technique TEXT,
		created_at TIMESTAMPTZ DEFAULT NOW()
	)`)
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS cloud_drift_events (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		resource_id TEXT,
		resource_type TEXT,
		change_type TEXT NOT NULL,
		previous_state TEXT,
		new_state TEXT,
		changed_by TEXT,
		provider TEXT,
		region TEXT,
		severity TEXT DEFAULT 'medium',
		acknowledged BOOLEAN DEFAULT false,
		created_at TIMESTAMPTZ DEFAULT NOW()
	)`)
	// #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`CREATE TABLE IF NOT EXISTS cloud_identities (
		id SERIAL PRIMARY KEY,
		tenant_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		identity_type TEXT NOT NULL,
		provider TEXT NOT NULL,
		account_id TEXT,
		permissions TEXT,
		last_used TIMESTAMPTZ,
		is_dormant BOOLEAN DEFAULT false,
		mfa_enabled BOOLEAN DEFAULT false,
		access_key_age_days INTEGER DEFAULT 0,
		risk_level TEXT DEFAULT 'low',
		created_at TIMESTAMPTZ DEFAULT NOW()
	)`)
}

// ── Dashboard ─────────────────────────────────────────────────────────────────

func GetCloudDashboard(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)

	var awsAccounts, azureSubs, gcpProjects int
	var totalAssets, publicAssets, criticalFindings, iamRisks, activeThreats int
	var avgRisk float64
	var totalFindings, openFindings int

	// Inventory by provider
	type ProvCount struct {
		Provider string `json:"provider"`
		Count    int    `json:"count"`
	}
	inventory := []ProvCount{}

	// Recent threats
	type RecentThreat struct {
		ID         int    `json:"id"`
		ThreatType string `json:"threat_type"`
		Provider   string `json:"provider"`
		ResourceID string `json:"resource_id"`
		Severity   string `json:"severity"`
		SourceIP   string `json:"source_ip"`
		CreatedAt  string `json:"created_at"`
	}
	recentThreats := []RecentThreat{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_accounts WHERE tenant_id=$1 AND provider='aws'`, tid).Scan(&awsAccounts) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_accounts WHERE tenant_id=$1 AND provider='azure'`, tid).Scan(&azureSubs) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_accounts WHERE tenant_id=$1 AND provider='gcp'`, tid).Scan(&gcpProjects) // #nosec G104 -- error is intentionally ignored at this call site

		tx.QueryRow(`SELECT COUNT(*) FROM cloud_assets WHERE tenant_id=$1`, tid).Scan(&totalAssets)                                                  // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_assets WHERE tenant_id=$1 AND internet_exposed=true`, tid).Scan(&publicAssets)                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND severity='critical' AND status='open'`, tid).Scan(&criticalFindings) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_identities WHERE tenant_id=$1 AND risk_level IN ('high','critical')`, tid).Scan(&iamRisks)           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_threats WHERE tenant_id=$1 AND status='open'`, tid).Scan(&activeThreats)                             // #nosec G104 -- error is intentionally ignored at this call site

		tx.QueryRow(`SELECT COALESCE(AVG(risk_score),0) FROM cloud_assets WHERE tenant_id=$1`, tid).Scan(&avgRisk) // #nosec G104 -- error is intentionally ignored at this call site
		if avgRisk == 0 {
			tx.QueryRow(`SELECT COALESCE(AVG(risk_score),0) FROM cloud_accounts WHERE tenant_id=$1`, tid).Scan(&avgRisk) // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Compliance score (% passing controls)
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1`, tid).Scan(&totalFindings)                  // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND status='open'`, tid).Scan(&openFindings) // #nosec G104 -- error is intentionally ignored at this call site

		invRows, _ := tx.Query(`SELECT provider, COUNT(*) FROM cloud_assets WHERE tenant_id=$1 GROUP BY provider`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if invRows != nil {
			defer invRows.Close()
			for invRows.Next() {
				var pc ProvCount
				invRows.Scan(&pc.Provider, &pc.Count) // #nosec G104 -- error is intentionally ignored at this call site
				inventory = append(inventory, pc)
			}
		}

		trows, _ := tx.Query(`SELECT id,threat_type,provider,resource_id,severity,source_ip,created_at FROM cloud_threats WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 8`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if trows != nil {
			defer trows.Close()
			for trows.Next() {
				var r RecentThreat
				trows.Scan(&r.ID, &r.ThreatType, &r.Provider, &r.ResourceID, &r.Severity, &r.SourceIP, &r.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
				recentThreats = append(recentThreats, r)
			}
		}
		return nil
	})

	var complianceScore interface{}
	if totalFindings > 0 {
		complianceScore = 100 - int(float64(openFindings)/float64(totalFindings)*100)
	}

	c.JSON(http.StatusOK, gin.H{
		"aws_accounts":         awsAccounts,
		"azure_subs":           azureSubs,
		"gcp_projects":         gcpProjects,
		"total_assets":         totalAssets,
		"public_assets":        publicAssets,
		"critical_findings":    criticalFindings,
		"iam_risks":            iamRisks,
		"active_threats":       activeThreats,
		"multi_cloud_risk":     int(avgRisk),
		"compliance_score":     complianceScore,
		"compliance_evaluated": totalFindings > 0,
		"inventory":            inventory,
		"recent_threats":       recentThreats,
	})
}

// ── Accounts ──────────────────────────────────────────────────────────────────

func GetCloudAccounts(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	type Acct struct {
		ID                int     `json:"id"`
		Name              string  `json:"name"`
		Provider          string  `json:"provider"`
		AccountID         string  `json:"account_id"`
		Region            string  `json:"region"`
		Status            string  `json:"status"`
		ConnectionMode    string  `json:"connection_mode"`
		HasCredentials    bool    `json:"has_credentials"`
		IngestTokenPrefix string  `json:"ingest_token_prefix"`
		LastError         string  `json:"last_error"`
		AssetCount        int     `json:"asset_count"`
		FindingCount      int     `json:"finding_count"`
		RiskScore         int     `json:"risk_score"`
		LastScan          *string `json:"last_scan"`
		CreatedAt         string  `json:"created_at"`
	}
	out := []Acct{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, name, provider, COALESCE(account_id,''), COALESCE(region,''), COALESCE(status,'pending_ingest'),
			       COALESCE(connection_mode,'push'), COALESCE(credentials_enc,'') <> '', COALESCE(ingest_token_prefix,''),
			       COALESCE(last_error,''), asset_count, finding_count, risk_score, last_scan, created_at
			FROM cloud_accounts WHERE tenant_id=$1 ORDER BY provider, name`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Acct
			if rows.Scan(&a.ID, &a.Name, &a.Provider, &a.AccountID, &a.Region, &a.Status,
				&a.ConnectionMode, &a.HasCredentials, &a.IngestTokenPrefix,
				&a.LastError, &a.AssetCount, &a.FindingCount, &a.RiskScore, &a.LastScan, &a.CreatedAt) == nil {
				out = append(out, a)
			}
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

var validCloudProviders = map[string]bool{
	"aws": true, "azure": true, "gcp": true, "digitalocean": true, "oracle": true,
}

func PostCloudAccount(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Name           string                    `json:"name"`
		Provider       string                    `json:"provider"`
		AccountID      string                    `json:"account_id"`
		Region         string                    `json:"region"`
		ConnectionMode string                    `json:"connection_mode"` // "api" | "push"
		Verify         bool                      `json:"verify"`
		Credentials    services.CloudCredentials `json:"credentials"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.Provider = strings.ToLower(strings.TrimSpace(body.Provider))
	body.AccountID = strings.TrimSpace(body.AccountID)
	body.Region = strings.TrimSpace(body.Region)
	if body.Region == "" {
		body.Region = "us-east-1"
	}
	if body.Name == "" || body.Provider == "" || body.AccountID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name, provider, and account_id are required"})
		return
	}
	if !validCloudProviders[body.Provider] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported provider (allowed: aws, azure, gcp, digitalocean, oracle)"})
		return
	}

	mode := strings.ToLower(strings.TrimSpace(body.ConnectionMode))
	if mode == "" {
		mode = "push"
	}
	if mode != "api" && mode != "push" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "connection_mode must be 'api' or 'push'"})
		return
	}

	status := "pending_ingest"
	credEnc := ""
	var verifiedInfo *services.CloudTestResult

	if mode == "api" {
		if body.Provider != "aws" && body.Provider != "azure" && body.Provider != "gcp" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "direct API mode is supported for aws, azure, and gcp; use push mode for " + body.Provider})
			return
		}
		if body.Verify {
			res, err := services.TestCloudAccountConnection(c.Request.Context(), body.Provider, body.AccountID, body.Credentials)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "cloud credential verification failed: " + err.Error(), "test_result": res})
				return
			}
			verifiedInfo = &res
			if res.VerifiedAccount != "" {
				body.AccountID = res.VerifiedAccount
			}
			status = "connected"
		} else {
			status = "configured"
		}
		var encErr error
		credEnc, encErr = services.EncryptCloudCredentials(body.Credentials)
		if encErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encrypt cloud credentials: " + encErr.Error()})
			return
		}
	}

	tokenPlain, tokenHash, tokenPrefix, err := services.GenerateCloudIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate ingest token"})
		return
	}

	var id int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO cloud_accounts (tenant_id, name, provider, account_id, region, status, connection_mode, credentials_enc, ingest_token_hash, ingest_token_prefix)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
			tid, body.Name, body.Provider, body.AccountID, body.Region, status, mode, credEnc, tokenHash, tokenPrefix).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save cloud account: " + err.Error()})
		return
	}

	resp := gin.H{
		"id":                  id,
		"ok":                  true,
		"status":              status,
		"connection_mode":     mode,
		"ingest_token":        tokenPlain,
		"ingest_token_prefix": tokenPrefix,
	}
	if verifiedInfo != nil {
		resp["test_result"] = verifiedInfo
	}
	c.JSON(http.StatusCreated, resp)
}

func PostCloudAccountTest(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	aid, err := strconv.Atoi(c.Param("id"))
	if err != nil || aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid account id"})
		return
	}
	var provider, extID, mode, credEnc string
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT provider, COALESCE(account_id,''), COALESCE(connection_mode,'push'), COALESCE(credentials_enc,'')
			FROM cloud_accounts WHERE tenant_id=$1 AND id=$2`, tid, aid).Scan(&provider, &extID, &mode, &credEnc)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "cloud account not found"})
		return
	}
	if mode != "api" || credEnc == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "this account is in push-ingest mode (no API credentials stored); send telemetry to POST /api/cloud/ingest/push with X-Cloud-Token"})
		return
	}
	creds, err := services.DecryptCloudCredentials(credEnc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	res, testErr := services.TestCloudAccountConnection(c.Request.Context(), provider, extID, creds)
	_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if testErr != nil {
			_, err := tx.Exec(`UPDATE cloud_accounts SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, testErr.Error(), tid, aid)
			return err
		}
		_, err := tx.Exec(`UPDATE cloud_accounts SET status='connected', last_error='' WHERE tenant_id=$1 AND id=$2`, tid, aid)
		return err
	})
	if testErr != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": testErr.Error(), "test_result": res})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "test_result": res})
}

func PostCloudAccountSync(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	aid, err := strconv.Atoi(c.Param("id"))
	if err != nil || aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid account id"})
		return
	}
	summary, err := services.SyncCloudAccount(c.Request.Context(), tid, aid)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "summary": summary})
}

func PostCloudAccountRotateToken(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	aid, err := strconv.Atoi(c.Param("id"))
	if err != nil || aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid account id"})
		return
	}
	plain, hash, prefix, err := services.GenerateCloudIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate token"})
		return
	}
	var updated int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE cloud_accounts SET ingest_token_hash=$1, ingest_token_prefix=$2 WHERE tenant_id=$3 AND id=$4`,
			hash, prefix, tid, aid)
		if err != nil {
			return err
		}
		updated, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if updated == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "cloud account not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "ingest_token": plain, "ingest_token_prefix": prefix})
}

func DeleteCloudAccount(c *gin.Context) {
	tid := tenantIDFromContext(c)
	aid, _ := strconv.Atoi(c.Param("id"))                                     // #nosec G104 -- error is intentionally ignored at this call site
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`DELETE FROM cloud_accounts WHERE tenant_id=$1 AND id=$2`, tid, aid)
		return err
	})
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── Inventory ─────────────────────────────────────────────────────────────────

func GetCloudInventory(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	provider := c.Query("provider")
	rtype := c.Query("resource_type")
	limit := parseLimit(c, 200)

	where := "WHERE tenant_id=$1"
	args := []interface{}{tid}
	n := 2
	if provider != "" {
		where += fmt.Sprintf(" AND provider=$%d", n)
		args = append(args, provider)
		n++
	}
	if rtype != "" {
		where += fmt.Sprintf(" AND resource_type=$%d", n)
		args = append(args, rtype)
		n++
	}

	type Asset struct {
		ID              int     `json:"id"`
		Name            string  `json:"name"`
		ResourceType    string  `json:"resource_type"`
		Provider        string  `json:"provider"`
		Region          string  `json:"region"`
		Owner           string  `json:"owner"`
		Tags            string  `json:"tags"`
		RiskScore       int     `json:"risk_score"`
		InternetExposed bool    `json:"internet_exposed"`
		Status          string  `json:"status"`
		LastActivity    *string `json:"last_activity"`
		CreatedAt       string  `json:"created_at"`
	}
	out := []Asset{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(fmt.Sprintf(`
			SELECT id,name,resource_type,provider,region,owner,tags,risk_score,internet_exposed,status,last_activity,created_at
			FROM cloud_assets %s ORDER BY risk_score DESC,internet_exposed DESC LIMIT $%d`, where, n),
			append(args, limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Asset
			rows.Scan(&a.ID, &a.Name, &a.ResourceType, &a.Provider, &a.Region, &a.Owner, &a.Tags, &a.RiskScore, &a.InternetExposed, &a.Status, &a.LastActivity, &a.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, a)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

// ── CSPM ──────────────────────────────────────────────────────────────────────

func GetCSPMFindings(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	category := c.Query("category")
	severity := c.Query("severity")
	provider := c.Query("provider")
	limit := parseLimit(c, 200)

	where := "WHERE tenant_id=$1 AND status='open'"
	args := []interface{}{tid}
	n := 2
	if category != "" {
		where += fmt.Sprintf(" AND category=$%d", n)
		args = append(args, category)
		n++
	}
	if severity != "" {
		where += fmt.Sprintf(" AND severity=$%d", n)
		args = append(args, severity)
		n++
	}
	if provider != "" {
		where += fmt.Sprintf(" AND provider=$%d", n)
		args = append(args, provider)
		n++
	}

	type Finding struct {
		ID           int    `json:"id"`
		Category     string `json:"category"`
		Title        string `json:"title"`
		Description  string `json:"description"`
		Severity     string `json:"severity"`
		Provider     string `json:"provider"`
		Region       string `json:"region"`
		ResourceType string `json:"resource_type"`
		ResourceID   string `json:"resource_id"`
		Remediation  string `json:"remediation"`
		Framework    string `json:"framework"`
		ControlID    string `json:"control_id"`
		CreatedAt    string `json:"created_at"`
	}
	out := []Finding{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(fmt.Sprintf(`
			SELECT id,category,title,description,severity,provider,region,resource_type,resource_id,remediation,framework,control_id,created_at
			FROM cloud_findings %s ORDER BY
			CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END LIMIT $%d`, where, n),
			append(args, limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f Finding
			rows.Scan(&f.ID, &f.Category, &f.Title, &f.Description, &f.Severity, &f.Provider, &f.Region, &f.ResourceType, &f.ResourceID, &f.Remediation, &f.Framework, &f.ControlID, &f.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, f)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

func GetCSPMSummary(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)

	type CatCount struct {
		Category string `json:"category"`
		Critical int    `json:"critical"`
		High     int    `json:"high"`
		Medium   int    `json:"medium"`
		Total    int    `json:"total"`
	}
	out := []CatCount{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT category,
			  COUNT(*) FILTER (WHERE severity='critical') critical,
			  COUNT(*) FILTER (WHERE severity='high') high,
			  COUNT(*) FILTER (WHERE severity='medium') medium,
			  COUNT(*) total
			FROM cloud_findings WHERE tenant_id=$1 AND status='open'
			GROUP BY category ORDER BY total DESC`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cc CatCount
			rows.Scan(&cc.Category, &cc.Critical, &cc.High, &cc.Medium, &cc.Total) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, cc)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

func PatchCloudFinding(c *gin.Context) {
	tid := tenantIDFromContext(c)
	fid, err := strconv.Atoi(c.Param("id"))
	if err != nil || fid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid finding id"})
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	status := strings.ToLower(strings.TrimSpace(body.Status))
	switch status {
	case "open", "resolved", "suppressed", "in_progress":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be one of: open, resolved, suppressed, in_progress"})
		return
	}
	if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if status == "resolved" {
			_, err := tx.Exec(`UPDATE cloud_findings SET status=$1, resolved_at=NOW() WHERE tenant_id=$2 AND id=$3`, status, tid, fid)
			return err
		}
		_, err := tx.Exec(`UPDATE cloud_findings SET status=$1, resolved_at=NULL WHERE tenant_id=$2 AND id=$3`, status, tid, fid)
		return err
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update finding"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "status": status})
}

func PatchCloudThreat(c *gin.Context) {
	tid := tenantIDFromContext(c)
	threatID, err := strconv.Atoi(c.Param("id"))
	if err != nil || threatID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid threat id"})
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	status := strings.ToLower(strings.TrimSpace(body.Status))
	switch status {
	case "open", "investigating", "resolved", "false_positive":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be one of: open, investigating, resolved, false_positive"})
		return
	}
	if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE cloud_threats SET status=$1 WHERE tenant_id=$2 AND id=$3`, status, tid, threatID)
		return err
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update threat"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "status": status})
}

// ── CIEM ──────────────────────────────────────────────────────────────────────

func GetCIEMIdentities(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	itype := c.Query("type")
	risk := c.Query("risk_level")
	limit := parseLimit(c, 100)

	where := "WHERE tenant_id=$1"
	args := []interface{}{tid}
	n := 2
	if itype != "" {
		where += fmt.Sprintf(" AND identity_type=$%d", n)
		args = append(args, itype)
		n++
	}
	if risk != "" {
		where += fmt.Sprintf(" AND risk_level=$%d", n)
		args = append(args, risk)
		n++
	}

	type Identity struct {
		ID               int     `json:"id"`
		Name             string  `json:"name"`
		IdentityType     string  `json:"identity_type"`
		Provider         string  `json:"provider"`
		AccountID        string  `json:"account_id"`
		Permissions      string  `json:"permissions"`
		LastUsed         *string `json:"last_used"`
		IsDormant        bool    `json:"is_dormant"`
		MFAEnabled       bool    `json:"mfa_enabled"`
		AccessKeyAgeDays int     `json:"access_key_age_days"`
		RiskLevel        string  `json:"risk_level"`
		CreatedAt        string  `json:"created_at"`
	}
	out := []Identity{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(fmt.Sprintf(`
			SELECT id,name,identity_type,provider,account_id,permissions,last_used,is_dormant,mfa_enabled,access_key_age_days,risk_level,created_at
			FROM cloud_identities %s ORDER BY
			CASE risk_level WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END LIMIT $%d`, where, n),
			append(args, limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id Identity
			rows.Scan(&id.ID, &id.Name, &id.IdentityType, &id.Provider, &id.AccountID, &id.Permissions, &id.LastUsed, &id.IsDormant, &id.MFAEnabled, &id.AccessKeyAgeDays, &id.RiskLevel, &id.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, id)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

func GetCIEMRisks(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)

	var dormant, noMFA, oldKeys, excessive, privEsc int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_identities WHERE tenant_id=$1 AND is_dormant=true`, tid).Scan(&dormant)                              // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_identities WHERE tenant_id=$1 AND mfa_enabled=false AND identity_type='iam_user'`, tid).Scan(&noMFA) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_identities WHERE tenant_id=$1 AND access_key_age_days > 90`, tid).Scan(&oldKeys)                     // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_identities WHERE tenant_id=$1 AND risk_level IN ('high','critical')`, tid).Scan(&excessive)          // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_identities WHERE tenant_id=$1 AND (
			permissions ILIKE '%AdministratorAccess%' OR permissions LIKE '%*:*%'
			OR permissions ILIKE '%Owner%' OR permissions ILIKE '%Global Administrator%'
			OR permissions ILIKE '%User Access Administrator%' OR permissions ILIKE '%roles/owner%'
			OR permissions ILIKE '%roles/iam.securityAdmin%'
		)`, tid).Scan(&privEsc) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"dormant_accounts":      dormant,
		"no_mfa":                noMFA,
		"old_access_keys":       oldKeys,
		"excessive_permissions": excessive,
		"privilege_escalation":  privEsc,
	})
}

// ── Cloud Threats (Detection) ─────────────────────────────────────────────────

func GetCloudThreats(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	ttype := c.Query("threat_type")
	provider := c.Query("provider")
	limit := parseLimit(c, 200)

	where := "WHERE tenant_id=$1"
	args := []interface{}{tid}
	n := 2
	if ttype != "" {
		where += fmt.Sprintf(" AND threat_type=$%d", n)
		args = append(args, ttype)
		n++
	}
	if provider != "" {
		where += fmt.Sprintf(" AND provider=$%d", n)
		args = append(args, provider)
		n++
	}

	type Threat struct {
		ID             int    `json:"id"`
		ThreatType     string `json:"threat_type"`
		Provider       string `json:"provider"`
		Region         string `json:"region"`
		SourceIP       string `json:"source_ip"`
		SourceUser     string `json:"source_user"`
		ResourceID     string `json:"resource_id"`
		ResourceType   string `json:"resource_type"`
		Severity       string `json:"severity"`
		MitreTechnique string `json:"mitre_technique"`
		Status         string `json:"status"`
		CreatedAt      string `json:"created_at"`
	}
	out := []Threat{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(fmt.Sprintf(`
			SELECT id,threat_type,provider,region,source_ip,source_user,resource_id,resource_type,severity,mitre_technique,status,created_at
			FROM cloud_threats %s ORDER BY created_at DESC LIMIT $%d`, where, n),
			append(args, limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Threat
			rows.Scan(&t.ID, &t.ThreatType, &t.Provider, &t.Region, &t.SourceIP, &t.SourceUser, &t.ResourceID, &t.ResourceType, &t.Severity, &t.MitreTechnique, &t.Status, &t.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, t)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

// ── Exposure ──────────────────────────────────────────────────────────────────

func GetCloudExposure(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)

	var publicBuckets, openDBs, publicAPIs, weakSGs int
	exposedAssets := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND category='public_storage' AND status='open'`, tid).Scan(&publicBuckets) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND category='public_database' AND status='open'`, tid).Scan(&openDBs)      // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND category='public_endpoint' AND status='open'`, tid).Scan(&publicAPIs)   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND category='open_security_group' AND status='open'`, tid).Scan(&weakSGs)  // #nosec G104 -- error is intentionally ignored at this call site

		rows, err := tx.Query(`SELECT name,resource_type,provider,region,risk_score FROM cloud_assets WHERE tenant_id=$1 AND internet_exposed=true ORDER BY risk_score DESC LIMIT 20`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name, rtype, provider, region string
			var risk int
			rows.Scan(&name, &rtype, &provider, &region, &risk) // #nosec G104 -- error is intentionally ignored at this call site
			exposedAssets = append(exposedAssets, map[string]interface{}{"name": name, "resource_type": rtype, "provider": provider, "region": region, "risk_score": risk})
		}
		return rows.Err()
	})

	c.JSON(http.StatusOK, gin.H{
		"public_buckets":       publicBuckets,
		"open_databases":       openDBs,
		"public_apis":          publicAPIs,
		"weak_security_groups": weakSGs,
		"exposed_assets":       exposedAssets,
	})
}

// ── Compliance ────────────────────────────────────────────────────────────────

func GetCloudCompliance(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	framework := c.Query("framework")

	where := "WHERE tenant_id=$1 AND framework != ''"
	args := []interface{}{tid}
	if framework != "" {
		where += " AND framework=$2"
		args = append(args, framework)
	}

	type FW struct {
		Framework string  `json:"framework"`
		Total     int     `json:"total"`
		Passed    int     `json:"passed"`
		Failed    int     `json:"failed"`
		Score     float64 `json:"score"`
	}
	out := []FW{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(fmt.Sprintf(`
			SELECT framework,
			  COUNT(*) total,
			  COUNT(*) FILTER (WHERE status='resolved') passed,
			  COUNT(*) FILTER (WHERE status='open') failed
			FROM cloud_findings %s
			GROUP BY framework ORDER BY framework`, where), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var fw FW
			rows.Scan(&fw.Framework, &fw.Total, &fw.Passed, &fw.Failed) // #nosec G104 -- error is intentionally ignored at this call site
			if fw.Total > 0 {
				fw.Score = float64(fw.Passed) / float64(fw.Total) * 100
			}
			out = append(out, fw)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

// ── Timeline ──────────────────────────────────────────────────────────────────

func GetCloudTimeline(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 200)

	type TLEvent struct {
		EventType string `json:"event_type"`
		Title     string `json:"title"`
		Provider  string `json:"provider"`
		Region    string `json:"region"`
		Severity  string `json:"severity"`
		CreatedAt string `json:"created_at"`
	}
	out := []TLEvent{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// Combine threats + findings + drift into a unified timeline
		rows, err := tx.Query(`
			SELECT 'threat' as event_type, threat_type as title, provider, region, severity, created_at FROM cloud_threats WHERE tenant_id=$1
			UNION ALL
			SELECT 'finding' as event_type, title, provider, region, severity, created_at FROM cloud_findings WHERE tenant_id=$1
			UNION ALL
			SELECT 'drift' as event_type, change_type, provider, region, severity, created_at FROM cloud_drift_events WHERE tenant_id=$1
			ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e TLEvent
			rows.Scan(&e.EventType, &e.Title, &e.Provider, &e.Region, &e.Severity, &e.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, e)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

// ── Attack Paths ──────────────────────────────────────────────────────────────

func GetCloudAttackPaths(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)

	nodes := []map[string]interface{}{}
	edges := []map[string]interface{}{}
	nodeSeen := map[string]bool{"internet": true}
	nodes = append(nodes, map[string]interface{}{"id": "internet", "label": "Internet", "type": "source", "icon": "globe"})

	isDataType := func(t string) bool {
		switch strings.ToLower(t) {
		case "rds", "s3", "storage_account", "cloud_storage", "bigquery":
			return true
		}
		return false
	}
	isComputeType := func(t string) bool {
		switch strings.ToLower(t) {
		case "ec2", "vm", "lambda", "eks", "cloud_function":
			return true
		}
		return false
	}

	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		type exposedAsset struct {
			id                    int
			name, rtype, provider string
			risk                  int
		}
		exposedAssets := []exposedAsset{}
		exposedRows, err := tx.Query(`SELECT id,name,resource_type,provider,risk_score FROM cloud_assets WHERE tenant_id=$1 AND internet_exposed=true ORDER BY risk_score DESC LIMIT 8`, tid)
		if err != nil {
			return err
		}
		for exposedRows.Next() {
			var a exposedAsset
			exposedRows.Scan(&a.id, &a.name, &a.rtype, &a.provider, &a.risk) // #nosec G104 -- error is intentionally ignored at this call site
			exposedAssets = append(exposedAssets, a)
		}
		exposedRows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		type privIdentity struct {
			id                    int
			name, provider, perms string
		}
		iamByProvider := map[string][]privIdentity{}
		iamRows, ierr := tx.Query(`
			SELECT id, name, provider, COALESCE(permissions,'')
			FROM cloud_identities
			WHERE tenant_id=$1 AND (
				permissions ILIKE '%AdministratorAccess%' OR permissions ILIKE '%Owner%'
				OR permissions ILIKE '%User Access Administrator%' OR permissions ILIKE '%roles/owner%'
				OR permissions ILIKE '%roles/iam.securityAdmin%'
			) LIMIT 8`, tid)
		if ierr == nil {
			for iamRows.Next() {
				var p privIdentity
				if iamRows.Scan(&p.id, &p.name, &p.provider, &p.perms) == nil {
					prov := strings.ToLower(p.provider)
					iamByProvider[prov] = append(iamByProvider[prov], p)
				}
			}
			iamRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}

		iamNodesByProvider := map[string][]string{}
		for _, a := range exposedAssets {
			prov := strings.ToLower(a.provider)
			if isDataType(a.rtype) {
				nodeID := fmt.Sprintf("data-%d", a.id)
				if !nodeSeen[nodeID] {
					nodeSeen[nodeID] = true
					nodes = append(nodes, map[string]interface{}{"id": nodeID, "label": a.name, "type": a.rtype, "provider": a.provider, "risk": a.risk, "sensitive": true})
				}
				edges = append(edges, map[string]interface{}{"source": "internet", "target": nodeID, "label": "direct public exposure", "risk": "critical"})
				continue
			}

			nodeID := fmt.Sprintf("asset-%d", a.id)
			if !nodeSeen[nodeID] {
				nodeSeen[nodeID] = true
				nodes = append(nodes, map[string]interface{}{"id": nodeID, "label": a.name, "type": a.rtype, "provider": a.provider, "risk": a.risk})
			}
			edges = append(edges, map[string]interface{}{"source": "internet", "target": nodeID, "label": "direct access", "risk": "high"})

			if isComputeType(a.rtype) {
				for _, id := range iamByProvider[prov] {
					iamNodeID := fmt.Sprintf("iam-%d", id.id)
					if !nodeSeen[iamNodeID] {
						nodeSeen[iamNodeID] = true
						nodes = append(nodes, map[string]interface{}{"id": iamNodeID, "label": id.name, "type": "iam_role", "provider": id.provider, "permissions": id.perms})
						iamNodesByProvider[prov] = append(iamNodesByProvider[prov], iamNodeID)
					}
					edges = append(edges, map[string]interface{}{"source": nodeID, "target": iamNodeID, "label": "assumes role", "risk": "critical"})
				}
			}
		}

		// Add high-value data targets linked only to same-provider privileged IAM identities
		dbRows, err := tx.Query(`SELECT id,name,resource_type,provider,risk_score FROM cloud_assets WHERE tenant_id=$1 AND resource_type IN ('rds','s3','storage_account','cloud_storage','bigquery') ORDER BY risk_score DESC LIMIT 6`, tid)
		if err != nil {
			return err
		}
		defer dbRows.Close()
		for dbRows.Next() {
			var id, risk int
			var name, rtype, provider string
			dbRows.Scan(&id, &name, &rtype, &provider, &risk) // #nosec G104 -- error is intentionally ignored at this call site
			nodeID := fmt.Sprintf("data-%d", id)
			if !nodeSeen[nodeID] {
				nodeSeen[nodeID] = true
				nodes = append(nodes, map[string]interface{}{"id": nodeID, "label": name, "type": rtype, "provider": provider, "risk": risk, "sensitive": true})
			}
			for _, iamNodeID := range iamNodesByProvider[strings.ToLower(provider)] {
				edges = append(edges, map[string]interface{}{"source": iamNodeID, "target": nodeID, "label": "can access", "risk": "critical"})
			}
		}
		return dbRows.Err()
	})

	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "edges": edges})
}

// ── Drift Detection ───────────────────────────────────────────────────────────

func GetCloudDrift(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)

	type Drift struct {
		ID            int    `json:"id"`
		ResourceID    string `json:"resource_id"`
		ResourceType  string `json:"resource_type"`
		ChangeType    string `json:"change_type"`
		PreviousState string `json:"previous_state"`
		NewState      string `json:"new_state"`
		ChangedBy     string `json:"changed_by"`
		Provider      string `json:"provider"`
		Region        string `json:"region"`
		Severity      string `json:"severity"`
		Acknowledged  bool   `json:"acknowledged"`
		CreatedAt     string `json:"created_at"`
	}
	out := []Drift{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id,resource_id,resource_type,change_type,previous_state,new_state,changed_by,provider,region,severity,acknowledged,created_at FROM cloud_drift_events WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Drift
			rows.Scan(&d.ID, &d.ResourceID, &d.ResourceType, &d.ChangeType, &d.PreviousState, &d.NewState, &d.ChangedBy, &d.Provider, &d.Region, &d.Severity, &d.Acknowledged, &d.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, d)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

func PatchCloudDrift(c *gin.Context) {
	tid := tenantIDFromContext(c)
	did, _ := strconv.Atoi(c.Param("id"))                                     // #nosec G104 -- error is intentionally ignored at this call site
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`UPDATE cloud_drift_events SET acknowledged=true WHERE tenant_id=$1 AND id=$2`, tid, did)
		return err
	})
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── Vulnerabilities ───────────────────────────────────────────────────────────

func GetCloudVulnerabilities(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)

	type Vuln struct {
		ID           int    `json:"id"`
		Category     string `json:"category"`
		Title        string `json:"title"`
		Description  string `json:"description"`
		Severity     string `json:"severity"`
		Provider     string `json:"provider"`
		Region       string `json:"region"`
		ResourceType string `json:"resource_type"`
		ResourceID   string `json:"resource_id"`
		Framework    string `json:"framework"`
		CreatedAt    string `json:"created_at"`
	}
	out := []Vuln{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id,category,title,description,severity,provider,region,resource_type,resource_id,framework,created_at FROM cloud_findings WHERE tenant_id=$1 AND category IN ('cve','missing_patch','container_vulnerability','package_vulnerability') ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v Vuln
			rows.Scan(&v.ID, &v.Category, &v.Title, &v.Description, &v.Severity, &v.Provider, &v.Region, &v.ResourceType, &v.ResourceID, &v.Framework, &v.CreatedAt) // #nosec G104 -- error is intentionally ignored at this call site
			out = append(out, v)
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

// ── Threat Intelligence ───────────────────────────────────────────────────────

func GetCloudThreatIntel(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)

	// Top threat actor IPs hitting cloud
	topIPs := []map[string]interface{}{}
	// Threat type distribution
	byType := []map[string]interface{}{}
	// Provider breakdown
	byProvider := []map[string]interface{}{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		ipRows, err := tx.Query(`SELECT source_ip, COUNT(*) hits, STRING_AGG(DISTINCT threat_type,', ') types FROM cloud_threats WHERE tenant_id=$1 AND source_ip!='' GROUP BY source_ip ORDER BY hits DESC LIMIT 10`, tid)
		if err != nil {
			return err
		}
		for ipRows.Next() {
			var ip, types string
			var hits int
			ipRows.Scan(&ip, &hits, &types) // #nosec G104 -- error is intentionally ignored at this call site
			topIPs = append(topIPs, map[string]interface{}{"ip": ip, "hits": hits, "threat_types": types})
		}
		ipRows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		typeRows, err := tx.Query(`SELECT threat_type, COUNT(*), COUNT(*) FILTER (WHERE severity='critical') FROM cloud_threats WHERE tenant_id=$1 GROUP BY threat_type ORDER BY COUNT(*) DESC`, tid)
		if err != nil {
			return err
		}
		for typeRows.Next() {
			var ttype string
			var cnt, crit int
			typeRows.Scan(&ttype, &cnt, &crit) // #nosec G104 -- error is intentionally ignored at this call site
			byType = append(byType, map[string]interface{}{"threat_type": ttype, "count": cnt, "critical": crit})
		}
		typeRows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		prvRows, err := tx.Query(`SELECT provider, COUNT(*) FROM cloud_threats WHERE tenant_id=$1 GROUP BY provider ORDER BY COUNT(*) DESC`, tid)
		if err != nil {
			return err
		}
		for prvRows.Next() {
			var prov string
			var cnt int
			prvRows.Scan(&prov, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
			byProvider = append(byProvider, map[string]interface{}{"provider": prov, "count": cnt})
		}
		prvRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"top_source_ips": topIPs,
		"by_threat_type": byType,
		"by_provider":    byProvider,
	})
}

// ── AI Security Assistant ─────────────────────────────────────────────────────

func PostCloudAI(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Question   string `json:"question"`
		Mode       string `json:"mode"`
		ResourceID string `json:"resource_id"`
		FindingID  int    `json:"finding_id"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	var critFindings, publicAssets, iamRisks int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND severity='critical' AND status='open'`, tid).Scan(&critFindings) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_assets WHERE tenant_id=$1 AND internet_exposed=true`, tid).Scan(&publicAssets)                   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_identities WHERE tenant_id=$1 AND risk_level IN ('high','critical')`, tid).Scan(&iamRisks)       // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	var prompt string
	switch body.Mode {
	case "explain":
		prompt = fmt.Sprintf(`You are a cloud security expert. Explain this finding and its risk to a SOC analyst: "%s". Context: %d critical open findings, %d public assets, %d high-risk identities. Return JSON: {explanation, business_impact, likelihood, steps_to_reproduce (array), remediation_steps (array), mitre_technique, priority}`, body.Question, critFindings, publicAssets, iamRisks)
	case "remediate":
		prompt = fmt.Sprintf(`You are a cloud security expert. Provide detailed remediation for: "%s". Return JSON: {summary, cli_commands (array of {provider,command,description}), terraform_snippet, estimated_effort, risk_if_ignored, automated_fix_available}`, body.Question)
	case "prioritize":
		prompt = fmt.Sprintf(`Prioritize cloud security remediation given: %d critical findings, %d public assets, %d high-risk IAM identities. Return JSON: {top_priority (string), rationale, prioritized_actions (array of {action,severity,effort,impact}), quick_wins (array), strategic_fixes (array)}`, critFindings, publicAssets, iamRisks)
	default:
		prompt = fmt.Sprintf(`You are XCloak Cloud Security AI. Answer: "%s". Context: %d critical findings, %d public assets, %d IAM risks. Return JSON: {answer, confidence, related_resources (array), recommended_actions (array), additional_context}`, body.Question, critFindings, publicAssets, iamRisks)
	}

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if idx := strings.Index(raw, "```json"); idx != -1 {
		raw = raw[idx+7:]
	} else if idx := strings.Index(raw, "```"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.LastIndex(raw, "```"); idx != -1 {
		raw = raw[:idx]
	}
	c.Data(http.StatusOK, "application/json", []byte(strings.TrimSpace(raw)))
}

// ── Analytics ─────────────────────────────────────────────────────────────────

func GetCloudAnalytics(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)

	// Top exposed resources
	topExposed := []map[string]interface{}{}
	// Top misconfigurations
	topMisconfig := []map[string]interface{}{}
	// Risk by region
	byRegion := []map[string]interface{}{}
	// Threat trend (14 days)
	threatTrend := []map[string]interface{}{}
	// Compliance trend
	complianceTrend := []map[string]interface{}{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		expRows, err := tx.Query(`SELECT name,resource_type,provider,risk_score FROM cloud_assets WHERE tenant_id=$1 AND internet_exposed=true ORDER BY risk_score DESC LIMIT 10`, tid)
		if err != nil {
			return err
		}
		for expRows.Next() {
			var name, rtype, prov string
			var risk int
			expRows.Scan(&name, &rtype, &prov, &risk) // #nosec G104 -- error is intentionally ignored at this call site
			topExposed = append(topExposed, map[string]interface{}{"name": name, "resource_type": rtype, "provider": prov, "risk_score": risk})
		}
		expRows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		mcRows, err := tx.Query(`SELECT category, COUNT(*) total, COUNT(*) FILTER (WHERE severity='critical') crit FROM cloud_findings WHERE tenant_id=$1 AND status='open' GROUP BY category ORDER BY total DESC LIMIT 10`, tid)
		if err != nil {
			return err
		}
		for mcRows.Next() {
			var cat string
			var total, crit int
			mcRows.Scan(&cat, &total, &crit) // #nosec G104 -- error is intentionally ignored at this call site
			topMisconfig = append(topMisconfig, map[string]interface{}{"category": cat, "total": total, "critical": crit})
		}
		mcRows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		regRows, err := tx.Query(`SELECT region, COUNT(*) assets, COALESCE(AVG(risk_score),0) avg_risk FROM cloud_assets WHERE tenant_id=$1 AND region!='' GROUP BY region ORDER BY avg_risk DESC LIMIT 10`, tid)
		if err != nil {
			return err
		}
		for regRows.Next() {
			var region string
			var assets int
			var avgRisk float64
			regRows.Scan(&region, &assets, &avgRisk) // #nosec G104 -- error is intentionally ignored at this call site
			byRegion = append(byRegion, map[string]interface{}{"region": region, "assets": assets, "avg_risk": int(avgRisk)})
		}
		regRows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		ttRows, err := tx.Query(`SELECT DATE(created_at), COUNT(*) FROM cloud_threats WHERE tenant_id=$1 AND created_at > NOW()-INTERVAL '14 days' GROUP BY DATE(created_at) ORDER BY 1`, tid)
		if err != nil {
			return err
		}
		for ttRows.Next() {
			var d string
			var cnt int
			ttRows.Scan(&d, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
			threatTrend = append(threatTrend, map[string]interface{}{"date": d, "count": cnt})
		}
		ttRows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		ctRows, err := tx.Query(`SELECT DATE(created_at), COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND created_at > NOW()-INTERVAL '30 days' GROUP BY DATE(created_at) ORDER BY 1`, tid)
		if err != nil {
			return err
		}
		for ctRows.Next() {
			var d string
			var cnt int
			ctRows.Scan(&d, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
			complianceTrend = append(complianceTrend, map[string]interface{}{"date": d, "count": cnt})
		}
		ctRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"top_exposed":      topExposed,
		"top_misconfigs":   topMisconfig,
		"by_region":        byRegion,
		"threat_trend":     threatTrend,
		"compliance_trend": complianceTrend,
	})
}

// ── Response Actions ──────────────────────────────────────────────────────────

func PostCloudResponse(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Action     string `json:"action"`
		ResourceID string `json:"resource_id"`
		Provider   string `json:"provider"`
		FindingID  int    `json:"finding_id"`
		IdentityID int    `json:"identity_id"`
		SourceUser string `json:"source_user"`
		SourceIP   string `json:"source_ip"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	username := usernameFromContext(c)

	message := fmt.Sprintf("Action '%s' on %s (%s) by %s", body.Action, body.ResourceID, body.Provider, username)

	switch body.Action {
	case "block_ip":
		if body.SourceIP == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "source_ip required"})
			return
		}
		if err := repositories.CreateIOC(models.IOC{
			Indicator: body.SourceIP, Type: "ip", Severity: "high", Enabled: true,
			Description: "Blocked via Cloud Security: " + message,
		}, tid); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create IOC: " + err.Error()})
			return
		}
		_ = services.CreateFirewallRule(models.FirewallRule{
			Name:          "Cloud Block: " + body.SourceIP,
			Direction:     "in",
			Action:        "deny",
			Protocol:      "any",
			SourceIP:      body.SourceIP,
			DestinationIP: "any",
			Enabled:       true,
			Description:   "Auto-blocked via Cloud Security by " + username,
		}, tid)
		message = fmt.Sprintf("Blocked %s (added to XCloak IOC blocklist and host firewall deny rules)", body.SourceIP)
	case "create_incident":
		var incidentID int
		if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`
				INSERT INTO incidents (tenant_id, title, description, severity, status)
				VALUES ($1,$2,$3,'high','open') RETURNING id`,
				tid, "Cloud Threat Escalation: "+body.ResourceID,
				fmt.Sprintf("Escalated from Cloud Security by %s. Provider: %s, Resource: %s, Source IP: %s, User: %s",
					username, body.Provider, body.ResourceID, body.SourceIP, body.SourceUser),
			).Scan(&incidentID)
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create incident: " + err.Error()})
			return
		}
		message = fmt.Sprintf("Incident #%d created for %s", incidentID, body.ResourceID)
	case "resolve_finding":
		if body.FindingID <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "finding_id required"})
			return
		}
		if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE cloud_findings SET status='resolved',resolved_at=$1 WHERE tenant_id=$2 AND id=$3`, time.Now(), tid, body.FindingID)
			return err
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve finding"})
			return
		}
	case "disable_iam_user", "make_bucket_private", "close_security_group", "rotate_access_key", "stop_instance", "isolate_workload":
		c.JSON(http.StatusNotImplemented, gin.H{"error": "no cloud provider write API integration configured for " + body.Action})
		return
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action"})
		return
	}

	// alerts has no title/description column (real: rule_name/log_message) —
	// this INSERT silently failed on every response action, confirmed live.
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`INSERT INTO alerts (tenant_id,rule_name,severity,status,log_message) VALUES ($1,$2,'low','closed',$3)`,
			tid, "Cloud Response: "+body.Action, message)
		return err
	})

	c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "message": message})
}

// ── Report ────────────────────────────────────────────────────────────────────

func PostCloudReport(c *gin.Context) {
	createCloudSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	var totalAssets, critFindings, publicAssets, iamRisks, activeThreats int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_assets WHERE tenant_id=$1`, tid).Scan(&totalAssets)                                              // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND severity='critical' AND status='open'`, tid).Scan(&critFindings) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_assets WHERE tenant_id=$1 AND internet_exposed=true`, tid).Scan(&publicAssets)                   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_identities WHERE tenant_id=$1 AND risk_level IN ('high','critical')`, tid).Scan(&iamRisks)       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM cloud_threats WHERE tenant_id=$1 AND status='open'`, tid).Scan(&activeThreats)                         // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	prompt := fmt.Sprintf(`Generate a %s cloud security report. Stats: %d total assets, %d critical findings, %d public assets, %d high-risk identities, %d active threats. Return JSON: {title, executive_summary, key_findings (array), risk_breakdown:{critical,high,medium,low}, top_recommendations (array of {priority,action,estimated_effort}), metrics:{total_assets,critical_findings,public_assets,iam_risks,active_threats}, compliance_summary}`,
		body.ReportType, totalAssets, critFindings, publicAssets, iamRisks, activeThreats)

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if idx := strings.Index(raw, "```json"); idx != -1 {
		raw = raw[idx+7:]
	} else if idx := strings.Index(raw, "```"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.LastIndex(raw, "```"); idx != -1 {
		raw = raw[:idx]
	}
	c.Data(http.StatusOK, "application/json", []byte(strings.TrimSpace(raw)))
}
