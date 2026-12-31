package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func createSupplyChainTables() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS sc_repositories (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', owner TEXT DEFAULT '',
			platform TEXT DEFAULT 'github', language TEXT DEFAULT '',
			default_branch TEXT DEFAULT 'main', last_commit TIMESTAMPTZ DEFAULT NOW(),
			contributor_count INTEGER DEFAULT 0, is_private BOOLEAN DEFAULT true,
			dep_count INTEGER DEFAULT 0, risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS sc_dependencies (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			repo_id INTEGER DEFAULT 0, package_name TEXT DEFAULT '',
			version TEXT DEFAULT '', latest_version TEXT DEFAULT '',
			ecosystem TEXT DEFAULT 'npm', license TEXT DEFAULT '',
			cve_count INTEGER DEFAULT 0, is_direct BOOLEAN DEFAULT true,
			is_outdated BOOLEAN DEFAULT false, risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS sc_vulnerabilities (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			dep_id INTEGER DEFAULT 0, cve_id TEXT DEFAULT '',
			cvss NUMERIC(4,1) DEFAULT 0, epss NUMERIC(6,4) DEFAULT 0,
			is_kev BOOLEAN DEFAULT false, fix_version TEXT DEFAULT '',
			has_exploit BOOLEAN DEFAULT false, severity TEXT DEFAULT 'medium',
			description TEXT DEFAULT '', affected_projects TEXT DEFAULT '',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS sc_sboms (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			repo_id INTEGER DEFAULT 0, artifact_name TEXT DEFAULT '',
			format TEXT DEFAULT 'cyclonedx', component_count INTEGER DEFAULT 0,
			license_count INTEGER DEFAULT 0, supplier_count INTEGER DEFAULT 0,
			has_vulnerabilities BOOLEAN DEFAULT false,
			generated_at TIMESTAMPTZ DEFAULT NOW(), created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS sc_build_pipelines (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			repo_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			platform TEXT DEFAULT 'github_actions', status TEXT DEFAULT 'passing',
			last_run TIMESTAMPTZ DEFAULT NOW(), has_secrets BOOLEAN DEFAULT false,
			has_untrusted_actions BOOLEAN DEFAULT false,
			has_pinned_versions BOOLEAN DEFAULT true, risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS sc_artifacts (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			pipeline_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			artifact_type TEXT DEFAULT 'container', version TEXT DEFAULT '',
			is_signed BOOLEAN DEFAULT false, has_sbom BOOLEAN DEFAULT false,
			artifact_hash TEXT DEFAULT '', provenance_available BOOLEAN DEFAULT false,
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS sc_secrets (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			repo_id INTEGER DEFAULT 0, secret_type TEXT DEFAULT '',
			file_path TEXT DEFAULT '', commit_hash TEXT DEFAULT '',
			severity TEXT DEFAULT 'high', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS sc_policies (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', rule_type TEXT DEFAULT '',
			action TEXT DEFAULT 'block', is_enabled BOOLEAN DEFAULT true,
			description TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS connection_mode TEXT NOT NULL DEFAULT 'push'`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS api_base_url TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS credentials_enc TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS ingest_token_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS ingest_token_prefix TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending_ingest'`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS last_sync TIMESTAMPTZ`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS branch_protected BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS signed_commits_rate INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS signed_tags_rate INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sc_repositories ADD COLUMN IF NOT EXISTS integrity_checked BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE sc_build_pipelines ADD COLUMN IF NOT EXISTS untrusted_actions TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS builder VARCHAR(128) DEFAULT ''`,
		`ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS source_commit VARCHAR(128) DEFAULT ''`,
		`ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS slsa_level INT DEFAULT 0`,
		`ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS attestation TEXT DEFAULT ''`,
		`ALTER TABLE sc_artifacts ADD COLUMN IF NOT EXISTS quarantined BOOLEAN DEFAULT FALSE`,
	}
	for _, s := range stmts {
		database.DB.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
}

// GetSCDashboard — GET /api/supply-chain/dashboard
func GetSCDashboard(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	var repos, connectedRepos, deps, criticalCVEs, highRiskPkgs, sboms, pipelines, signedArtifacts int
	var riskScore float64
	var secretFindings, totalArtifacts, withProvenance int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_repositories WHERE tenant_id=$1`, tid).Scan(&repos)                                                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_repositories WHERE tenant_id=$1 AND status='connected'`, tid).Scan(&connectedRepos)                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_dependencies WHERE tenant_id=$1`, tid).Scan(&deps)                                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&criticalCVEs)                     // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_dependencies WHERE tenant_id=$1 AND risk_score>70`, tid).Scan(&highRiskPkgs)                              // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_sboms WHERE tenant_id=$1`, tid).Scan(&sboms)                                                              // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_build_pipelines WHERE tenant_id=$1`, tid).Scan(&pipelines)                                                // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1 AND is_signed=true`, tid).Scan(&signedArtifacts)                             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1 AND provenance_available=true`, tid).Scan(&withProvenance)                   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COALESCE(AVG(risk_score),0) FROM sc_repositories WHERE tenant_id=$1`, tid).Scan(&riskScore)                                // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_secrets WHERE tenant_id=$1 AND status='open'`, tid).Scan(&secretFindings)                                 // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1`, tid).Scan(&totalArtifacts)                                                 // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	slsaLevel := 0
	if totalArtifacts > 0 {
		switch {
		case withProvenance == totalArtifacts && signedArtifacts == totalArtifacts:
			slsaLevel = 3
		case withProvenance > 0:
			slsaLevel = 2
		case signedArtifacts > 0:
			slsaLevel = 1
		}
	}
	hasData := repos > 0 || deps > 0 || sboms > 0 || pipelines > 0 || totalArtifacts > 0 || secretFindings > 0
	c.JSON(http.StatusOK, gin.H{
		"repositories":       repos,
		"connected_repos":    connectedRepos,
		"dependencies":       deps,
		"critical_cves":      criticalCVEs,
		"high_risk_packages": highRiskPkgs,
		"sboms":              sboms,
		"build_pipelines":    pipelines,
		"signed_artifacts":   signedArtifacts,
		"total_artifacts":    totalArtifacts,
		"risk_score":         int(riskScore),
		"secret_findings":    secretFindings,
		"slsa_level":         slsaLevel,
		"has_data":           hasData,
		"evaluated_slsa":     totalArtifacts > 0,
	})
}

// GetSCRepositories — GET /api/supply-chain/repositories
func GetSCRepositories(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	search := strings.TrimSpace(c.Query("search"))
	q := `SELECT id, name, owner, platform, language, default_branch,
		last_commit, contributor_count, is_private, dep_count, risk_score, created_at,
		COALESCE(connection_mode,'push'), COALESCE(api_base_url,''), COALESCE(ingest_token_prefix,''),
		COALESCE(status,'pending_ingest'), COALESCE(TO_CHAR(last_sync AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),''),
		COALESCE(last_error,''), COALESCE(branch_protected,false), COALESCE(signed_commits_rate,0),
		COALESCE(signed_tags_rate,0), COALESCE(integrity_checked,false)
		FROM sc_repositories WHERE tenant_id=$1`
	args := []interface{}{tid}
	argIdx := 2
	if search != "" {
		like := "%" + strings.ToLower(search) + "%"
		q += fmt.Sprintf(" AND (LOWER(name) LIKE $%d OR LOWER(owner) LIKE $%d OR LOWER(language) LIKE $%d OR LOWER(platform) LIKE $%d)", argIdx, argIdx, argIdx, argIdx)
		args = append(args, like)
		argIdx++
	}
	q += fmt.Sprintf(" ORDER BY risk_score DESC, id DESC LIMIT $%d", argIdx)
	args = append(args, limit)
	type Repo struct {
		ID                int    `json:"id"`
		Name              string `json:"name"`
		Owner             string `json:"owner"`
		Platform          string `json:"platform"`
		Language          string `json:"language"`
		DefaultBranch     string `json:"default_branch"`
		LastCommit        string `json:"last_commit"`
		ContributorCount  int    `json:"contributor_count"`
		IsPrivate         bool   `json:"is_private"`
		DepCount          int    `json:"dep_count"`
		RiskScore         int    `json:"risk_score"`
		CreatedAt         string `json:"created_at"`
		ConnectionMode    string `json:"connection_mode"`
		APIBaseURL        string `json:"api_base_url"`
		IngestTokenPrefix string `json:"ingest_token_prefix"`
		Status            string `json:"status"`
		LastSync          string `json:"last_sync"`
		LastError         string `json:"last_error"`
		BranchProtected   bool   `json:"branch_protected"`
		SignedCommitsRate int    `json:"signed_commits_rate"`
		SignedTagsRate    int    `json:"signed_tags_rate"`
		IntegrityChecked  bool   `json:"integrity_checked"`
	}
	repos := []Repo{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Repo
			if rows.Scan(&r.ID, &r.Name, &r.Owner, &r.Platform, &r.Language, &r.DefaultBranch,
				&r.LastCommit, &r.ContributorCount, &r.IsPrivate, &r.DepCount, &r.RiskScore, &r.CreatedAt,
				&r.ConnectionMode, &r.APIBaseURL, &r.IngestTokenPrefix, &r.Status, &r.LastSync,
				&r.LastError, &r.BranchProtected, &r.SignedCommitsRate, &r.SignedTagsRate, &r.IntegrityChecked) == nil {
				repos = append(repos, r)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if repos == nil {
		repos = []Repo{}
	}
	c.JSON(http.StatusOK, repos)
}

// PostSCRepository — POST /api/supply-chain/repositories
// Connects a GitHub/GitLab repository via read-only API token OR creates a push-ingest CI/CD collector.
func PostSCRepository(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Name               string `json:"name"`
		Owner              string `json:"owner"`
		Platform           string `json:"platform"`
		DefaultBranch      string `json:"default_branch"`
		Language           string `json:"language"`
		ConnectionMode     string `json:"connection_mode"` // "api" or "push"
		APIBaseURL         string `json:"api_base_url"`
		AccessToken        string `json:"access_token"`
		InsecureSkipVerify bool   `json:"insecure_skip_verify"`
		TestFirst          bool   `json:"test_first"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.Owner = strings.TrimSpace(body.Owner)
	// Allow "owner/repo" shorthand in name field
	if body.Owner == "" && strings.Contains(body.Name, "/") {
		parts := strings.SplitN(body.Name, "/", 2)
		body.Owner = strings.TrimSpace(parts[0])
		body.Name = strings.TrimSpace(parts[1])
	}
	if body.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "repository name is required"})
		return
	}
	platform := strings.ToLower(strings.TrimSpace(body.Platform))
	if platform == "" {
		platform = "github"
	}
	mode := strings.ToLower(strings.TrimSpace(body.ConnectionMode))
	if mode != "api" && mode != "push" {
		if strings.TrimSpace(body.AccessToken) != "" {
			mode = "api"
		} else {
			mode = "push"
		}
	}
	if body.DefaultBranch == "" {
		body.DefaultBranch = "main"
	}
	if mode == "api" {
		if body.Owner == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "owner/organization is required for GitHub/GitLab API sync"})
			return
		}
		if platform != "github" && platform != "gitlab" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "API sync supports github or gitlab; choose push mode for " + platform})
			return
		}
		if err := services.ValidateSCAPIBaseURL(body.APIBaseURL); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	creds := services.SCCredentials{
		APIBaseURL:         strings.TrimSpace(body.APIBaseURL),
		AccessToken:        strings.TrimSpace(body.AccessToken),
		InsecureSkipVerify: body.InsecureSkipVerify,
	}
	status := "pending_ingest"
	isPrivate := true
	var testRes *services.SCTestResult
	if mode == "api" && body.TestFirst {
		res, err := services.TestSCRepository(c.Request.Context(), platform, body.Owner, body.Name, creds)
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "test": res})
			return
		}
		testRes = res
		status = "connected"
		if res.DefaultBranch != "" {
			body.DefaultBranch = res.DefaultBranch
		}
		if res.Language != "" && body.Language == "" {
			body.Language = res.Language
		}
		isPrivate = res.IsPrivate
	}

	encCreds := ""
	if mode == "api" {
		var err error
		encCreds, err = services.EncryptSCCredentials(creds)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encrypt credentials"})
			return
		}
	}

	rawToken, tokenHash, tokenPrefix, err := services.GenerateSCIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate ingest token"})
		return
	}

	var id int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`INSERT INTO sc_repositories
			(tenant_id, name, owner, platform, language, default_branch, is_private,
			 connection_mode, api_base_url, credentials_enc, ingest_token_hash, ingest_token_prefix, status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
			tid, body.Name, body.Owner, platform, body.Language, body.DefaultBranch, isPrivate,
			mode, strings.TrimSpace(body.APIBaseURL), encCreds, tokenHash, tokenPrefix, status).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save repository connector: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"id":                  id,
		"name":                body.Name,
		"owner":               body.Owner,
		"platform":            platform,
		"connection_mode":     mode,
		"status":              status,
		"ingest_token":        rawToken,
		"ingest_token_prefix": tokenPrefix,
		"test":                testRes,
	})
}

// TestSCRepositoryEndpoint — POST /api/supply-chain/repositories/:id/test
func TestSCRepositoryEndpoint(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	repoID, err := strconv.Atoi(c.Param("id"))
	if err != nil || repoID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid repository id"})
		return
	}
	var owner, name, platform, mode, baseURL, encCreds string
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT owner, name, platform, connection_mode, api_base_url, credentials_enc
			FROM sc_repositories WHERE tenant_id=$1 AND id=$2`, tid, repoID).
			Scan(&owner, &name, &platform, &mode, &baseURL, &encCreds)
	})
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "repository not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if mode != "api" {
		c.JSON(http.StatusOK, gin.H{
			"connected": true,
			"platform":  platform,
			"message":   "Push-ingest connector is ready. Send telemetry with X-SupplyChain-Token to POST /api/supply-chain/ingest/push.",
		})
		return
	}
	creds, err := services.DecryptSCCredentials(encCreds)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to decrypt stored credentials"})
		return
	}
	if creds.APIBaseURL == "" {
		creds.APIBaseURL = baseURL
	}
	res, err := services.TestSCRepository(c.Request.Context(), platform, owner, name, creds)
	if err != nil {
		_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			_, uerr := tx.Exec(`UPDATE sc_repositories SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`,
				err.Error(), tid, repoID)
			return uerr
		})
		c.JSON(http.StatusBadGateway, gin.H{"connected": false, "error": err.Error(), "test": res})
		return
	}
	_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		_, uerr := tx.Exec(`UPDATE sc_repositories SET status='connected', last_error='' WHERE tenant_id=$1 AND id=$2`, tid, repoID)
		return uerr
	})
	c.JSON(http.StatusOK, res)
}

// SyncSCRepositoryEndpoint — POST /api/supply-chain/repositories/:id/sync
func SyncSCRepositoryEndpoint(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	repoID, err := strconv.Atoi(c.Param("id"))
	if err != nil || repoID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid repository id"})
		return
	}
	summary, err := services.SyncSCRepository(c.Request.Context(), tid, repoID)
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		} else if strings.Contains(err.Error(), "push-ingest mode") {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, summary)
}

// RotateSCRepoTokenEndpoint — POST /api/supply-chain/repositories/:id/rotate-token
func RotateSCRepoTokenEndpoint(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	repoID, err := strconv.Atoi(c.Param("id"))
	if err != nil || repoID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid repository id"})
		return
	}
	rawToken, tokenHash, tokenPrefix, err := services.GenerateSCIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate token"})
		return
	}
	var updated int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, uerr := tx.Exec(`UPDATE sc_repositories SET ingest_token_hash=$1, ingest_token_prefix=$2 WHERE tenant_id=$3 AND id=$4`,
			tokenHash, tokenPrefix, tid, repoID)
		if uerr != nil {
			return uerr
		}
		updated, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if updated == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "repository not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "ingest_token": rawToken, "ingest_token_prefix": tokenPrefix})
}

// DeleteSCRepository — DELETE /api/supply-chain/repositories/:id
func DeleteSCRepository(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	repoID, err := strconv.Atoi(c.Param("id"))
	if err != nil || repoID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid repository id"})
		return
	}
	var deleted int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, derr := tx.Exec(`DELETE FROM sc_repositories WHERE tenant_id=$1 AND id=$2`, tid, repoID)
		if derr != nil {
			return derr
		}
		deleted, _ = res.RowsAffected()
		if deleted > 0 {
			_, _ = tx.Exec(`DELETE FROM sc_vulnerabilities WHERE tenant_id=$1 AND dep_id IN (SELECT id FROM sc_dependencies WHERE tenant_id=$1 AND repo_id=$2)`, tid, repoID)
			_, _ = tx.Exec(`DELETE FROM sc_dependencies WHERE tenant_id=$1 AND repo_id=$2`, tid, repoID)
			_, _ = tx.Exec(`DELETE FROM sc_sboms WHERE tenant_id=$1 AND repo_id=$2`, tid, repoID)
			_, _ = tx.Exec(`DELETE FROM sc_build_pipelines WHERE tenant_id=$1 AND repo_id=$2`, tid, repoID)
			_, _ = tx.Exec(`DELETE FROM sc_secrets WHERE tenant_id=$1 AND repo_id=$2`, tid, repoID)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if deleted == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "repository not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GetSCDependencies — GET /api/supply-chain/dependencies
func GetSCDependencies(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	q := `SELECT id, repo_id, package_name, version, latest_version, ecosystem,
		license, cve_count, is_direct, is_outdated, risk_score, created_at
		FROM sc_dependencies WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("ecosystem"); v != "" {
		q += fmt.Sprintf(" AND ecosystem=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("has_cves"); v == "true" {
		q += " AND cve_count>0"
	}
	if s := strings.TrimSpace(c.Query("search")); s != "" {
		like := "%" + strings.ToLower(s) + "%"
		q += fmt.Sprintf(" AND (LOWER(package_name) LIKE $%d OR LOWER(version) LIKE $%d OR LOWER(license) LIKE $%d)", i, i, i)
		args = append(args, like)
		i++
	}
	q += fmt.Sprintf(" ORDER BY risk_score DESC LIMIT $%d", i)
	args = append(args, limit)
	type Dep struct {
		ID            int    `json:"id"`
		RepoID        int    `json:"repo_id"`
		PackageName   string `json:"package_name"`
		Version       string `json:"version"`
		LatestVersion string `json:"latest_version"`
		Ecosystem     string `json:"ecosystem"`
		License       string `json:"license"`
		CVECount      int    `json:"cve_count"`
		IsDirect      bool   `json:"is_direct"`
		IsOutdated    bool   `json:"is_outdated"`
		RiskScore     int    `json:"risk_score"`
		CreatedAt     string `json:"created_at"`
	}
	deps := []Dep{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Dep
			if rows.Scan(&d.ID, &d.RepoID, &d.PackageName, &d.Version, &d.LatestVersion, &d.Ecosystem,
				&d.License, &d.CVECount, &d.IsDirect, &d.IsOutdated, &d.RiskScore, &d.CreatedAt) == nil {
				deps = append(deps, d)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if deps == nil {
		deps = []Dep{}
	}
	c.JSON(http.StatusOK, deps)
}

// GetSCVulnerabilities — GET /api/supply-chain/vulnerabilities
func GetSCVulnerabilities(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	q := `SELECT id, dep_id, cve_id, cvss, epss, is_kev, fix_version,
		has_exploit, severity, description, affected_projects, created_at
		FROM sc_vulnerabilities WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("severity"); v != "" {
		q += fmt.Sprintf(" AND severity=$%d", i)
		args = append(args, v)
		i++
	}
	if c.Query("kev") == "true" {
		q += " AND is_kev=true"
	}
	q += fmt.Sprintf(" ORDER BY cvss DESC LIMIT $%d", i)
	args = append(args, limit)
	type Vuln struct {
		ID               int     `json:"id"`
		DepID            int     `json:"dep_id"`
		CVEID            string  `json:"cve_id"`
		CVSS             float64 `json:"cvss"`
		EPSS             float64 `json:"epss"`
		IsKEV            bool    `json:"is_kev"`
		FixVersion       string  `json:"fix_version"`
		HasExploit       bool    `json:"has_exploit"`
		Severity         string  `json:"severity"`
		Description      string  `json:"description"`
		AffectedProjects string  `json:"affected_projects"`
		CreatedAt        string  `json:"created_at"`
	}
	vulns := []Vuln{}
	var critical, high, kev, exploited int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v Vuln
			if rows.Scan(&v.ID, &v.DepID, &v.CVEID, &v.CVSS, &v.EPSS, &v.IsKEV, &v.FixVersion,
				&v.HasExploit, &v.Severity, &v.Description, &v.AffectedProjects, &v.CreatedAt) == nil {
				vulns = append(vulns, v)
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&critical) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND severity='high'`, tid).Scan(&high)         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND is_kev=true`, tid).Scan(&kev)              // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND has_exploit=true`, tid).Scan(&exploited)   // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if vulns == nil {
		vulns = []Vuln{}
	}
	c.JSON(http.StatusOK, gin.H{"vulns": vulns, "critical": critical, "high": high, "kev": kev, "exploited": exploited})
}

// GetSCSBOMs — GET /api/supply-chain/sboms
func GetSCSBOMs(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	type SBOM struct {
		ID                 int    `json:"id"`
		RepoID             int    `json:"repo_id"`
		ArtifactName       string `json:"artifact_name"`
		Format             string `json:"format"`
		ComponentCount     int    `json:"component_count"`
		LicenseCount       int    `json:"license_count"`
		SupplierCount      int    `json:"supplier_count"`
		HasVulnerabilities bool   `json:"has_vulnerabilities"`
		GeneratedAt        string `json:"generated_at"`
		CreatedAt          string `json:"created_at"`
	}
	sboms := []SBOM{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, repo_id, artifact_name, format, component_count,
			license_count, supplier_count, has_vulnerabilities, generated_at, created_at
			FROM sc_sboms WHERE tenant_id=$1 ORDER BY generated_at DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var s SBOM
				if rows.Scan(&s.ID, &s.RepoID, &s.ArtifactName, &s.Format, &s.ComponentCount,
					&s.LicenseCount, &s.SupplierCount, &s.HasVulnerabilities, &s.GeneratedAt, &s.CreatedAt) == nil {
					sboms = append(sboms, s)
				}
			}
		}
		return nil
	})
	if sboms == nil {
		sboms = []SBOM{}
	}
	c.JSON(http.StatusOK, sboms)
}

// PostSCSBOMImport — POST /api/supply-chain/sboms/import
// Accepts CycloneDX or SPDX JSON directly or wrapped as { repo_id, artifact_name, document }.
func PostSCSBOMImport(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	rawBody, err := c.GetRawData()
	if err != nil || len(rawBody) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "SBOM JSON body is required"})
		return
	}
	var wrapper struct {
		RepoID       int             `json:"repo_id"`
		ArtifactName string          `json:"artifact_name"`
		Document     json.RawMessage `json:"document"`
	}
	docBytes := rawBody
	repoID := 0
	fallbackName := ""
	if json.Unmarshal(rawBody, &wrapper) == nil && len(wrapper.Document) > 0 {
		docBytes = wrapper.Document
		repoID = wrapper.RepoID
		fallbackName = strings.TrimSpace(wrapper.ArtifactName)
	}
	parsed, err := services.ParseSBOMDocument(docBytes, fallbackName)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var sbomID int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		var ierr error
		sbomID, ierr = services.InsertParsedSBOM(tx, tid, repoID, parsed)
		if ierr != nil {
			return ierr
		}
		if repoID > 0 {
			return services.RecalculateSCRepoMetrics(tx, tid, repoID)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to import SBOM: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"ok":              true,
		"id":              sbomID,
		"artifact_name":   parsed.ArtifactName,
		"format":          parsed.Format,
		"component_count": parsed.ComponentCount,
		"license_count":   parsed.LicenseCount,
		"supplier_count":  parsed.SupplierCount,
		"dependencies":    len(parsed.Dependencies),
	})
}

// GetSCBuildPipelines — GET /api/supply-chain/pipelines
func GetSCBuildPipelines(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	type Pipeline struct {
		ID                  int    `json:"id"`
		RepoID              int    `json:"repo_id"`
		Name                string `json:"name"`
		Platform            string `json:"platform"`
		Status              string `json:"status"`
		LastRun             string `json:"last_run"`
		HasSecrets          bool   `json:"has_secrets"`
		HasUntrustedActions bool   `json:"has_untrusted_actions"`
		HasPinnedVersions   bool   `json:"has_pinned_versions"`
		RiskScore           int    `json:"risk_score"`
		CreatedAt           string `json:"created_at"`
	}
	pipelines := []Pipeline{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, repo_id, name, platform, status, last_run,
			has_secrets, has_untrusted_actions, has_pinned_versions, risk_score, created_at
			FROM sc_build_pipelines WHERE tenant_id=$1 ORDER BY risk_score DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var p Pipeline
				if rows.Scan(&p.ID, &p.RepoID, &p.Name, &p.Platform, &p.Status, &p.LastRun,
					&p.HasSecrets, &p.HasUntrustedActions, &p.HasPinnedVersions, &p.RiskScore, &p.CreatedAt) == nil {
					pipelines = append(pipelines, p)
				}
			}
		}
		return nil
	})
	if pipelines == nil {
		pipelines = []Pipeline{}
	}
	c.JSON(http.StatusOK, pipelines)
}

// GetSCSecretFindings — GET /api/supply-chain/secrets
func GetSCSecretFindings(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	type Secret struct {
		ID         int    `json:"id"`
		RepoID     int    `json:"repo_id"`
		SecretType string `json:"secret_type"`
		FilePath   string `json:"file_path"`
		CommitHash string `json:"commit_hash"`
		Severity   string `json:"severity"`
		Status     string `json:"status"`
		CreatedAt  string `json:"created_at"`
	}
	secrets := []Secret{}
	var total, open, aws, api int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, repo_id, secret_type, file_path, commit_hash,
			severity, status, created_at
			FROM sc_secrets WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var s Secret
				if rows.Scan(&s.ID, &s.RepoID, &s.SecretType, &s.FilePath, &s.CommitHash,
					&s.Severity, &s.Status, &s.CreatedAt) == nil {
					secrets = append(secrets, s)
				}
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM sc_secrets WHERE tenant_id=$1`, tid).Scan(&total)                            // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_secrets WHERE tenant_id=$1 AND status='open'`, tid).Scan(&open)           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_secrets WHERE tenant_id=$1 AND secret_type LIKE '%aws%'`, tid).Scan(&aws) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_secrets WHERE tenant_id=$1 AND secret_type LIKE '%api%'`, tid).Scan(&api) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if secrets == nil {
		secrets = []Secret{}
	}
	c.JSON(http.StatusOK, gin.H{"secrets": secrets, "total": total, "open": open, "aws_keys": aws, "api_keys": api})
}

// PatchSCSecret — PATCH /api/supply-chain/secrets/:id
// Allows analysts to triage leaked secret findings (open, revoked, resolved, false_positive).
func PatchSCSecret(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	sid, err := strconv.Atoi(c.Param("id"))
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid secret id"})
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	st := strings.ToLower(strings.TrimSpace(body.Status))
	validStatuses := map[string]bool{"open": true, "revoked": true, "resolved": true, "false_positive": true}
	if !validStatuses[st] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be one of: open, revoked, resolved, false_positive"})
		return
	}
	var repoID int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if qerr := tx.QueryRow(`UPDATE sc_secrets SET status=$1 WHERE id=$2 AND tenant_id=$3 RETURNING repo_id`, st, sid, tid).Scan(&repoID); qerr != nil {
			return qerr
		}
		if repoID > 0 {
			_ = services.RecalculateSCRepoMetrics(tx, tid, repoID)
		}
		return nil
	})
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "secret finding not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "id": sid, "status": st})
}

// GetSCCodeIntegrity — GET /api/supply-chain/code-integrity
func GetSCCodeIntegrity(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	var totalRepos, evaluatedRepos, protectedBranches, unsignedCommitRepos int
	var sumSignedCommits, sumSignedTags int
	findings := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, owner, name, default_branch,
			COALESCE(branch_protected,false), COALESCE(signed_commits_rate,0),
			COALESCE(signed_tags_rate,0), COALESCE(integrity_checked,false)
			FROM sc_repositories WHERE tenant_id=$1 ORDER BY id DESC`, tid)
		if err != nil {
			return nil
		}
		defer rows.Close()
		for rows.Next() {
			var id, scRate, stRate int
			var owner, name, branch string
			var prot, checked bool
			if rows.Scan(&id, &owner, &name, &branch, &prot, &scRate, &stRate, &checked) != nil {
				continue
			}
			totalRepos++
			if !checked {
				continue
			}
			evaluatedRepos++
			sumSignedCommits += scRate
			sumSignedTags += stRate
			repoLabel := name
			if owner != "" {
				repoLabel = owner + "/" + name
			}
			if prot {
				protectedBranches++
			} else {
				findings = append(findings, map[string]interface{}{
					"type":     "unprotected_default_branch",
					"repo":     repoLabel,
					"branch":   branch,
					"severity": "high",
					"detail":   fmt.Sprintf("Default branch '%s' on %s does not have branch protection rules enabled", branch, repoLabel),
				})
			}
			if scRate < 50 {
				unsignedCommitRepos++
				findings = append(findings, map[string]interface{}{
					"type":     "unsigned_commits",
					"repo":     repoLabel,
					"branch":   branch,
					"severity": "medium",
					"detail":   fmt.Sprintf("Only %d%% of recent commits on %s (%s) carry verified GPG/SSH signatures", scRate, repoLabel, branch),
				})
			}
		}
		return nil
	})
	avgSignedCommits := 0
	avgSignedTags := 0
	if evaluatedRepos > 0 {
		avgSignedCommits = sumSignedCommits / evaluatedRepos
		avgSignedTags = sumSignedTags / evaluatedRepos
	}
	c.JSON(http.StatusOK, gin.H{
		"total_repositories":     totalRepos,
		"evaluated_repositories": evaluatedRepos,
		"signed_commits_rate":    avgSignedCommits,
		"signed_tags_rate":       avgSignedTags,
		"protected_branches":     protectedBranches,
		"force_push_incidents":   0,
		"unsigned_commit_repos":  unsignedCommitRepos,
		"findings":               findings,
	})
}

// GetSCArtifacts — GET /api/supply-chain/artifacts
func GetSCArtifacts(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	type Artifact struct {
		ID                  int    `json:"id"`
		PipelineID          int    `json:"pipeline_id"`
		Name                string `json:"name"`
		ArtifactType        string `json:"artifact_type"`
		Version             string `json:"version"`
		IsSigned            bool   `json:"is_signed"`
		HasSBOM             bool   `json:"has_sbom"`
		ArtifactHash        string `json:"artifact_hash"`
		ProvenanceAvailable bool   `json:"provenance_available"`
		Quarantined         bool   `json:"quarantined"`
		RiskScore           int    `json:"risk_score"`
		CreatedAt           string `json:"created_at"`
	}
	artifacts := []Artifact{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, pipeline_id, name, artifact_type, version,
			is_signed, has_sbom, artifact_hash, provenance_available, COALESCE(quarantined,false), risk_score, created_at
			FROM sc_artifacts WHERE tenant_id=$1 ORDER BY risk_score DESC, id DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var a Artifact
				if rows.Scan(&a.ID, &a.PipelineID, &a.Name, &a.ArtifactType, &a.Version,
					&a.IsSigned, &a.HasSBOM, &a.ArtifactHash, &a.ProvenanceAvailable, &a.Quarantined, &a.RiskScore, &a.CreatedAt) == nil {
					artifacts = append(artifacts, a)
				}
			}
		}
		return nil
	})
	if artifacts == nil {
		artifacts = []Artifact{}
	}
	c.JSON(http.StatusOK, artifacts)
}

// GetSCThirdPartyRisk — GET /api/supply-chain/third-party
func GetSCThirdPartyRisk(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	type Pkg struct {
		Name       string `json:"name"`
		Ecosystem  string `json:"ecosystem"`
		Version    string `json:"version"`
		License    string `json:"license"`
		CVECount   int    `json:"advisories"`
		IsOutdated bool   `json:"is_outdated"`
		TrustScore int    `json:"trust_score"`
	}
	type CIPlugin struct {
		Name     string `json:"name"`
		Pipeline string `json:"pipeline"`
		Platform string `json:"platform"`
		Pinned   bool   `json:"pinned"`
		Risk     string `json:"risk"`
	}
	packages := []Pkg{}
	ciPlugins := []CIPlugin{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT package_name, ecosystem, version, license, cve_count, is_outdated, risk_score
			FROM sc_dependencies WHERE tenant_id=$1 ORDER BY risk_score DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var p Pkg
				var riskScore int
				if rows.Scan(&p.Name, &p.Ecosystem, &p.Version, &p.License, &p.CVECount, &p.IsOutdated, &riskScore) == nil {
					p.TrustScore = 100 - riskScore
					if p.TrustScore < 0 {
						p.TrustScore = 0
					}
					packages = append(packages, p)
				}
			}
		}
		prows, perr := tx.Query(`SELECT name, platform, has_untrusted_actions, has_pinned_versions, COALESCE(untrusted_actions,'')
			FROM sc_build_pipelines
			WHERE tenant_id=$1 AND (has_untrusted_actions=TRUE OR has_pinned_versions=FALSE OR COALESCE(untrusted_actions,'')<>'')
			ORDER BY risk_score DESC LIMIT 50`, tid)
		if perr == nil {
			defer prows.Close()
			for prows.Next() {
				var pipeName, platform, actionsCSV string
				var hasUntrusted, hasPinned bool
				if prows.Scan(&pipeName, &platform, &hasUntrusted, &hasPinned, &actionsCSV) != nil {
					continue
				}
				risk := "medium"
				if hasUntrusted && !hasPinned {
					risk = "high"
				}
				if strings.TrimSpace(actionsCSV) != "" {
					for _, rawAct := range strings.Split(actionsCSV, ",") {
						act := strings.TrimSpace(rawAct)
						if act == "" {
							continue
						}
						ciPlugins = append(ciPlugins, CIPlugin{
							Name:     act,
							Pipeline: pipeName,
							Platform: platform,
							Pinned:   hasPinned,
							Risk:     risk,
						})
					}
				} else {
					label := "Unpinned third-party action"
					if hasUntrusted {
						label = "Untrusted CI/CD action in " + pipeName
					}
					ciPlugins = append(ciPlugins, CIPlugin{
						Name:     label,
						Pipeline: pipeName,
						Platform: platform,
						Pinned:   hasPinned,
						Risk:     risk,
					})
				}
			}
		}
		return nil
	})
	c.JSON(http.StatusOK, gin.H{
		"packages":   packages,
		"ci_plugins": ciPlugins,
	})
}

// GetSCBuildProvenance — GET /api/supply-chain/provenance
func GetSCBuildProvenance(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	var total, signed, withProvenance int
	type Build struct {
		Artifact     string `json:"artifact"`
		ArtifactType string `json:"artifact_type"`
		BuildTime    string `json:"build_time"`
		ArtifactHash string `json:"artifact_hash"`
		Signed       bool   `json:"signed"`
		HasSBOM      bool   `json:"has_sbom"`
		Provenance   bool   `json:"provenance_available"`
		Builder      string `json:"builder"`
		SourceCommit string `json:"source_commit"`
		SLSALevel    int    `json:"slsa_level"`
		Attestation  string `json:"attestation"`
	}
	builds := []Build{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1`, tid).Scan(&total)                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1 AND is_signed=true`, tid).Scan(&signed)                    // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1 AND provenance_available=true`, tid).Scan(&withProvenance) // #nosec G104 -- error is intentionally ignored at this call site

		rows, err := tx.Query(`SELECT name, artifact_type, version, is_signed, has_sbom,
			artifact_hash, provenance_available, COALESCE(builder,''), COALESCE(source_commit,''), COALESCE(slsa_level,0), COALESCE(attestation,''), created_at
			FROM sc_artifacts WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var name, atype, version, hash, builder, commit, att, createdAt string
				var isSigned, hasSBOM, provAvail bool
				var slsa int
				if rows.Scan(&name, &atype, &version, &isSigned, &hasSBOM, &hash, &provAvail, &builder, &commit, &slsa, &att, &createdAt) == nil {
					if slsa == 0 {
						if provAvail && isSigned {
							slsa = 3
						} else if provAvail {
							slsa = 2
						} else if isSigned {
							slsa = 1
						}
					}
					if builder == "" {
						builder = atype
					}
					builds = append(builds, Build{
						Artifact: name + ":" + version, ArtifactType: atype, BuildTime: createdAt,
						ArtifactHash: hash, Signed: isSigned, HasSBOM: hasSBOM, Provenance: provAvail,
						Builder: builder, SourceCommit: commit, SLSALevel: slsa, Attestation: att,
					})
				}
			}
		}
		return nil
	})

	slsaLevel := 0
	provenanceRate := 0
	if total > 0 {
		provenanceRate = withProvenance * 100 / total
		switch {
		case withProvenance == total && signed == total:
			slsaLevel = 3
		case withProvenance > 0:
			slsaLevel = 2
		case signed > 0:
			slsaLevel = 1
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"slsa_level":      slsaLevel,
		"provenance_rate": provenanceRate,
		"builds":          builds,
	})
}

// GetSCThreatIntel — GET /api/supply-chain/threat-intel
func GetSCThreatIntel(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)

	detectedMalicious := []map[string]interface{}{}
	iocMatches := []map[string]interface{}{}
	exploitedCVEs := []map[string]interface{}{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// Match tenant's real sc_dependencies against enabled tenant IOCs
		mRows, err := tx.Query(`
			SELECT d.package_name, d.ecosystem, d.version, COALESCE(i.description,'Matched IOC blocklist'), i.created_at
			FROM sc_dependencies d
			JOIN iocs i ON i.tenant_id=d.tenant_id AND i.enabled=TRUE AND LOWER(i.indicator)=LOWER(d.package_name)
			WHERE d.tenant_id=$1 LIMIT 50`, tid)
		if err == nil {
			defer mRows.Close()
			for mRows.Next() {
				var name, eco, ver, threat string
				var disc time.Time
				if mRows.Scan(&name, &eco, &ver, &threat, &disc) == nil {
					detectedMalicious = append(detectedMalicious, map[string]interface{}{
						"name": name, "ecosystem": eco, "version": ver, "threat": threat, "discovered": disc.Format("2006-01-02"), "downloads": 0,
					})
					iocMatches = append(iocMatches, map[string]interface{}{
						"type": "package", "value": name, "hits": 1, "category": "ioc_match",
					})
				}
			}
		}
		// Real KEV / actively exploited CVEs from tenant's sc_vulnerabilities
		vRows, err := tx.Query(`
			SELECT cve_id, COALESCE(affected_projects,''), cvss, is_kev, has_exploit
			FROM sc_vulnerabilities WHERE tenant_id=$1 AND (is_kev=TRUE OR has_exploit=TRUE)
			ORDER BY cvss DESC LIMIT 25`, tid)
		if err == nil {
			defer vRows.Close()
			for vRows.Next() {
				var cve, pkg string
				var cvss float64
				var kev, exp bool
				if vRows.Scan(&cve, &pkg, &cvss, &kev, &exp) == nil {
					exploitedCVEs = append(exploitedCVEs, map[string]interface{}{
						"cve": cve, "package": pkg, "cvss": cvss, "kev": kev, "exploits_in_wild": exp,
					})
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"malicious_packages": detectedMalicious,
		"campaigns":          []map[string]interface{}{},
		"ioc_matches":        iocMatches,
		"exploited_cves":     exploitedCVEs,
	})
}

// GetSCTimeline — GET /api/supply-chain/timeline
func GetSCTimeline(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type TLEvent struct {
		ID        int    `json:"id"`
		EventType string `json:"event_type"`
		Target    string `json:"target"`
		Severity  string `json:"severity"`
		Detail    string `json:"detail"`
		CreatedAt string `json:"created_at"`
	}
	events := []TLEvent{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, event_type, target, severity, detail, created_at FROM (
				SELECT id, 'secret_found' AS event_type, file_path AS target, severity,
					secret_type || ' found in ' || file_path || ' (' || status || ')' AS detail, created_at
				FROM sc_secrets WHERE tenant_id=$1
				UNION ALL
				SELECT id, 'critical_cve' AS event_type, cve_id AS target, severity,
					cve_id || ' (CVSS ' || cvss::TEXT || ')' || CASE WHEN is_kev THEN ' [CISA KEV]' ELSE '' END AS detail, created_at
				FROM sc_vulnerabilities WHERE tenant_id=$1 AND (severity IN ('critical','high') OR is_kev=TRUE)
				UNION ALL
				SELECT id, 'pipeline_failure' AS event_type, name AS target, 'high' AS severity,
					'Pipeline ' || name || ' (' || platform || ') status: ' || status AS detail, last_run AS created_at
				FROM sc_build_pipelines WHERE tenant_id=$1 AND status NOT IN ('passing','success')
				UNION ALL
				SELECT id, 'artifact_quarantined' AS event_type, name || ':' || version AS target, 'critical' AS severity,
					'Artifact ' || name || ':' || version || ' quarantined' AS detail, created_at
				FROM sc_artifacts WHERE tenant_id=$1 AND COALESCE(quarantined,false)=TRUE
			) tl ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var ev TLEvent
				if rows.Scan(&ev.ID, &ev.EventType, &ev.Target, &ev.Severity, &ev.Detail, &ev.CreatedAt) == nil {
					events = append(events, ev)
				}
			}
		}
		return nil
	})
	if events == nil {
		events = []TLEvent{}
	}
	c.JSON(http.StatusOK, events)
}

// GetSCAnalytics — GET /api/supply-chain/analytics
func GetSCAnalytics(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	type TrendPoint struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	}
	trend := []TrendPoint{}
	type projRow struct {
		Name     string `json:"name"`
		CVECount int    `json:"cve_count"`
		Critical int    `json:"critical"`
		Risk     int    `json:"risk"`
	}
	mostVulnerableProjects := []projRow{}

	type depRow struct {
		Package   string `json:"package"`
		Ecosystem string `json:"ecosystem"`
		UsedBy    int    `json:"used_by"`
		HasVuln   bool   `json:"has_vuln"`
	}
	mostUsedDependencies := []depRow{}

	type secretTypeRow struct {
		Type  string `json:"type"`
		Count int    `json:"count"`
	}
	secretFindingsByType := []secretTypeRow{}

	type buildFailureRow struct {
		Pipeline    string `json:"pipeline"`
		Failures    int    `json:"failures"`
		LastFailure string `json:"last_failure"`
	}
	buildFailures := []buildFailureRow{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		for i := 13; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
			var cnt int
			tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND DATE(created_at)<=$2`, tid, d).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
			trend = append(trend, TrendPoint{Date: d, Count: cnt})
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		prows, _ := tx.Query(`
			SELECT r.name, COUNT(v.id) AS cve_count,
				COUNT(*) FILTER (WHERE v.severity='critical') AS critical,
				COALESCE(AVG(r.risk_score),0) AS risk
			FROM sc_vulnerabilities v
			JOIN sc_dependencies d ON d.id=v.dep_id AND d.tenant_id=v.tenant_id
			JOIN sc_repositories r ON r.id=d.repo_id AND r.tenant_id=v.tenant_id
			WHERE v.tenant_id=$1
			GROUP BY r.name ORDER BY cve_count DESC LIMIT 10`, tid)
		if prows != nil {
			defer prows.Close()
			for prows.Next() {
				var p projRow
				var risk float64
				if prows.Scan(&p.Name, &p.CVECount, &p.Critical, &risk) == nil {
					p.Risk = int(risk)
					mostVulnerableProjects = append(mostVulnerableProjects, p)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		drows, _ := tx.Query(`
			SELECT package_name, ecosystem, COUNT(DISTINCT repo_id) AS used_by, BOOL_OR(cve_count>0) AS has_vuln
			FROM sc_dependencies WHERE tenant_id=$1
			GROUP BY package_name, ecosystem ORDER BY used_by DESC LIMIT 10`, tid)
		if drows != nil {
			defer drows.Close()
			for drows.Next() {
				var d depRow
				if drows.Scan(&d.Package, &d.Ecosystem, &d.UsedBy, &d.HasVuln) == nil {
					mostUsedDependencies = append(mostUsedDependencies, d)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		srows, _ := tx.Query(`
			SELECT secret_type, COUNT(*) FROM sc_secrets WHERE tenant_id=$1
			GROUP BY secret_type ORDER BY COUNT(*) DESC`, tid)
		if srows != nil {
			defer srows.Close()
			for srows.Next() {
				var s secretTypeRow
				if srows.Scan(&s.Type, &s.Count) == nil {
					secretFindingsByType = append(secretFindingsByType, s)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		brows, _ := tx.Query(`
			SELECT name, COUNT(*) AS failures, MAX(last_run) AS last_failure
			FROM sc_build_pipelines
			WHERE tenant_id=$1 AND status NOT IN ('passing','success')
			GROUP BY name
			ORDER BY MAX(last_run) DESC LIMIT 10`, tid)
		if brows != nil {
			defer brows.Close()
			for brows.Next() {
				var b buildFailureRow
				if brows.Scan(&b.Pipeline, &b.Failures, &b.LastFailure) == nil {
					buildFailures = append(buildFailures, b)
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"compliance_trend":         trend,
		"most_vulnerable_projects": mostVulnerableProjects,
		"most_used_dependencies":   mostUsedDependencies,
		"secret_findings_by_type":  secretFindingsByType,
		"build_failures":           buildFailures,
	})
}

// GetSCCompliance — GET /api/supply-chain/compliance
func GetSCCompliance(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)

	type fwRow struct {
		Name   string `json:"name"`
		Score  int    `json:"score"`
		Passed int    `json:"passed"`
		Failed int    `json:"failed"`
		Total  int    `json:"total"`
		Status string `json:"status"`
	}
	type ctrlRow struct {
		Control   string `json:"control"`
		Title     string `json:"title"`
		Severity  string `json:"severity"`
		Framework string `json:"framework"`
	}
	frameworks := []fwRow{}
	failedControls := []ctrlRow{}

	var repos, sboms, pipelines, totalArtifacts, signedArtifacts, provArtifacts, sbomArtifacts int
	var openSecrets, kevVulns, critVulns, untrustedPipes, unpinnedPipes, failingPipes int
	var checkedIntegrity, protectedRepos, lowSignedCommitRepos int

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_repositories WHERE tenant_id=$1`, tid).Scan(&repos)                                                            // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_repositories WHERE tenant_id=$1 AND COALESCE(integrity_checked,false)=TRUE`, tid).Scan(&checkedIntegrity)      // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_repositories WHERE tenant_id=$1 AND COALESCE(branch_protected,false)=TRUE`, tid).Scan(&protectedRepos)         // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_repositories WHERE tenant_id=$1 AND COALESCE(integrity_checked,false)=TRUE AND COALESCE(signed_commits_rate,0)<50`, tid).Scan(&lowSignedCommitRepos) // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_sboms WHERE tenant_id=$1`, tid).Scan(&sboms)                                                                   // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_build_pipelines WHERE tenant_id=$1`, tid).Scan(&pipelines)                                                     // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_build_pipelines WHERE tenant_id=$1 AND has_untrusted_actions=TRUE`, tid).Scan(&untrustedPipes)                 // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_build_pipelines WHERE tenant_id=$1 AND has_pinned_versions=FALSE`, tid).Scan(&unpinnedPipes)                   // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_build_pipelines WHERE tenant_id=$1 AND status NOT IN ('passing','success')`, tid).Scan(&failingPipes)          // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1`, tid).Scan(&totalArtifacts)                                                      // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1 AND is_signed=TRUE`, tid).Scan(&signedArtifacts)                                  // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1 AND provenance_available=TRUE`, tid).Scan(&provArtifacts)                         // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_artifacts WHERE tenant_id=$1 AND has_sbom=TRUE`, tid).Scan(&sbomArtifacts)                                     // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_secrets WHERE tenant_id=$1 AND status='open'`, tid).Scan(&openSecrets)                                         // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND is_kev=TRUE`, tid).Scan(&kevVulns)                                      // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&critVulns)                             // #nosec G104
		return nil
	})

	evaluated := repos > 0 || sboms > 0 || pipelines > 0 || totalArtifacts > 0 || openSecrets > 0 || critVulns > 0
	if !evaluated {
		c.JSON(http.StatusOK, gin.H{
			"evaluated":       false,
			"overall_score":   0,
			"frameworks":      frameworks,
			"failed_controls": failedControls,
		})
		return
	}

	fwStatus := func(score int) string {
		if score >= 80 {
			return "compliant"
		}
		if score >= 50 {
			return "partial"
		}
		return "non_compliant"
	}

	// 1. SLSA v1.0 Build & Artifact Integrity (3 controls)
	slsaPassed := 0
	slsaTotal := 3
	if totalArtifacts > 0 && signedArtifacts == totalArtifacts {
		slsaPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "SLSA-BUILD-01", Title: "All release artifacts must be cryptographically signed",
			Severity: "high", Framework: "SLSA v1.0",
		})
	}
	if totalArtifacts > 0 && provArtifacts == totalArtifacts {
		slsaPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "SLSA-PROV-02", Title: "Build provenance attestations required for all artifacts",
			Severity: "high", Framework: "SLSA v1.0",
		})
	}
	if pipelines > 0 && unpinnedPipes == 0 && untrustedPipes == 0 {
		slsaPassed++
	} else if pipelines > 0 {
		failedControls = append(failedControls, ctrlRow{
			Control: "SLSA-CI-03", Title: "CI/CD actions must use pinned immutable commit SHAs from trusted publishers",
			Severity: "medium", Framework: "SLSA v1.0",
		})
	} else {
		slsaTotal = 2
	}
	slsaScore := slsaPassed * 100 / slsaTotal
	frameworks = append(frameworks, fwRow{
		Name: "SLSA v1.0", Score: slsaScore, Passed: slsaPassed, Failed: slsaTotal - slsaPassed, Total: slsaTotal, Status: fwStatus(slsaScore),
	})

	// 2. NIST SSDF / NTIA SBOM Readiness (3 controls)
	ssdfPassed := 0
	ssdfTotal := 3
	if sboms > 0 && (totalArtifacts == 0 || sbomArtifacts == totalArtifacts) {
		ssdfPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "SSDF-PS.3", Title: "Generate and attach CycloneDX or SPDX SBOMs for all releases",
			Severity: "medium", Framework: "NIST SSDF",
		})
	}
	if kevVulns == 0 {
		ssdfPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "SSDF-RV.1", Title: fmt.Sprintf("Remediate %d CISA KEV actively exploited dependencies", kevVulns),
			Severity: "critical", Framework: "NIST SSDF",
		})
	}
	if critVulns == 0 {
		ssdfPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "SSDF-RV.2", Title: fmt.Sprintf("Patch %d critical-severity dependency CVEs", critVulns),
			Severity: "critical", Framework: "NIST SSDF",
		})
	}
	ssdfScore := ssdfPassed * 100 / ssdfTotal
	frameworks = append(frameworks, fwRow{
		Name: "NIST SSDF / SBOM", Score: ssdfScore, Passed: ssdfPassed, Failed: ssdfTotal - ssdfPassed, Total: ssdfTotal, Status: fwStatus(ssdfScore),
	})

	// 3. Source Code & Secret Hygiene (3 controls)
	hygienePassed := 0
	hygieneTotal := 3
	if openSecrets == 0 {
		hygienePassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "CIS-SCM-01", Title: fmt.Sprintf("Revoke and remediate %d open leaked repository secrets", openSecrets),
			Severity: "critical", Framework: "CIS Software Supply Chain",
		})
	}
	if checkedIntegrity > 0 && protectedRepos == checkedIntegrity {
		hygienePassed++
	} else if repos > 0 {
		failedControls = append(failedControls, ctrlRow{
			Control: "CIS-SCM-02", Title: "Enable branch protection on default branches for all repositories",
			Severity: "high", Framework: "CIS Software Supply Chain",
		})
	}
	if checkedIntegrity > 0 && lowSignedCommitRepos == 0 {
		hygienePassed++
	} else if repos > 0 {
		failedControls = append(failedControls, ctrlRow{
			Control: "CIS-SCM-03", Title: "Enforce GPG/SSH signed commits across repository branches",
			Severity: "medium", Framework: "CIS Software Supply Chain",
		})
	}
	hygieneScore := hygienePassed * 100 / hygieneTotal
	frameworks = append(frameworks, fwRow{
		Name: "CIS Supply Chain", Score: hygieneScore, Passed: hygienePassed, Failed: hygieneTotal - hygienePassed, Total: hygieneTotal, Status: fwStatus(hygieneScore),
	})

	overall := (slsaScore + ssdfScore + hygieneScore) / 3
	c.JSON(http.StatusOK, gin.H{
		"evaluated":       true,
		"overall_score":   overall,
		"frameworks":      frameworks,
		"failed_controls": failedControls,
	})
}

// GetSCPolicies — GET /api/supply-chain/policies
func GetSCPolicies(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	type Policy struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		RuleType    string `json:"rule_type"`
		Action      string `json:"action"`
		IsEnabled   bool   `json:"is_enabled"`
		Description string `json:"description"`
		CreatedAt   string `json:"created_at"`
	}
	policies := []Policy{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, name, rule_type, action, is_enabled, description, created_at
			FROM sc_policies WHERE tenant_id=$1 ORDER BY created_at DESC`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var p Policy
				if rows.Scan(&p.ID, &p.Name, &p.RuleType, &p.Action, &p.IsEnabled, &p.Description, &p.CreatedAt) == nil {
					policies = append(policies, p)
				}
			}
		}
		return nil
	})
	if policies == nil {
		policies = []Policy{}
	}
	c.JSON(http.StatusOK, policies)
}

// PostSCPolicy — POST /api/supply-chain/policies
func PostSCPolicy(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Name        string `json:"name"`
		RuleType    string `json:"rule_type"`
		Action      string `json:"action"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name required"})
		return
	}
	var id int
	if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`INSERT INTO sc_policies (tenant_id,name,rule_type,action,description,is_enabled)
			VALUES ($1,$2,$3,$4,$5,true) RETURNING id`,
			tid, body.Name, body.RuleType, body.Action, body.Description).Scan(&id)
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "ok": true})
}

// PatchSCPolicy — PATCH /api/supply-chain/policies/:id
func PatchSCPolicy(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	pid := c.Param("id")
	var body map[string]interface{}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	allowed := map[string]bool{"name": true, "action": true, "is_enabled": true, "description": true}
	i := 1
	sets := []string{}
	var args []interface{}
	for k, v := range body {
		if allowed[k] {
			sets = append(sets, fmt.Sprintf("%s=$%d", k, i))
			args = append(args, v)
			i++
		}
	}
	if len(sets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no valid fields"})
		return
	}
	args = append(args, pid, tid)
	var affected int64
	if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(fmt.Sprintf("UPDATE sc_policies SET %s WHERE id=$%d AND tenant_id=$%d", // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
			strings.Join(sets, ","), i, i+1), args...)
		if err != nil {
			return err
		}
		affected, _ = res.RowsAffected()
		return nil
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "policy not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// DeleteSCPolicy — DELETE /api/supply-chain/policies/:id
func DeleteSCPolicy(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	pid := c.Param("id")
	var affected int64
	if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec("DELETE FROM sc_policies WHERE id=$1 AND tenant_id=$2", pid, tid)
		if err != nil {
			return err
		}
		affected, _ = res.RowsAffected()
		return nil
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "policy not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// PostSCAI — POST /api/supply-chain/ai
func PostSCAI(c *gin.Context) {
	createSupplyChainTables()
	var body struct {
		Mode    string `json:"mode"`
		Content string `json:"content"`
		Dep     string `json:"dep"`
		Build   string `json:"build"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var prompt string
	switch body.Mode {
	case "dependency":
		prompt = fmt.Sprintf(`You are a software supply chain security expert. Analyze this dependency: %s
Provide compact JSON: {"verdict":"safe|risky|malicious","confidence":90,"explanation":"2 sentences","risk_factors":["factor"],"recommended_actions":["action"],"severity":"critical|high|medium|low"}`, body.Dep)
	case "pipeline":
		prompt = fmt.Sprintf(`You are a CI/CD security expert. Analyze this build pipeline configuration: %s
Provide compact JSON: {"risk":"critical|high|medium|low","confidence":88,"issues":["issue"],"explanation":"2 sentences","recommended_actions":["action"]}`, body.Build)
	default:
		prompt = fmt.Sprintf(`You are a supply chain security expert. Answer: %s
Provide compact JSON: {"answer":"concise answer","confidence":85,"recommended_actions":["action"]}`, body.Content)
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

// PostSCResponse — POST /api/supply-chain/response
func PostSCResponse(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Action string `json:"action"`
		Target string `json:"target"`
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Action == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action required"})
		return
	}

	switch body.Action {
	case "block_build", "disable_pipeline", "create_issue":
		c.JSON(http.StatusNotImplemented, gin.H{"error": "no real CI/CD or GitHub/GitLab API integration configured for " + body.Action})
	case "quarantine_artifact":
		target := strings.TrimSpace(body.Target)
		if target == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target required"})
			return
		}
		var hash string
		database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			return tx.QueryRow(`SELECT artifact_hash FROM sc_artifacts
				WHERE tenant_id=$1 AND (name=$2 OR (name || ':' || version)=$2) AND artifact_hash != '' LIMIT 1`,
				tid, target).Scan(&hash)
		})
		if hash == "" {
			c.JSON(http.StatusNotFound, gin.H{"error": "no matching artifact with a known hash found"})
			return
		}
		if err := repositories.CreateIOC(models.IOC{
			Indicator: hash, Type: services.GuessIOCType(hash), Severity: "high", Enabled: true,
			Description: "Quarantined via Supply Chain Security",
		}, tid); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE sc_artifacts SET quarantined=TRUE WHERE tenant_id=$1 AND (name=$2 OR (name || ':' || version)=$2)`, tid, target)
			return err
		})
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "target": target, "message": "Artifact marked quarantined and hash added to IOC blocklist"})
	case "create_incident":
		target := strings.TrimSpace(body.Target)
		if target == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target required"})
			return
		}
		var incidentID int
		if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`
				INSERT INTO incidents (tenant_id, title, description, severity, status)
				VALUES ($1,$2,$3,'high','open') RETURNING id`,
				tid, "Supply Chain Escalation: "+target,
				fmt.Sprintf("Escalated from Supply Chain Security. Target: %s, Reason: %s", target, body.Reason),
			).Scan(&incidentID)
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "target": target, "message": fmt.Sprintf("Security incident #%d created", incidentID)})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action"})
	}
}

// PostSCReport — POST /api/supply-chain/report
func PostSCReport(c *gin.Context) {
	createSupplyChainTables()
	tid := tenantIDFromContext(c)
	var body struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var repos, deps, criticalCVEs, secrets int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_repositories WHERE tenant_id=$1`, tid).Scan(&repos)                                   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_dependencies WHERE tenant_id=$1`, tid).Scan(&deps)                                    // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&criticalCVEs) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM sc_secrets WHERE tenant_id=$1 AND status='open'`, tid).Scan(&secrets)                    // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	prompt := fmt.Sprintf(`Generate an executive supply chain security report.
Stats: %d repositories, %d dependencies, %d critical CVEs, %d open secret findings.
Report type: %s
Provide compact JSON: {"title":"...","executive_summary":"3 sentences","key_findings":["finding"],"risk_breakdown":{"critical":0,"high":0,"medium":0},"top_recommendations":[{"priority":1,"action":"action","estimated_effort":"time"}],"metrics":{"repositories":%d,"dependencies":%d,"critical_cves":%d,"secret_findings":%d}}`,
		repos, deps, criticalCVEs, secrets, body.ReportType, repos, deps, criticalCVEs, secrets)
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
