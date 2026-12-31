package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

// ═══════════════════════════════════════════════════════════════════════════════
// Authenticated Production Ingest Endpoints for All 8 Enterprise Security Modules
// ═══════════════════════════════════════════════════════════════════════════════
//
// Each endpoint accepts structured JSON telemetry from external scanners,
// webhooks, CI/CD pipelines, mail relays, K8s admission/Falco/Trivy exporters,
// LDAP/PowerShell AD collectors, ICS/Zeek sensors, or endpoint EDR hooks and
// persists rows strictly within the authenticated caller's tenant transaction.

// ── 1. Cloud Security Ingest (POST /api/cloud/ingest & POST /api/cloud/ingest/push) ──

func PostCloudIngest(c *gin.Context) {
	ingestCloudPayload(c, tenantIDFromContext(c), 0, "")
}

// PostCloudPushIngest authenticates external push scanners / webhooks using a
// per-account X-Cloud-Token header (SHA-256 matched against cloud_accounts.ingest_token_hash).
func PostCloudPushIngest(c *gin.Context) {
	tok := strings.TrimSpace(c.GetHeader("X-Cloud-Token"))
	if tok == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "X-Cloud-Token header required"})
		return
	}
	hash := services.HashCloudIngestToken(tok)
	var tid, acctID int
	var provider string
	// Lookup by unique 256-bit SHA-256 token hash on the app pool
	err := database.DB.QueryRow(`SELECT tenant_id, id, provider FROM cloud_accounts WHERE ingest_token_hash=$1 LIMIT 1`, hash).Scan(&tid, &acctID, &provider)
	if err != nil || tid <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid X-Cloud-Token"})
		return
	}
	ingestCloudPayload(c, tid, acctID, provider)
}

func ingestCloudPayload(c *gin.Context, tid, defaultAccountID int, defaultProvider string) {
	var body struct {
		Assets []struct {
			AccountID       int    `json:"account_id"`
			Name            string `json:"name"`
			ResourceType    string `json:"resource_type"`
			Provider        string `json:"provider"`
			Region          string `json:"region"`
			Owner           string `json:"owner"`
			Tags            string `json:"tags"`
			RiskScore       int    `json:"risk_score"`
			InternetExposed bool   `json:"internet_exposed"`
			Status          string `json:"status"`
		} `json:"assets"`
		Findings []struct {
			AssetID      int    `json:"asset_id"`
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
		} `json:"findings"`
		Identities []struct {
			Name             string `json:"name"`
			IdentityType     string `json:"identity_type"`
			Provider         string `json:"provider"`
			AccountID        string `json:"account_id"`
			Permissions      string `json:"permissions"`
			IsDormant        bool   `json:"is_dormant"`
			MFAEnabled       bool   `json:"mfa_enabled"`
			AccessKeyAgeDays int    `json:"access_key_age_days"`
			RiskLevel        string `json:"risk_level"`
		} `json:"identities"`
		Threats []struct {
			ThreatType     string `json:"threat_type"`
			Provider       string `json:"provider"`
			Region         string `json:"region"`
			SourceIP       string `json:"source_ip"`
			SourceUser     string `json:"source_user"`
			ResourceID     string `json:"resource_id"`
			ResourceType   string `json:"resource_type"`
			Severity       string `json:"severity"`
			Details        string `json:"details"`
			MitreTechnique string `json:"mitre_technique"`
		} `json:"threats"`
		Drift []struct {
			ResourceID    string `json:"resource_id"`
			ResourceType  string `json:"resource_type"`
			ChangeType    string `json:"change_type"`
			PreviousState string `json:"previous_state"`
			NewState      string `json:"new_state"`
			ChangedBy     string `json:"changed_by"`
			Provider      string `json:"provider"`
			Region        string `json:"region"`
			Severity      string `json:"severity"`
		} `json:"drift"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	touchedAccounts := map[int]bool{}
	if defaultAccountID > 0 {
		touchedAccounts[defaultAccountID] = true
	}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, a := range body.Assets {
			if strings.TrimSpace(a.Name) == "" {
				continue
			}
			st := a.Status
			if st == "" {
				st = "active"
			}
			prov := strings.ToLower(strings.TrimSpace(a.Provider))
			if prov == "" {
				prov = defaultProvider
			}
			acctID := a.AccountID
			if acctID <= 0 {
				acctID = defaultAccountID
			}
			var acctArg sql.NullInt64
			if acctID > 0 {
				acctArg = sql.NullInt64{Int64: int64(acctID), Valid: true}
				touchedAccounts[acctID] = true
			}
			if _, err := tx.Exec(`INSERT INTO cloud_assets (tenant_id, account_id, name, resource_type, provider, region, owner, tags, risk_score, internet_exposed, status, last_activity)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())`,
				tid, acctArg, a.Name, a.ResourceType, prov, a.Region, a.Owner, a.Tags, a.RiskScore, a.InternetExposed, st); err != nil {
				return err
			}
			ingested["assets"]++
		}
		for _, f := range body.Findings {
			if strings.TrimSpace(f.Title) == "" {
				continue
			}
			sev := defaultStr(f.Severity, "medium")
			prov := strings.ToLower(strings.TrimSpace(f.Provider))
			if prov == "" {
				prov = defaultProvider
			}
			if _, err := tx.Exec(`INSERT INTO cloud_findings (tenant_id, asset_id, category, title, description, severity, provider, region, resource_type, resource_id, remediation, status, framework, control_id)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'open',$12,$13)`,
				tid, f.AssetID, defaultStr(f.Category, "misconfiguration"), f.Title, f.Description, sev, prov, f.Region, f.ResourceType, f.ResourceID, f.Remediation, f.Framework, f.ControlID); err != nil {
				return err
			}
			ingested["findings"]++
		}
		for _, id := range body.Identities {
			if strings.TrimSpace(id.Name) == "" {
				continue
			}
			prov := strings.ToLower(strings.TrimSpace(id.Provider))
			if prov == "" {
				prov = defaultProvider
			}
			if _, err := tx.Exec(`INSERT INTO cloud_identities (tenant_id, name, identity_type, provider, account_id, permissions, last_used, is_dormant, mfa_enabled, access_key_age_days, risk_level)
				VALUES ($1,$2,$3,$4,$5,$6,NOW(),$7,$8,$9,$10)`,
				tid, id.Name, defaultStr(id.IdentityType, "iam_user"), prov, id.AccountID, id.Permissions, id.IsDormant, id.MFAEnabled, id.AccessKeyAgeDays, defaultStr(id.RiskLevel, "low")); err != nil {
				return err
			}
			ingested["identities"]++
		}
		for _, t := range body.Threats {
			if strings.TrimSpace(t.ThreatType) == "" {
				continue
			}
			prov := strings.ToLower(strings.TrimSpace(t.Provider))
			if prov == "" {
				prov = defaultProvider
			}
			details := strings.TrimSpace(t.Details)
			if details == "" {
				details = "{}"
			}
			if _, err := tx.Exec(`INSERT INTO cloud_threats (tenant_id, threat_type, provider, region, source_ip, source_user, resource_id, resource_type, severity, details, status, mitre_technique)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11)`,
				tid, t.ThreatType, prov, t.Region, t.SourceIP, t.SourceUser, t.ResourceID, t.ResourceType, defaultStr(t.Severity, "high"), details, t.MitreTechnique); err != nil {
				return err
			}
			ingested["threats"]++
		}
		for _, d := range body.Drift {
			if strings.TrimSpace(d.ResourceID) == "" {
				continue
			}
			prov := strings.ToLower(strings.TrimSpace(d.Provider))
			if prov == "" {
				prov = defaultProvider
			}
			if _, err := tx.Exec(`INSERT INTO cloud_drift_events (tenant_id, resource_id, resource_type, change_type, previous_state, new_state, changed_by, provider, region, severity, acknowledged)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,FALSE)`,
				tid, d.ResourceID, d.ResourceType, defaultStr(d.ChangeType, "config_change"), d.PreviousState, d.NewState, d.ChangedBy, prov, d.Region, defaultStr(d.Severity, "medium")); err != nil {
				return err
			}
			ingested["drift"]++
		}
		for acctID := range touchedAccounts {
			_ = services.RecalculateCloudAccountMetrics(tx, tid, acctID)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest cloud telemetry: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 2. Email Security Ingest (POST /api/email/ingest & POST /api/email/ingest/push) ──

func PostEmailIngest(c *gin.Context) {
	ingestEmailPayload(c, tenantIDFromContext(c), 0)
}

// PostEmailPushIngest authenticates mail relays / SEG webhooks / forwarding scripts
// using a per-connector X-Email-Token header (SHA-256 matched against email_connectors.ingest_token_hash).
func PostEmailPushIngest(c *gin.Context) {
	createEmailSecurityTables()
	tok := strings.TrimSpace(c.GetHeader("X-Email-Token"))
	if tok == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "X-Email-Token header required"})
		return
	}
	hash := services.HashEmailIngestToken(tok)
	var tid, connID int
	err := database.DB.QueryRow(`SELECT tenant_id, id FROM email_connectors WHERE ingest_token_hash=$1 LIMIT 1`, hash).Scan(&tid, &connID)
	if err != nil || tid <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid X-Email-Token"})
		return
	}
	ingestEmailPayload(c, tid, connID)
}

func ingestEmailPayload(c *gin.Context, tid, connectorID int) {
	createEmailSecurityTables()
	var body services.EmailIngestBatch
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	summary, err := services.PersistEmailBatch(c.Request.Context(), tid, connectorID, body)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest email telemetry: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"status": "ingested",
		"counts": map[string]int{
			"messages":          summary.MessagesIngested,
			"threats":           summary.ThreatsDetected,
			"attachments":       summary.Attachments,
			"urls":              summary.URLs,
			"reported":          summary.Reported,
			"campaigns_updated": summary.CampaignsUpdated,
			"user_risk_updated": summary.UserRiskUpdated,
		},
		"summary": summary,
	})
}

// ── 3. Containers / Kubernetes Ingest (POST /api/containers/ingest & POST /api/containers/ingest/push) ──

func PostContainerIngest(c *gin.Context) {
	ingestContainerPayload(c, tenantIDFromContext(c), 0)
}

// PostContainerPushIngest authenticates Falco/Trivy/Kyverno/CI-CD/CronJob collectors
// using a per-cluster X-Container-Token header (SHA-256 matched against k8s_clusters.ingest_token_hash).
func PostContainerPushIngest(c *gin.Context) {
	createContainerSecurityTables()
	tok := strings.TrimSpace(c.GetHeader("X-Container-Token"))
	if tok == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "X-Container-Token header required"})
		return
	}
	hash := services.HashContainerIngestToken(tok)
	var tid, clusterID int
	err := database.DB.QueryRow(`SELECT tenant_id, id FROM k8s_clusters WHERE ingest_token_hash=$1 LIMIT 1`, hash).Scan(&tid, &clusterID)
	if err != nil || tid <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid X-Container-Token"})
		return
	}
	ingestContainerPayload(c, tid, clusterID)
}

func ingestContainerPayload(c *gin.Context, tid, clusterID int) {
	createContainerSecurityTables()
	var body services.ContainerIngestBatch
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	summary, err := services.PersistContainerBatch(c.Request.Context(), tid, clusterID, "", body)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest container telemetry: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"status": "ingested",
		"counts": map[string]int{
			"clusters":             summary.Clusters,
			"nodes":                summary.Nodes,
			"pods":                 summary.Pods,
			"images":               summary.Images,
			"runtime_alerts":       summary.RuntimeAlerts,
			"rbac_findings":        summary.RBACFindings,
			"network_policies":     summary.NetworkPolicies,
			"admission_violations": summary.AdmissionViolations,
		},
		"summary": summary,
	})
}

// ── 4. Active Directory Ingest (POST /api/ad/ingest & POST /api/ad/ingest/push) ──

func PostADIngest(c *gin.Context) {
	ingestADPayload(c, tenantIDFromContext(c), 0)
}

// PostADPushIngest authenticates DC PowerShell / Winlogbeat / SharpHound collectors
// using a per-domain X-AD-Token header (SHA-256 matched against ad_domains.ingest_token_hash).
func PostADPushIngest(c *gin.Context) {
	createADSecurityTables()
	tok := strings.TrimSpace(c.GetHeader("X-AD-Token"))
	if tok == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "X-AD-Token header required"})
		return
	}
	hash := services.HashADIngestToken(tok)
	var tid, domainID int
	err := database.DB.QueryRow(`SELECT tenant_id, id FROM ad_domains WHERE ingest_token_hash=$1 LIMIT 1`, hash).Scan(&tid, &domainID)
	if err != nil || tid <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid X-AD-Token"})
		return
	}
	ingestADPayload(c, tid, domainID)
}

func ingestADPayload(c *gin.Context, tid, domainID int) {
	createADSecurityTables()
	var body services.ADIngestBatch
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	summary, err := services.PersistADBatch(c.Request.Context(), tid, domainID, body)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest AD telemetry: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"status": "ingested",
		"counts": map[string]int{
			"forests":            summary.Forests,
			"domains":            summary.Domains,
			"domain_controllers": summary.DomainControllers,
			"users":              summary.Users,
			"computers":          summary.Computers,
			"gpos":               summary.GPOs,
			"events":             summary.Events,
			"attacks":            summary.Attacks,
		},
		"summary": summary,
	})
}

// ── 5. Supply Chain Ingest (POST /api/supply-chain/ingest & POST /api/supply-chain/ingest/push) ──

func PostSupplyChainIngest(c *gin.Context) {
	ingestSupplyChainPayload(c, tenantIDFromContext(c), 0)
}

// PostSupplyChainPushIngest authenticates CI/CD pipelines (GitHub Actions, GitLab CI,
// Jenkins, Syft/Trivy/Grype/Gitleaks) using a per-repository X-SupplyChain-Token header.
func PostSupplyChainPushIngest(c *gin.Context) {
	createSupplyChainTables()
	tok := strings.TrimSpace(c.GetHeader("X-SupplyChain-Token"))
	if tok == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "X-SupplyChain-Token header required"})
		return
	}
	hash := services.HashSCIngestToken(tok)
	var tid, repoID int
	err := database.DB.QueryRow(`SELECT tenant_id, id FROM sc_repositories WHERE ingest_token_hash=$1 LIMIT 1`, hash).Scan(&tid, &repoID)
	if err != nil || tid <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid X-SupplyChain-Token"})
		return
	}
	ingestSupplyChainPayload(c, tid, repoID)
}

func ingestSupplyChainPayload(c *gin.Context, tid, defaultRepoID int) {
	createSupplyChainTables()
	var body struct {
		Repositories []struct {
			Name              string `json:"name"`
			Owner             string `json:"owner"`
			Platform          string `json:"platform"`
			Language          string `json:"language"`
			DefaultBranch     string `json:"default_branch"`
			ContributorCount  int    `json:"contributor_count"`
			IsPrivate         bool   `json:"is_private"`
			DepCount          int    `json:"dep_count"`
			RiskScore         int    `json:"risk_score"`
			BranchProtected   *bool  `json:"branch_protected"`
			SignedCommitsRate *int   `json:"signed_commits_rate"`
			SignedTagsRate    *int   `json:"signed_tags_rate"`
		} `json:"repositories"`
		CodeIntegrity *struct {
			RepoID            int  `json:"repo_id"`
			BranchProtected   bool `json:"branch_protected"`
			SignedCommitsRate int  `json:"signed_commits_rate"`
			SignedTagsRate    int  `json:"signed_tags_rate"`
		} `json:"code_integrity"`
		SBOMDocument json.RawMessage `json:"sbom_document"`
		Dependencies []struct {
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
		} `json:"dependencies"`
		Vulnerabilities []struct {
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
		} `json:"vulnerabilities"`
		SBOMs []struct {
			RepoID             int    `json:"repo_id"`
			ArtifactName       string `json:"artifact_name"`
			Format             string `json:"format"`
			ComponentCount     int    `json:"component_count"`
			LicenseCount       int    `json:"license_count"`
			SupplierCount      int    `json:"supplier_count"`
			HasVulnerabilities bool   `json:"has_vulnerabilities"`
		} `json:"sboms"`
		Pipelines []struct {
			RepoID              int    `json:"repo_id"`
			Name                string `json:"name"`
			Platform            string `json:"platform"`
			Status              string `json:"status"`
			HasSecrets          bool   `json:"has_secrets"`
			HasUntrustedActions bool   `json:"has_untrusted_actions"`
			HasPinnedVersions   bool   `json:"has_pinned_versions"`
			UntrustedActions    string `json:"untrusted_actions"`
			RiskScore           int    `json:"risk_score"`
		} `json:"pipelines"`
		Artifacts []struct {
			PipelineID          int    `json:"pipeline_id"`
			Name                string `json:"name"`
			ArtifactType        string `json:"artifact_type"`
			Version             string `json:"version"`
			IsSigned            bool   `json:"is_signed"`
			HasSBOM             bool   `json:"has_sbom"`
			ArtifactHash        string `json:"artifact_hash"`
			ProvenanceAvailable bool   `json:"provenance_available"`
			Builder             string `json:"builder"`
			SourceCommit        string `json:"source_commit"`
			SLSALevel           int    `json:"slsa_level"`
			Attestation         string `json:"attestation"`
			RiskScore           int    `json:"risk_score"`
		} `json:"artifacts"`
		Secrets []struct {
			RepoID     int    `json:"repo_id"`
			SecretType string `json:"secret_type"`
			FilePath   string `json:"file_path"`
			CommitHash string `json:"commit_hash"`
			Severity   string `json:"severity"`
		} `json:"secrets"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	touchedRepos := map[int]bool{}
	if defaultRepoID > 0 {
		touchedRepos[defaultRepoID] = true
	}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, r := range body.Repositories {
			if strings.TrimSpace(r.Name) == "" {
				continue
			}
			bp := false
			scr := 0
			str := 0
			ic := false
			if r.BranchProtected != nil {
				bp = *r.BranchProtected
				ic = true
			}
			if r.SignedCommitsRate != nil {
				scr = *r.SignedCommitsRate
				ic = true
			}
			if r.SignedTagsRate != nil {
				str = *r.SignedTagsRate
				ic = true
			}
			var newID int
			if err := tx.QueryRow(`INSERT INTO sc_repositories (tenant_id, name, owner, platform, language, default_branch, last_commit, contributor_count, is_private, dep_count, risk_score, status, last_sync, branch_protected, signed_commits_rate, signed_tags_rate, integrity_checked)
				VALUES ($1,$2,$3,$4,$5,$6,NOW(),$7,$8,$9,$10,'connected',NOW(),$11,$12,$13,$14) RETURNING id`,
				tid, r.Name, r.Owner, defaultStr(r.Platform, "github"), r.Language, defaultStr(r.DefaultBranch, "main"), r.ContributorCount, r.IsPrivate, r.DepCount, r.RiskScore, bp, scr, str, ic).Scan(&newID); err != nil {
				return err
			}
			if defaultRepoID == 0 {
				defaultRepoID = newID
			}
			touchedRepos[newID] = true
			ingested["repositories"]++
		}
		if body.CodeIntegrity != nil {
			targetRepo := body.CodeIntegrity.RepoID
			if targetRepo <= 0 {
				targetRepo = defaultRepoID
			}
			if targetRepo > 0 {
				if _, err := tx.Exec(`UPDATE sc_repositories SET branch_protected=$1, signed_commits_rate=$2, signed_tags_rate=$3, integrity_checked=TRUE, status='connected', last_sync=NOW(), last_error='' WHERE tenant_id=$4 AND id=$5`,
					body.CodeIntegrity.BranchProtected, body.CodeIntegrity.SignedCommitsRate, body.CodeIntegrity.SignedTagsRate, tid, targetRepo); err != nil {
					return err
				}
				touchedRepos[targetRepo] = true
				ingested["code_integrity"]++
			}
		}
		if len(body.SBOMDocument) > 0 && string(body.SBOMDocument) != "null" {
			parsed, perr := services.ParseSBOMDocument(body.SBOMDocument, "")
			if perr != nil {
				return perr
			}
			if _, ierr := services.InsertParsedSBOM(tx, tid, defaultRepoID, parsed); ierr != nil {
				return ierr
			}
			ingested["sboms"]++
			ingested["dependencies"] += len(parsed.Dependencies)
		}
		for _, d := range body.Dependencies {
			if strings.TrimSpace(d.PackageName) == "" {
				continue
			}
			rid := d.RepoID
			if rid <= 0 {
				rid = defaultRepoID
			}
			if rid > 0 {
				touchedRepos[rid] = true
			}
			if _, err := tx.Exec(`INSERT INTO sc_dependencies (tenant_id, repo_id, package_name, version, latest_version, ecosystem, license, cve_count, is_direct, is_outdated, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				tid, rid, d.PackageName, d.Version, d.LatestVersion, d.Ecosystem, d.License, d.CVECount, d.IsDirect, d.IsOutdated, d.RiskScore); err != nil {
				return err
			}
			ingested["dependencies"]++
		}
		for _, v := range body.Vulnerabilities {
			if strings.TrimSpace(v.CVEID) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_vulnerabilities (tenant_id, dep_id, cve_id, cvss, epss, is_kev, fix_version, has_exploit, severity, description, affected_projects)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				tid, v.DepID, v.CVEID, v.CVSS, v.EPSS, v.IsKEV, v.FixVersion, v.HasExploit, defaultStr(v.Severity, "high"), v.Description, v.AffectedProjects); err != nil {
				return err
			}
			ingested["vulnerabilities"]++
		}
		for _, s := range body.SBOMs {
			if strings.TrimSpace(s.ArtifactName) == "" {
				continue
			}
			rid := s.RepoID
			if rid <= 0 {
				rid = defaultRepoID
			}
			if _, err := tx.Exec(`INSERT INTO sc_sboms (tenant_id, repo_id, artifact_name, format, component_count, license_count, supplier_count, has_vulnerabilities, generated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW())`,
				tid, rid, s.ArtifactName, defaultStr(s.Format, "cyclonedx"), s.ComponentCount, s.LicenseCount, s.SupplierCount, s.HasVulnerabilities); err != nil {
				return err
			}
			ingested["sboms"]++
		}
		for _, p := range body.Pipelines {
			if strings.TrimSpace(p.Name) == "" {
				continue
			}
			rid := p.RepoID
			if rid <= 0 {
				rid = defaultRepoID
			}
			if rid > 0 {
				touchedRepos[rid] = true
			}
			if _, err := tx.Exec(`INSERT INTO sc_build_pipelines (tenant_id, repo_id, name, platform, status, last_run, has_secrets, has_untrusted_actions, has_pinned_versions, untrusted_actions, risk_score)
				VALUES ($1,$2,$3,$4,$5,NOW(),$6,$7,$8,$9,$10)`,
				tid, rid, p.Name, defaultStr(p.Platform, "github_actions"), defaultStr(p.Status, "passing"), p.HasSecrets, p.HasUntrustedActions, p.HasPinnedVersions, p.UntrustedActions, p.RiskScore); err != nil {
				return err
			}
			ingested["pipelines"]++
		}
		for _, a := range body.Artifacts {
			if strings.TrimSpace(a.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO sc_artifacts (tenant_id, pipeline_id, name, artifact_type, version, is_signed, has_sbom, artifact_hash, provenance_available, builder, source_commit, slsa_level, attestation, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
				tid, a.PipelineID, a.Name, defaultStr(a.ArtifactType, "container"), a.Version, a.IsSigned, a.HasSBOM, a.ArtifactHash, a.ProvenanceAvailable, a.Builder, a.SourceCommit, a.SLSALevel, a.Attestation, a.RiskScore); err != nil {
				return err
			}
			ingested["artifacts"]++
		}
		for _, s := range body.Secrets {
			if strings.TrimSpace(s.SecretType) == "" {
				continue
			}
			rid := s.RepoID
			if rid <= 0 {
				rid = defaultRepoID
			}
			if rid > 0 {
				touchedRepos[rid] = true
			}
			if _, err := tx.Exec(`INSERT INTO sc_secrets (tenant_id, repo_id, secret_type, file_path, commit_hash, severity, status)
				VALUES ($1,$2,$3,$4,$5,$6,'open')`,
				tid, rid, s.SecretType, s.FilePath, s.CommitHash, defaultStr(s.Severity, "critical")); err != nil {
				return err
			}
			ingested["secrets"]++
		}
		if defaultRepoID > 0 {
			_, _ = tx.Exec(`UPDATE sc_repositories SET status='connected', last_sync=NOW(), last_error='' WHERE tenant_id=$1 AND id=$2`, tid, defaultRepoID)
		}
		for rid := range touchedRepos {
			_ = services.RecalculateSCRepoMetrics(tx, tid, rid)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest supply chain telemetry: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 6. OT / ICS Ingest (POST /api/ot/ingest & POST /api/ot/ingest/push) ──────

func PostOTIngest(c *gin.Context) {
	ingestOTPayload(c, tenantIDFromContext(c), 0, "", "")
}

// PostOTPushIngest authenticates passive OT/ICS network sensors (Zeek, Suricata,
// Nozomi, Claroty, Dragos, SPAN/TAP gateways) via per-sensor X-OT-Token header.
func PostOTPushIngest(c *gin.Context) {
	createOTICSTables()
	tok := strings.TrimSpace(c.GetHeader("X-OT-Token"))
	if tok == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "X-OT-Token header required"})
		return
	}
	hash := services.HashOTIngestToken(tok)
	var tid, sensorID int
	var site, zone string
	err := database.DB.QueryRow(`SELECT tenant_id, id, site, zone FROM ot_sensors WHERE ingest_token_hash=$1 LIMIT 1`, hash).Scan(&tid, &sensorID, &site, &zone)
	if err != nil || tid <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid X-OT-Token"})
		return
	}
	ingestOTPayload(c, tid, sensorID, site, zone)
}

func ingestOTPayload(c *gin.Context, tid, sensorID int, defaultSite, defaultZone string) {
	createOTICSTables()
	var body struct {
		Assets []struct {
			Name            string `json:"name"`
			AssetType       string `json:"asset_type"`
			Vendor          string `json:"vendor"`
			Model           string `json:"model"`
			Firmware        string `json:"firmware"`
			IP              string `json:"ip"`
			MAC             string `json:"mac"`
			Zone            string `json:"zone"`
			Site            string `json:"site"`
			PurdueLevel     int    `json:"purdue_level"`
			Criticality     string `json:"criticality"`
			RiskScore       int    `json:"risk_score"`
			InternetExposed bool   `json:"internet_exposed"`
			IsOnline        bool   `json:"is_online"`
			UptimeHours     int    `json:"uptime_hours"`
		} `json:"assets"`
		Traffic []struct {
			SrcIP        string `json:"src_ip"`
			DstIP        string `json:"dst_ip"`
			Protocol     string `json:"protocol"`
			FunctionCode string `json:"function_code"`
			Operation    string `json:"operation"`
			RegisterAddr string `json:"register_addr"`
			Value        string `json:"value"`
			IsAuthorized bool   `json:"is_authorized"`
			Severity     string `json:"severity"`
		} `json:"traffic"`
		Alerts []struct {
			AssetID     int    `json:"asset_id"`
			AlertType   string `json:"alert_type"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Severity    string `json:"severity"`
			Protocol    string `json:"protocol"`
			SrcIP       string `json:"src_ip"`
		} `json:"alerts"`
		Zones []struct {
			Name             string `json:"name"`
			PurdueLevel      int    `json:"purdue_level"`
			AssetCount       int    `json:"asset_count"`
			AllowedProtocols string `json:"allowed_protocols"`
			FirewallPolicy   string `json:"firewall_policy"`
			RiskScore        int    `json:"risk_score"`
		} `json:"zones"`
		FirmwareChanges []struct {
			AssetID         int    `json:"asset_id"`
			FirmwareVersion string `json:"firmware_version"`
			PreviousVersion string `json:"previous_version"`
			ChangedBy       string `json:"changed_by"`
			IsAuthorized    bool   `json:"is_authorized"`
		} `json:"firmware_changes"`
		Vulnerabilities []struct {
			AssetID                   int     `json:"asset_id"`
			CVEID                     string  `json:"cve_id"`
			CVSS                      float64 `json:"cvss"`
			Severity                  string  `json:"severity"`
			Title                     string  `json:"title"`
			VendorAdvisory            string  `json:"vendor_advisory"`
			PatchAvailable            bool    `json:"patch_available"`
			RequiresMaintenanceWindow bool    `json:"requires_maintenance_window"`
		} `json:"vulnerabilities"`
		Baselines []struct {
			BaselineType string `json:"baseline_type"`
			Description  string `json:"description"`
			IsActive     *bool  `json:"is_active"`
		} `json:"baselines"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, a := range body.Assets {
			if strings.TrimSpace(a.Name) == "" {
				continue
			}
			z := strings.TrimSpace(a.Zone)
			if z == "" {
				z = defaultZone
			}
			site := strings.TrimSpace(a.Site)
			if site == "" {
				site = defaultSite
			}
			exposed := a.InternetExposed || services.IsPublicIP(a.IP)
			if _, err := tx.Exec(`INSERT INTO ot_assets (tenant_id, sensor_id, name, asset_type, vendor, model, firmware, ip, mac, zone, site, purdue_level, criticality, risk_score, internet_exposed, is_online, uptime_hours, last_seen)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,NOW())`,
				tid, sensorID, a.Name, defaultStr(a.AssetType, "plc"), a.Vendor, a.Model, a.Firmware, a.IP, a.MAC, z, site, a.PurdueLevel, defaultStr(a.Criticality, "high"), a.RiskScore, exposed, a.IsOnline, a.UptimeHours); err != nil {
				return err
			}
			ingested["assets"]++
		}
		for _, t := range body.Traffic {
			if strings.TrimSpace(t.Protocol) == "" {
				continue
			}
			proto := services.NormalizeOTProtocolLabel(t.Protocol)
			if _, err := tx.Exec(`INSERT INTO ot_traffic (tenant_id, src_ip, dst_ip, protocol, function_code, operation, register_addr, value, is_authorized, severity)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				tid, t.SrcIP, t.DstIP, proto, t.FunctionCode, t.Operation, t.RegisterAddr, t.Value, t.IsAuthorized, defaultStr(t.Severity, "info")); err != nil {
				return err
			}
			ingested["traffic"]++
		}
		for _, al := range body.Alerts {
			if strings.TrimSpace(al.Title) == "" {
				continue
			}
			proto := al.Protocol
			if proto != "" {
				proto = services.NormalizeOTProtocolLabel(proto)
			}
			if _, err := tx.Exec(`INSERT INTO ot_alerts (tenant_id, asset_id, alert_type, title, description, severity, protocol, src_ip, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open')`,
				tid, al.AssetID, defaultStr(al.AlertType, "unauthorized_command"), al.Title, al.Description, defaultStr(al.Severity, "high"), proto, al.SrcIP); err != nil {
				return err
			}
			ingested["alerts"]++
		}
		for _, z := range body.Zones {
			if strings.TrimSpace(z.Name) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_zones (tenant_id, name, purdue_level, asset_count, allowed_protocols, firewall_policy, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				tid, z.Name, z.PurdueLevel, z.AssetCount, z.AllowedProtocols, z.FirewallPolicy, z.RiskScore); err != nil {
				return err
			}
			ingested["zones"]++
		}
		for _, f := range body.FirmwareChanges {
			if strings.TrimSpace(f.FirmwareVersion) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_firmware (tenant_id, asset_id, firmware_version, previous_version, changed_at, changed_by, is_authorized)
				VALUES ($1,$2,$3,$4,NOW(),$5,$6)`,
				tid, f.AssetID, f.FirmwareVersion, f.PreviousVersion, f.ChangedBy, f.IsAuthorized); err != nil {
				return err
			}
			ingested["firmware_changes"]++
		}
		for _, v := range body.Vulnerabilities {
			if strings.TrimSpace(v.CVEID) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ot_vulnerabilities (tenant_id, asset_id, cve_id, cvss, severity, title, vendor_advisory, patch_available, requires_maintenance_window)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				tid, v.AssetID, v.CVEID, v.CVSS, defaultStr(v.Severity, "high"), v.Title, v.VendorAdvisory, v.PatchAvailable, v.RequiresMaintenanceWindow); err != nil {
				return err
			}
			ingested["vulnerabilities"]++
		}
		for _, b := range body.Baselines {
			if strings.TrimSpace(b.BaselineType) == "" {
				continue
			}
			active := true
			if b.IsActive != nil {
				active = *b.IsActive
			}
			if _, err := tx.Exec(`INSERT INTO ot_baselines (tenant_id, baseline_type, description, learned_at, is_active)
				VALUES ($1,$2,$3,NOW(),$4)`,
				tid, strings.TrimSpace(b.BaselineType), b.Description, active); err != nil {
				return err
			}
			ingested["baselines"]++
		}
		if sensorID > 0 {
			_, _ = tx.Exec(`UPDATE ot_sensors SET status='connected', last_sync=NOW(), last_error='' WHERE tenant_id=$1 AND id=$2`, tid, sensorID)
		}
		if learned, lerr := services.LearnOTBaselines(tx, tid); lerr == nil && learned > 0 {
			ingested["baselines_learned"] = learned
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest OT telemetry: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 7. Process Injection Ingest (POST /api/pi/ingest & POST /api/pi/ingest/push) ──

func PostPIIngest(c *gin.Context) {
	ingestPIPayload(c, tenantIDFromContext(c), 0, "")
}

// PostPIPushIngest authenticates external Sysmon/ETW forwarders, HollowsHunter /
// PE-sieve / Moneta memory scanners, and Linux eBPF/ptrace sensors via X-PI-Token.
func PostPIPushIngest(c *gin.Context) {
	createProcessInjectionTables()
	tok := strings.TrimSpace(c.GetHeader("X-PI-Token"))
	if tok == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "X-PI-Token header required"})
		return
	}
	hash := services.HashPIIngestToken(tok)
	var tid, collectorID int
	var defaultHost string
	err := database.DB.QueryRow(`SELECT tenant_id, id, hostname FROM pi_collectors WHERE ingest_token_hash=$1 LIMIT 1`, hash).Scan(&tid, &collectorID, &defaultHost)
	if err != nil || tid <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid X-PI-Token"})
		return
	}
	ingestPIPayload(c, tid, collectorID, defaultHost)
}

func ingestPIPayload(c *gin.Context, tid, collectorID int, defaultHostname string) {
	createProcessInjectionTables()
	var body struct {
		Processes []struct {
			AgentID        int    `json:"agent_id"`
			Hostname       string `json:"hostname"`
			Name           string `json:"name"`
			PID            int    `json:"pid"`
			PPID           int    `json:"ppid"`
			Username       string `json:"username"`
			Cmdline        string `json:"cmdline"`
			Path           string `json:"path"`
			Signature      string `json:"signature"`
			SHA256         string `json:"sha256"`
			IntegrityLevel string `json:"integrity_level"`
			RiskScore      int    `json:"risk_score"`
		} `json:"processes"`
		Injections []struct {
			SrcPID         int    `json:"src_pid"`
			SrcName        string `json:"src_name"`
			DstPID         int    `json:"dst_pid"`
			DstName        string `json:"dst_name"`
			Technique      string `json:"technique"`
			APICall        string `json:"api_call"`
			Hostname       string `json:"hostname"`
			SHA256         string `json:"sha256"`
			Severity       string `json:"severity"`
			MitreTechnique string `json:"mitre_technique"`
		} `json:"injections"`
		Memory []struct {
			PID               int     `json:"pid"`
			ProcessName       string  `json:"process_name"`
			Hostname          string  `json:"hostname"`
			RegionType        string  `json:"region_type"`
			BaseAddr          string  `json:"base_addr"`
			SizeBytes         int64   `json:"size_bytes"`
			Protection        string  `json:"protection"`
			IsExecutable      bool    `json:"is_executable"`
			IsSuspicious      bool    `json:"is_suspicious"`
			Entropy           float64 `json:"entropy"`
			ContainsShellcode bool    `json:"contains_shellcode"`
			IsBacked          bool    `json:"is_backed"`
		} `json:"memory"`
		APICalls []struct {
			PID          int    `json:"pid"`
			ProcessName  string `json:"process_name"`
			TargetPID    int    `json:"target_pid"`
			APIName      string `json:"api_name"`
			Parameters   string `json:"parameters"`
			Hostname     string `json:"hostname"`
			IsSuspicious bool   `json:"is_suspicious"`
		} `json:"api_calls"`
		Modules []struct {
			AgentID      int    `json:"agent_id"`
			Hostname     string `json:"hostname"`
			PID          int    `json:"pid"`
			ProcessName  string `json:"process_name"`
			ModuleName   string `json:"module_name"`
			ModulePath   string `json:"module_path"`
			BaseAddress  string `json:"base_address"`
			IsSigned     bool   `json:"is_signed"`
			IsSuspicious bool   `json:"is_suspicious"`
			SHA256       string `json:"sha256"`
		} `json:"modules"`
		Handles []struct {
			AgentID       int    `json:"agent_id"`
			Hostname      string `json:"hostname"`
			SourcePID     int    `json:"source_pid"`
			SourceProcess string `json:"source_process"`
			TargetPID     int    `json:"target_pid"`
			TargetProcess string `json:"target_process"`
			HandleType    string `json:"handle_type"`
			AccessMask    string `json:"access_mask"`
			IsSuspicious  bool   `json:"is_suspicious"`
		} `json:"handles"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	totalEvents := 0
	hostOrDefault := func(h string) string {
		if strings.TrimSpace(h) != "" {
			return strings.TrimSpace(h)
		}
		return defaultHostname
	}
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, p := range body.Processes {
			if strings.TrimSpace(p.Name) == "" {
				continue
			}
			risk := p.RiskScore
			if risk == 0 {
				risk = services.ScoreProcessRisk(p.Name, p.Cmdline, p.Username)
			}
			if _, err := tx.Exec(`INSERT INTO pi_processes (tenant_id, agent_id, hostname, name, pid, ppid, username, cmdline, path, signature, sha256, integrity_level, start_time, risk_score)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW(),$13)`,
				tid, p.AgentID, hostOrDefault(p.Hostname), p.Name, p.PID, p.PPID, p.Username, p.Cmdline, p.Path, p.Signature, p.SHA256, defaultStr(p.IntegrityLevel, "Medium"), risk); err != nil {
				return err
			}
			ingested["processes"]++
			totalEvents++
		}
		for _, inj := range body.Injections {
			if strings.TrimSpace(inj.Technique) == "" {
				continue
			}
			host := hostOrDefault(inj.Hostname)
			var injID int
			if err := tx.QueryRow(`INSERT INTO pi_injections (tenant_id, src_pid, src_name, dst_pid, dst_name, technique, api_call, hostname, sha256, severity, status, mitre_technique)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11) RETURNING id`,
				tid, inj.SrcPID, inj.SrcName, inj.DstPID, inj.DstName, inj.Technique, inj.APICall, host, inj.SHA256, defaultStr(inj.Severity, "critical"), defaultStr(inj.MitreTechnique, "T1055")).Scan(&injID); err != nil {
				return err
			}
			_, _ = tx.Exec(`INSERT INTO pi_alerts (tenant_id, injection_id, title, description, technique, severity, mitre_technique, hostname, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open')`,
				tid, injID, fmt.Sprintf("%s: %s -> %s", inj.Technique, inj.SrcName, inj.DstName),
				fmt.Sprintf("Detected %s via %s from PID %d (%s) into PID %d (%s)", inj.Technique, inj.APICall, inj.SrcPID, inj.SrcName, inj.DstPID, inj.DstName),
				inj.Technique, defaultStr(inj.Severity, "critical"), defaultStr(inj.MitreTechnique, "T1055"), host)
			ingested["injections"]++
			totalEvents++
		}
		for _, m := range body.Memory {
			if strings.TrimSpace(m.BaseAddr) == "" {
				continue
			}
			prot := defaultStr(m.Protection, "PAGE_EXECUTE_READWRITE")
			susp := m.IsSuspicious || m.ContainsShellcode || (services.IsRWXProtection(prot) && !m.IsBacked)
			if _, err := tx.Exec(`INSERT INTO pi_memory (tenant_id, pid, process_name, hostname, region_type, base_addr, size_bytes, protection, is_executable, is_suspicious, entropy, contains_shellcode, is_backed)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
				tid, m.PID, m.ProcessName, hostOrDefault(m.Hostname), defaultStr(m.RegionType, "MEM_PRIVATE"), m.BaseAddr, m.SizeBytes, prot, m.IsExecutable || services.IsRWXProtection(prot), susp, m.Entropy, m.ContainsShellcode, m.IsBacked); err != nil {
				return err
			}
			ingested["memory"]++
			totalEvents++
		}
		for _, ac := range body.APICalls {
			if strings.TrimSpace(ac.APIName) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO pi_api_calls (tenant_id, pid, process_name, target_pid, api_name, parameters, hostname, is_suspicious)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
				tid, ac.PID, ac.ProcessName, ac.TargetPID, ac.APIName, ac.Parameters, hostOrDefault(ac.Hostname), ac.IsSuspicious); err != nil {
				return err
			}
			ingested["api_calls"]++
			totalEvents++
		}
		for _, mod := range body.Modules {
			if strings.TrimSpace(mod.ModuleName) == "" && strings.TrimSpace(mod.BaseAddress) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO pi_modules (tenant_id, agent_id, hostname, pid, process_name, module_name, module_path, base_address, is_signed, is_suspicious, sha256)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				tid, mod.AgentID, hostOrDefault(mod.Hostname), mod.PID, mod.ProcessName, mod.ModuleName, mod.ModulePath, mod.BaseAddress, mod.IsSigned, mod.IsSuspicious, mod.SHA256); err != nil {
				return err
			}
			ingested["modules"]++
			totalEvents++
		}
		for _, h := range body.Handles {
			if strings.TrimSpace(h.SourceProcess) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO pi_handles (tenant_id, agent_id, hostname, source_pid, source_process, target_pid, target_process, handle_type, access_mask, is_suspicious)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				tid, h.AgentID, hostOrDefault(h.Hostname), h.SourcePID, h.SourceProcess, h.TargetPID, h.TargetProcess, defaultStr(h.HandleType, "Process"), h.AccessMask, h.IsSuspicious); err != nil {
				return err
			}
			ingested["handles"]++
			totalEvents++
		}
		if collectorID > 0 {
			_, _ = tx.Exec(`UPDATE pi_collectors SET status='connected', last_sync=NOW(), events_ingested=events_ingested+$1 WHERE tenant_id=$2 AND id=$3`,
				totalEvents, tid, collectorID)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest process injection telemetry: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

// ── 8. Defense Evasion Ingest (POST /api/defense-evasion/ingest) ──────────────

func PostDEIngest(c *gin.Context) {
	ingestDEPayload(c, tenantIDFromContext(c), 0, "")
}

// PostDEPushIngest authenticates external Sysmon/WEF, auditd, and EDR tamper forwarders
// via X-DE-Token header against de_collectors.
func PostDEPushIngest(c *gin.Context) {
	createDefenseEvasionTables()
	tok := strings.TrimSpace(c.GetHeader("X-DE-Token"))
	if tok == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "X-DE-Token header required"})
		return
	}
	hash := services.HashDEIngestToken(tok)
	var tid, collectorID int
	var defaultHost string
	err := database.DB.QueryRow(`SELECT tenant_id, id, hostname FROM de_collectors WHERE ingest_token_hash=$1 LIMIT 1`, hash).Scan(&tid, &collectorID, &defaultHost)
	if err != nil || tid <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid X-DE-Token"})
		return
	}
	ingestDEPayload(c, tid, collectorID, defaultHost)
}

func ingestDEPayload(c *gin.Context, tid, collectorID int, defaultHostname string) {
	createDefenseEvasionTables()
	var body struct {
		Events []struct {
			Hostname    string `json:"hostname"`
			Category    string `json:"category"`
			Technique   string `json:"technique"`
			MitreID     string `json:"mitre_id"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			ProcessName string `json:"process_name"`
			Cmdline     string `json:"cmdline"`
			UserName    string `json:"user_name"`
		} `json:"events"`
		Controls []struct {
			Hostname    string `json:"hostname"`
			ControlName string `json:"control_name"`
			ControlType string `json:"control_type"`
			Status      string `json:"status"`
			Version     string `json:"version"`
			Tampered    bool   `json:"tampered"`
		} `json:"controls"`
		Tamper []struct {
			Hostname  string `json:"hostname"`
			Target    string `json:"target"`
			Action    string `json:"action"`
			ActorPID  int    `json:"actor_pid"`
			ActorName string `json:"actor_name"`
			Severity  string `json:"severity"`
			MitreID   string `json:"mitre_id"`
		} `json:"tamper"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	ingested := map[string]int{}
	total := 0
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		for _, e := range body.Events {
			if strings.TrimSpace(e.Technique) == "" {
				continue
			}
			host := defaultStr(e.Hostname, defaultHostname)
			proc := defaultStr(e.ProcessName, services.ExtractDEProcessName(e.Cmdline, e.Description))
			if _, err := tx.Exec(`INSERT INTO de_events (tenant_id, hostname, category, technique, mitre_id, severity, status, description, process_name, cmdline, user_name)
				VALUES ($1,$2,$3,$4,$5,$6,'open',$7,$8,$9,$10)`,
				tid, host, defaultStr(e.Category, "control_tampering"), e.Technique, defaultStr(e.MitreID, "T1562"), defaultStr(e.Severity, "high"), e.Description, proc, e.Cmdline, e.UserName); err != nil {
				return err
			}
			ingested["events"]++
			total++
		}
		for _, ctrl := range body.Controls {
			if strings.TrimSpace(ctrl.ControlName) == "" {
				continue
			}
			host := defaultStr(ctrl.Hostname, defaultHostname)
			if err := services.UpsertDEControl(tx, tid, host, ctrl.ControlName, defaultStr(ctrl.ControlType, "edr"), defaultStr(ctrl.Status, "active"), ctrl.Version, time.Now().UTC(), ctrl.Tampered); err != nil {
				return err
			}
			ingested["controls"]++
			total++
		}
		for _, t := range body.Tamper {
			if strings.TrimSpace(t.Target) == "" {
				continue
			}
			host := defaultStr(t.Hostname, defaultHostname)
			if _, err := tx.Exec(`INSERT INTO de_tamper (tenant_id, hostname, target, action, actor_pid, actor_name, severity, mitre_id, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open')`,
				tid, host, t.Target, defaultStr(t.Action, "disabled"), t.ActorPID, t.ActorName, defaultStr(t.Severity, "critical"), defaultStr(t.MitreID, "T1562.001")); err != nil {
				return err
			}
			ingested["tamper"]++
			total++
		}
		if ingested["events"] > 0 {
			if _, cerr := services.RebuildDECorrelations(tx, tid); cerr != nil {
				return cerr
			}
		}
		if collectorID > 0 {
			if _, err := tx.Exec(`UPDATE de_collectors SET status='connected', events_ingested=events_ingested+$1, last_sync=NOW() WHERE tenant_id=$2 AND id=$3`,
				total, tid, collectorID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to ingest defense evasion telemetry"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"status": "ingested", "counts": ingested})
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
