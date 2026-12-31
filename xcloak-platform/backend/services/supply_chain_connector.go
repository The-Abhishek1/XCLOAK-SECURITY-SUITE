package services

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"xcloak-platform/database"
)

// SCCredentials holds read-only GitHub / GitLab API credentials.
// Encrypted with AES-256-GCM before storage in sc_repositories.credentials_enc.
type SCCredentials struct {
	APIBaseURL         string `json:"api_base_url,omitempty"`
	AccessToken        string `json:"access_token,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
}

// SCTestResult summarizes a live read-only GitHub / GitLab API connectivity check.
type SCTestResult struct {
	Connected     bool   `json:"connected"`
	Platform      string `json:"platform"`
	RepoFullName  string `json:"repo_full_name,omitempty"`
	DefaultBranch string `json:"default_branch,omitempty"`
	Language      string `json:"language,omitempty"`
	IsPrivate     bool   `json:"is_private"`
	Message       string `json:"message"`
}

// SCSyncSummary summarizes a live GitHub/GitLab API sync or push-ingest batch.
type SCSyncSummary struct {
	RepoID            int      `json:"repo_id"`
	Platform          string   `json:"platform"`
	Dependencies      int      `json:"dependencies"`
	Pipelines         int      `json:"pipelines"`
	SBOMs             int      `json:"sboms"`
	BranchProtected   bool     `json:"branch_protected"`
	SignedCommitsRate int      `json:"signed_commits_rate"`
	SignedTagsRate    int      `json:"signed_tags_rate"`
	Warnings          []string `json:"warnings,omitempty"`
	SyncedAt          string   `json:"synced_at"`
}

// ParsedSBOMDep represents a single package extracted from a CycloneDX or SPDX document.
type ParsedSBOMDep struct {
	PackageName string
	Version     string
	Ecosystem   string
	License     string
	IsDirect    bool
}

// ParsedSBOM summarizes a parsed CycloneDX or SPDX SBOM JSON document.
type ParsedSBOM struct {
	ArtifactName   string
	Format         string // "cyclonedx" or "spdx"
	ComponentCount int
	LicenseCount   int
	SupplierCount  int
	Dependencies   []ParsedSBOMDep
}

// ── AES-256-GCM Encryption & Push Token Helpers ───────────────────────────────

func scCredKey() []byte {
	secret := os.Getenv("ENCRYPTION_KEY")
	if secret == "" {
		secret = os.Getenv("JWT_SECRET")
	}
	if secret == "" {
		secret = "xcloak-sc-cred-dev-fallback-key"
	}
	h := sha256.Sum256([]byte("xcloak:sc_creds:v1:" + secret))
	return h[:]
}

// EncryptSCCredentials encrypts Supply Chain API credentials using AES-256-GCM.
func EncryptSCCredentials(creds SCCredentials) (string, error) {
	raw, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(scCredKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, raw, nil)
	return "v1:" + base64.StdEncoding.EncodeToString(ct), nil
}

// DecryptSCCredentials decrypts AES-256-GCM encrypted Supply Chain API credentials.
func DecryptSCCredentials(enc string) (SCCredentials, error) {
	var creds SCCredentials
	if strings.TrimSpace(enc) == "" {
		return creds, nil
	}
	b64 := strings.TrimPrefix(strings.TrimSpace(enc), "v1:")
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return creds, err
	}
	block, err := aes.NewCipher(scCredKey())
	if err != nil {
		return creds, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return creds, err
	}
	if len(data) < gcm.NonceSize() {
		return creds, fmt.Errorf("ciphertext too short")
	}
	pt, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], nil)
	if err != nil {
		return creds, err
	}
	if err := json.Unmarshal(pt, &creds); err != nil {
		return creds, err
	}
	return creds, nil
}

// GenerateSCIngestToken generates a cryptographically random per-repository push-ingest token.
func GenerateSCIngestToken() (token, hash, prefix string, err error) {
	b := make([]byte, 24)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", err
	}
	token = "xclk_sc_" + hex.EncodeToString(b)
	hash = HashSCIngestToken(token)
	prefix = token[:14]
	return token, hash, prefix, nil
}

// HashSCIngestToken hashes an X-SupplyChain-Token using SHA-256.
func HashSCIngestToken(token string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(h[:])
}

// ValidateSCAPIBaseURL validates a GitHub/GitLab API base URL.
func ValidateSCAPIBaseURL(rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid api_base_url: must be an http:// or https:// URL")
	}
	return nil
}

func defaultSCBaseURL(platform, configured string) string {
	if s := strings.TrimRight(strings.TrimSpace(configured), "/"); s != "" {
		return s
	}
	if strings.EqualFold(platform, "gitlab") {
		return "https://gitlab.com/api/v4"
	}
	return "https://api.github.com"
}

func scHTTPClient(insecure bool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecure, // #nosec G402 -- explicit opt-in for self-hosted GitLab/GHES with internal CA
		},
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: tr}
}

func scAPIRequest(ctx context.Context, client *http.Client, platform, token, fullURL string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "Xcloak-SupplyChain-Collector/1.0")
	if strings.EqualFold(platform, "gitlab") {
		if token != "" {
			req.Header.Set("PRIVATE-TOKEN", token)
		}
		req.Header.Set("Accept", "application/json")
	} else {
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, body, err
}

// ── Live Connectivity Test (GitHub / GitLab Read-Only API) ────────────────────

// TestSCRepository verifies read-only API access to a GitHub or GitLab repository.
func TestSCRepository(ctx context.Context, platform, owner, name string, creds SCCredentials) (*SCTestResult, error) {
	platform = strings.ToLower(strings.TrimSpace(platform))
	owner = strings.TrimSpace(owner)
	name = strings.TrimSpace(name)
	if owner == "" || name == "" {
		return nil, fmt.Errorf("owner and repository name are required")
	}
	if err := ValidateSCAPIBaseURL(creds.APIBaseURL); err != nil {
		return nil, err
	}
	base := defaultSCBaseURL(platform, creds.APIBaseURL)
	client := scHTTPClient(creds.InsecureSkipVerify)

	switch platform {
	case "github":
		endpoint := fmt.Sprintf("%s/repos/%s/%s", base, url.PathEscape(owner), url.PathEscape(name))
		status, body, err := scAPIRequest(ctx, client, "github", creds.AccessToken, endpoint)
		if err != nil {
			return &SCTestResult{Connected: false, Platform: platform, Message: err.Error()}, err
		}
		if status < 200 || status >= 300 {
			msg := fmt.Sprintf("GitHub API returned HTTP %d: %s", status, truncateErrBody(body))
			return &SCTestResult{Connected: false, Platform: platform, Message: msg}, fmt.Errorf("%s", msg)
		}
		var gh struct {
			FullName      string `json:"full_name"`
			DefaultBranch string `json:"default_branch"`
			Language      string `json:"language"`
			Private       bool   `json:"private"`
		}
		if err := json.Unmarshal(body, &gh); err != nil {
			return nil, fmt.Errorf("failed to decode GitHub repository response: %w", err)
		}
		return &SCTestResult{
			Connected:     true,
			Platform:      "github",
			RepoFullName:  gh.FullName,
			DefaultBranch: gh.DefaultBranch,
			Language:      gh.Language,
			IsPrivate:     gh.Private,
			Message:       fmt.Sprintf("Connected to GitHub repository %s (branch: %s)", gh.FullName, gh.DefaultBranch),
		}, nil

	case "gitlab":
		projPath := url.PathEscape(owner + "/" + name)
		endpoint := fmt.Sprintf("%s/projects/%s", base, projPath)
		status, body, err := scAPIRequest(ctx, client, "gitlab", creds.AccessToken, endpoint)
		if err != nil {
			return &SCTestResult{Connected: false, Platform: platform, Message: err.Error()}, err
		}
		if status < 200 || status >= 300 {
			msg := fmt.Sprintf("GitLab API returned HTTP %d: %s", status, truncateErrBody(body))
			return &SCTestResult{Connected: false, Platform: platform, Message: msg}, fmt.Errorf("%s", msg)
		}
		var gl struct {
			PathWithNamespace string `json:"path_with_namespace"`
			DefaultBranch     string `json:"default_branch"`
			Visibility        string `json:"visibility"`
		}
		if err := json.Unmarshal(body, &gl); err != nil {
			return nil, fmt.Errorf("failed to decode GitLab project response: %w", err)
		}
		return &SCTestResult{
			Connected:     true,
			Platform:      "gitlab",
			RepoFullName:  gl.PathWithNamespace,
			DefaultBranch: gl.DefaultBranch,
			IsPrivate:     gl.Visibility != "public",
			Message:       fmt.Sprintf("Connected to GitLab project %s (branch: %s)", gl.PathWithNamespace, gl.DefaultBranch),
		}, nil

	default:
		return nil, fmt.Errorf("API sync is supported for github and gitlab (use push-ingest mode for %s)", platform)
	}
}

func truncateErrBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 180 {
		return s[:180] + "..."
	}
	return s
}

// ── Live Repository Sync (Metadata, Code Integrity, Workflows, SBOM) ──────────

var ghUsesPattern = regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*['"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#'"]+)`)
var sha40Pattern = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// InspectWorkflowUses extracts third-party GitHub Actions references and checks SHA pinning.
func InspectWorkflowUses(yamlContent string) (hasUntrusted bool, hasPinned bool, untrustedList []string) {
	matches := ghUsesPattern.FindAllStringSubmatch(yamlContent, -1)
	if len(matches) == 0 {
		return false, true, nil
	}
	hasPinned = true
	seen := map[string]bool{}
	for _, m := range matches {
		action := strings.TrimSpace(m[1])
		ref := strings.TrimSpace(m[2])
		full := action + "@" + ref
		if !sha40Pattern.MatchString(ref) {
			hasPinned = false
		}
		lower := strings.ToLower(action)
		if !strings.HasPrefix(lower, "actions/") && !strings.HasPrefix(lower, "github/") {
			hasUntrusted = true
			if !seen[full] {
				seen[full] = true
				untrustedList = append(untrustedList, full)
			}
		}
	}
	return hasUntrusted, hasPinned, untrustedList
}

// SyncSCRepository connects to GitHub or GitLab read-only API for a configured repository
// and refreshes repo metadata, branch protection, commit/tag signature rates, CI pipelines,
// third-party CI plugins, and Dependency Graph SBOM packages inside a tenant transaction.
func SyncSCRepository(ctx context.Context, tid, repoID int) (*SCSyncSummary, error) {
	var owner, name, platform, mode, baseURL, encCreds string
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT owner, name, platform, connection_mode, api_base_url, credentials_enc
			FROM sc_repositories WHERE tenant_id=$1 AND id=$2`, tid, repoID).
			Scan(&owner, &name, &platform, &mode, &baseURL, &encCreds)
	})
	if err != nil {
		return nil, fmt.Errorf("repository not found: %w", err)
	}
	if mode != "api" {
		return nil, fmt.Errorf("repository %s/%s is configured in push-ingest mode; send telemetry via POST /api/supply-chain/ingest/push with X-SupplyChain-Token", owner, name)
	}
	creds, err := DecryptSCCredentials(encCreds)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt credentials: %w", err)
	}
	if creds.APIBaseURL == "" {
		creds.APIBaseURL = baseURL
	}
	platform = strings.ToLower(strings.TrimSpace(platform))
	base := defaultSCBaseURL(platform, creds.APIBaseURL)
	client := scHTTPClient(creds.InsecureSkipVerify)

	summary := &SCSyncSummary{
		RepoID:   repoID,
		Platform: platform,
		SyncedAt: time.Now().UTC().Format(time.RFC3339),
	}

	var defaultBranch, language string
	var isPrivate bool
	var lastCommit time.Time
	var contributorCount int
	var branchProtected bool
	var signedCommitsRate, signedTagsRate int
	type syncedPipeline struct {
		Name                string
		Platform            string
		Status              string
		LastRun             time.Time
		HasUntrustedActions bool
		HasPinnedVersions   bool
		UntrustedActions    string
		RiskScore           int
	}
	var pipelines []syncedPipeline
	var parsedSBOM *ParsedSBOM

	switch platform {
	case "github":
		repoURL := fmt.Sprintf("%s/repos/%s/%s", base, url.PathEscape(owner), url.PathEscape(name))
		status, body, err := scAPIRequest(ctx, client, "github", creds.AccessToken, repoURL)
		if err != nil || status < 200 || status >= 300 {
			syncErr := err
			if syncErr == nil {
				syncErr = fmt.Errorf("GitHub API HTTP %d: %s", status, truncateErrBody(body))
			}
			markSCRepoError(ctx, tid, repoID, syncErr.Error())
			return nil, syncErr
		}
		var ghRepo struct {
			DefaultBranch string `json:"default_branch"`
			Language      string `json:"language"`
			Private       bool   `json:"private"`
			PushedAt      string `json:"pushed_at"`
		}
		_ = json.Unmarshal(body, &ghRepo)
		defaultBranch = ghRepo.DefaultBranch
		if defaultBranch == "" {
			defaultBranch = "main"
		}
		language = ghRepo.Language
		isPrivate = ghRepo.Private
		if t, err := time.Parse(time.RFC3339, ghRepo.PushedAt); err == nil {
			lastCommit = t
		} else {
			lastCommit = time.Now().UTC()
		}

		// Contributors count (best effort)
		if st, cb, err := scAPIRequest(ctx, client, "github", creds.AccessToken, repoURL+"/contributors?per_page=100"); err == nil && st == 200 {
			var contribs []json.RawMessage
			if json.Unmarshal(cb, &contribs) == nil {
				contributorCount = len(contribs)
			}
		}

		// Branch protection check
		protURL := fmt.Sprintf("%s/branches/%s/protection", repoURL, url.PathEscape(defaultBranch))
		if st, _, err := scAPIRequest(ctx, client, "github", creds.AccessToken, protURL); err == nil {
			switch st {
			case 200:
				branchProtected = true
			case 404:
				branchProtected = false
			default:
				summary.Warnings = append(summary.Warnings, fmt.Sprintf("branch protection check returned HTTP %d (read-only Administration scope may be required)", st))
			}
		}

		// Commit signature verification rate (last 20 commits on default branch)
		commitsURL := fmt.Sprintf("%s/commits?sha=%s&per_page=20", repoURL, url.QueryEscape(defaultBranch))
		if st, cb, err := scAPIRequest(ctx, client, "github", creds.AccessToken, commitsURL); err == nil && st == 200 {
			var commits []struct {
				Commit struct {
					Verification struct {
						Verified bool `json:"verified"`
					} `json:"verification"`
				} `json:"commit"`
			}
			if json.Unmarshal(cb, &commits) == nil && len(commits) > 0 {
				verified := 0
				for _, cm := range commits {
					if cm.Commit.Verification.Verified {
						verified++
					}
				}
				signedCommitsRate = verified * 100 / len(commits)
			}
		} else {
			summary.Warnings = append(summary.Warnings, "unable to inspect commit signature verification")
		}

		// Tag signature check (inspect up to 10 tags via git/tags if annotated)
		if st, tb, err := scAPIRequest(ctx, client, "github", creds.AccessToken, repoURL+"/tags?per_page=10"); err == nil && st == 200 {
			var tags []struct {
				Name   string `json:"name"`
				Commit struct {
					SHA string `json:"sha"`
				} `json:"commit"`
			}
			if json.Unmarshal(tb, &tags) == nil && len(tags) > 0 {
				verifiedTags := 0
				checkedTags := 0
				for _, tg := range tags {
					if tg.Commit.SHA == "" {
						continue
					}
					if cst, cbody, err := scAPIRequest(ctx, client, "github", creds.AccessToken, repoURL+"/commits/"+tg.Commit.SHA); err == nil && cst == 200 {
						var cm struct {
							Commit struct {
								Verification struct {
									Verified bool `json:"verified"`
								} `json:"verification"`
							} `json:"commit"`
						}
						if json.Unmarshal(cbody, &cm) == nil {
							checkedTags++
							if cm.Commit.Verification.Verified {
								verifiedTags++
							}
						}
					}
				}
				if checkedTags > 0 {
					signedTagsRate = verifiedTags * 100 / checkedTags
				}
			}
		}

		// GitHub Actions workflows & latest run statuses + workflow YAML action pinning check
		if st, wb, err := scAPIRequest(ctx, client, "github", creds.AccessToken, repoURL+"/actions/workflows?per_page=20"); err == nil && st == 200 {
			var wfResp struct {
				Workflows []struct {
					ID    int64  `json:"id"`
					Name  string `json:"name"`
					Path  string `json:"path"`
					State string `json:"state"`
				} `json:"workflows"`
			}
			if json.Unmarshal(wb, &wfResp) == nil {
				// Fetch recent runs once to map workflow_id -> latest conclusion
				latestRunByWF := map[int64]struct {
					Status    string
					UpdatedAt time.Time
				}{}
				if rst, rb, err := scAPIRequest(ctx, client, "github", creds.AccessToken, repoURL+"/actions/runs?per_page=30"); err == nil && rst == 200 {
					var runsResp struct {
						Runs []struct {
							WorkflowID int64  `json:"workflow_id"`
							Conclusion string `json:"conclusion"`
							Status     string `json:"status"`
							UpdatedAt  string `json:"updated_at"`
						} `json:"workflow_runs"`
					}
					if json.Unmarshal(rb, &runsResp) == nil {
						for _, run := range runsResp.Runs {
							if _, exists := latestRunByWF[run.WorkflowID]; exists {
								continue
							}
							stNorm := "passing"
							if run.Conclusion == "failure" || run.Conclusion == "timed_out" || run.Conclusion == "cancelled" {
								stNorm = "failing"
							} else if run.Conclusion == "" && run.Status != "completed" {
								stNorm = "running"
							}
							ts := time.Now().UTC()
							if parsed, err := time.Parse(time.RFC3339, run.UpdatedAt); err == nil {
								ts = parsed
							}
							latestRunByWF[run.WorkflowID] = struct {
								Status    string
								UpdatedAt time.Time
							}{Status: stNorm, UpdatedAt: ts}
						}
					}
				}

				for _, wf := range wfResp.Workflows {
					pStatus := "passing"
					pLastRun := time.Now().UTC()
					if lr, ok := latestRunByWF[wf.ID]; ok {
						pStatus = lr.Status
						pLastRun = lr.UpdatedAt
					}
					hasUntrusted := false
					hasPinned := true
					var untrusted []string
					if wf.Path != "" {
						if cst, cbody, err := scAPIRequest(ctx, client, "github", creds.AccessToken, repoURL+"/contents/"+wf.Path); err == nil && cst == 200 {
							var cf struct {
								Content  string `json:"content"`
								Encoding string `json:"encoding"`
							}
							if json.Unmarshal(cbody, &cf) == nil && cf.Encoding == "base64" {
								if rawYAML, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(cf.Content, "\n", "")); err == nil {
									hasUntrusted, hasPinned, untrusted = InspectWorkflowUses(string(rawYAML))
								}
							}
						}
					}
					risk := 15
					if pStatus == "failing" {
						risk += 35
					}
					if hasUntrusted {
						risk += 25
					}
					if !hasPinned {
						risk += 20
					}
					if risk > 100 {
						risk = 100
					}
					pipelines = append(pipelines, syncedPipeline{
						Name:                wf.Name,
						Platform:            "github_actions",
						Status:              pStatus,
						LastRun:             pLastRun,
						HasUntrustedActions: hasUntrusted,
						HasPinnedVersions:   hasPinned,
						UntrustedActions:    strings.Join(untrusted, ","),
						RiskScore:           risk,
					})
				}
			}
		} else {
			summary.Warnings = append(summary.Warnings, "unable to list GitHub Actions workflows")
		}

		// GitHub Dependency Graph SBOM (SPDX)
		if st, sb, err := scAPIRequest(ctx, client, "github", creds.AccessToken, repoURL+"/dependency-graph/sbom"); err == nil && st == 200 {
			var wrapper struct {
				SBOM json.RawMessage `json:"sbom"`
			}
			if json.Unmarshal(sb, &wrapper) == nil && len(wrapper.SBOM) > 0 {
				if parsed, err := ParseSBOMDocument(wrapper.SBOM, owner+"/"+name); err == nil {
					parsedSBOM = parsed
				}
			}
		} else {
			summary.Warnings = append(summary.Warnings, "GitHub Dependency Graph SBOM unavailable (enable Dependency Graph or upload CycloneDX/SPDX SBOM)")
		}

	case "gitlab":
		projPath := url.PathEscape(owner + "/" + name)
		projURL := fmt.Sprintf("%s/projects/%s", base, projPath)
		status, body, err := scAPIRequest(ctx, client, "gitlab", creds.AccessToken, projURL)
		if err != nil || status < 200 || status >= 300 {
			syncErr := err
			if syncErr == nil {
				syncErr = fmt.Errorf("GitLab API HTTP %d: %s", status, truncateErrBody(body))
			}
			markSCRepoError(ctx, tid, repoID, syncErr.Error())
			return nil, syncErr
		}
		var glProj struct {
			DefaultBranch  string `json:"default_branch"`
			Visibility     string `json:"visibility"`
			LastActivityAt string `json:"last_activity_at"`
		}
		_ = json.Unmarshal(body, &glProj)
		defaultBranch = glProj.DefaultBranch
		if defaultBranch == "" {
			defaultBranch = "main"
		}
		isPrivate = glProj.Visibility != "public"
		if t, err := time.Parse(time.RFC3339, glProj.LastActivityAt); err == nil {
			lastCommit = t
		} else {
			lastCommit = time.Now().UTC()
		}

		// Protected branches
		if st, pb, err := scAPIRequest(ctx, client, "gitlab", creds.AccessToken, projURL+"/protected_branches"); err == nil && st == 200 {
			var pbs []struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(pb, &pbs) == nil {
				for _, b := range pbs {
					if b.Name == defaultBranch {
						branchProtected = true
						break
					}
				}
			}
		}

		// Recent GitLab CI pipelines
		if st, pb, err := scAPIRequest(ctx, client, "gitlab", creds.AccessToken, projURL+"/pipelines?per_page=10"); err == nil && st == 200 {
			var glPipes []struct {
				ID        int    `json:"id"`
				Ref       string `json:"ref"`
				Status    string `json:"status"`
				UpdatedAt string `json:"updated_at"`
			}
			if json.Unmarshal(pb, &glPipes) == nil && len(glPipes) > 0 {
				latest := glPipes[0]
				pStatus := "passing"
				if latest.Status == "failed" || latest.Status == "canceled" {
					pStatus = "failing"
				} else if latest.Status == "running" || latest.Status == "pending" {
					pStatus = "running"
				}
				ts := time.Now().UTC()
				if parsed, err := time.Parse(time.RFC3339, latest.UpdatedAt); err == nil {
					ts = parsed
				}
				risk := 20
				if pStatus == "failing" {
					risk = 60
				}
				pipelines = append(pipelines, syncedPipeline{
					Name:              fmt.Sprintf("%s (%s)", name, latest.Ref),
					Platform:          "gitlab_ci",
					Status:            pStatus,
					LastRun:           ts,
					HasPinnedVersions: true,
					RiskScore:         risk,
				})
			}
		}

	default:
		return nil, fmt.Errorf("unsupported API sync platform: %s", platform)
	}

	summary.BranchProtected = branchProtected
	summary.SignedCommitsRate = signedCommitsRate
	summary.SignedTagsRate = signedTagsRate

	// Persist synced data atomically inside tenant RLS transaction
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE sc_repositories
			SET default_branch=$1, language=CASE WHEN $2<>'' THEN $2 ELSE language END,
				is_private=$3, last_commit=$4, contributor_count=GREATEST(contributor_count,$5),
				branch_protected=$6, signed_commits_rate=$7, signed_tags_rate=$8,
				integrity_checked=TRUE, status='connected', last_sync=NOW(), last_error=''
			WHERE tenant_id=$9 AND id=$10`,
			defaultBranch, language, isPrivate, lastCommit, contributorCount,
			branchProtected, signedCommitsRate, signedTagsRate, tid, repoID); err != nil {
			return err
		}

		// Replace synced pipelines for this repo so repeated syncs don't duplicate
		if len(pipelines) > 0 {
			if _, err := tx.Exec(`DELETE FROM sc_build_pipelines WHERE tenant_id=$1 AND repo_id=$2`, tid, repoID); err != nil {
				return err
			}
			for _, p := range pipelines {
				if _, err := tx.Exec(`INSERT INTO sc_build_pipelines
					(tenant_id, repo_id, name, platform, status, last_run, has_secrets, has_untrusted_actions, has_pinned_versions, untrusted_actions, risk_score)
					VALUES ($1,$2,$3,$4,$5,$6,false,$7,$8,$9,$10)`,
					tid, repoID, p.Name, p.Platform, p.Status, p.LastRun, p.HasUntrustedActions, p.HasPinnedVersions, p.UntrustedActions, p.RiskScore); err != nil {
					return err
				}
				summary.Pipelines++
			}
		}

		if parsedSBOM != nil {
			if _, err := InsertParsedSBOM(tx, tid, repoID, parsedSBOM); err != nil {
				return err
			}
			summary.SBOMs = 1
			summary.Dependencies = len(parsedSBOM.Dependencies)
		}

		return RecalculateSCRepoMetrics(tx, tid, repoID)
	})
	if err != nil {
		return nil, err
	}
	return summary, nil
}

func markSCRepoError(ctx context.Context, tid, repoID int, errMsg string) {
	_ = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE sc_repositories SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`,
			errMsg, tid, repoID)
		return err
	})
}

// ── CycloneDX & SPDX SBOM Parser ──────────────────────────────────────────────

// ParseSBOMDocument parses a CycloneDX (1.4/1.5/1.6) or SPDX (2.2/2.3) JSON document.
func ParseSBOMDocument(raw []byte, fallbackArtifact string) (*ParsedSBOM, error) {
	var probe struct {
		BomFormat   string `json:"bomFormat"`
		SPDXVersion string `json:"spdxVersion"`
		Name        string `json:"name"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("invalid SBOM JSON: %w", err)
	}

	if strings.EqualFold(probe.BomFormat, "CycloneDX") {
		var cdx struct {
			Metadata struct {
				Component struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"component"`
			} `json:"metadata"`
			Components []struct {
				Name     string `json:"name"`
				Version  string `json:"version"`
				Purl     string `json:"purl"`
				Supplier struct {
					Name string `json:"name"`
				} `json:"supplier"`
				Licenses []struct {
					License struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"license"`
					Expression string `json:"expression"`
				} `json:"licenses"`
			} `json:"components"`
		}
		if err := json.Unmarshal(raw, &cdx); err != nil {
			return nil, fmt.Errorf("failed to parse CycloneDX SBOM: %w", err)
		}
		art := strings.TrimSpace(cdx.Metadata.Component.Name)
		if art == "" {
			art = fallbackArtifact
		}
		if art == "" {
			art = "cyclonedx-sbom"
		}
		licenses := map[string]bool{}
		suppliers := map[string]bool{}
		deps := make([]ParsedSBOMDep, 0, len(cdx.Components))
		for _, comp := range cdx.Components {
			if strings.TrimSpace(comp.Name) == "" {
				continue
			}
			lic := ""
			if len(comp.Licenses) > 0 {
				if comp.Licenses[0].License.ID != "" {
					lic = comp.Licenses[0].License.ID
				} else if comp.Licenses[0].License.Name != "" {
					lic = comp.Licenses[0].License.Name
				} else if comp.Licenses[0].Expression != "" {
					lic = comp.Licenses[0].Expression
				}
			}
			if lic != "" {
				licenses[lic] = true
			}
			if s := strings.TrimSpace(comp.Supplier.Name); s != "" {
				suppliers[s] = true
			}
			deps = append(deps, ParsedSBOMDep{
				PackageName: comp.Name,
				Version:     comp.Version,
				Ecosystem:   ecosystemFromPURL(comp.Purl),
				License:     lic,
				IsDirect:    true,
			})
		}
		return &ParsedSBOM{
			ArtifactName:   art,
			Format:         "cyclonedx",
			ComponentCount: len(deps),
			LicenseCount:   len(licenses),
			SupplierCount:  len(suppliers),
			Dependencies:   deps,
		}, nil
	}

	if strings.HasPrefix(strings.ToUpper(probe.SPDXVersion), "SPDX") {
		var spdx struct {
			Name     string `json:"name"`
			Packages []struct {
				Name             string `json:"name"`
				VersionInfo      string `json:"versionInfo"`
				LicenseConcluded string `json:"licenseConcluded"`
				LicenseDeclared  string `json:"licenseDeclared"`
				Supplier         string `json:"supplier"`
				ExternalRefs     []struct {
					ReferenceType    string `json:"referenceType"`
					ReferenceLocator string `json:"referenceLocator"`
				} `json:"externalRefs"`
			} `json:"packages"`
		}
		if err := json.Unmarshal(raw, &spdx); err != nil {
			return nil, fmt.Errorf("failed to parse SPDX SBOM: %w", err)
		}
		art := strings.TrimSpace(spdx.Name)
		if art == "" {
			art = fallbackArtifact
		}
		if art == "" {
			art = "spdx-sbom"
		}
		licenses := map[string]bool{}
		suppliers := map[string]bool{}
		deps := make([]ParsedSBOMDep, 0, len(spdx.Packages))
		for _, pkg := range spdx.Packages {
			if strings.TrimSpace(pkg.Name) == "" {
				continue
			}
			lic := pkg.LicenseConcluded
			if lic == "" || lic == "NOASSERTION" {
				lic = pkg.LicenseDeclared
			}
			if lic == "NOASSERTION" {
				lic = ""
			}
			if lic != "" {
				licenses[lic] = true
			}
			if sup := strings.TrimSpace(pkg.Supplier); sup != "" && sup != "NOASSERTION" {
				suppliers[sup] = true
			}
			purl := ""
			for _, ref := range pkg.ExternalRefs {
				if ref.ReferenceType == "purl" {
					purl = ref.ReferenceLocator
					break
				}
			}
			deps = append(deps, ParsedSBOMDep{
				PackageName: pkg.Name,
				Version:     pkg.VersionInfo,
				Ecosystem:   ecosystemFromPURL(purl),
				License:     lic,
				IsDirect:    true,
			})
		}
		return &ParsedSBOM{
			ArtifactName:   art,
			Format:         "spdx",
			ComponentCount: len(deps),
			LicenseCount:   len(licenses),
			SupplierCount:  len(suppliers),
			Dependencies:   deps,
		}, nil
	}

	return nil, fmt.Errorf("unrecognized SBOM format: expected CycloneDX (bomFormat: CycloneDX) or SPDX (spdxVersion: SPDX-...)")
}

func ecosystemFromPURL(purl string) string {
	p := strings.ToLower(strings.TrimSpace(purl))
	if !strings.HasPrefix(p, "pkg:") {
		return "generic"
	}
	rest := strings.TrimPrefix(p, "pkg:")
	idx := strings.Index(rest, "/")
	if idx <= 0 {
		return "generic"
	}
	switch rest[:idx] {
	case "golang":
		return "go"
	case "npm":
		return "npm"
	case "pypi":
		return "pypi"
	case "maven":
		return "maven"
	case "cargo":
		return "cargo"
	case "nuget":
		return "nuget"
	case "gem":
		return "rubygems"
	case "composer":
		return "composer"
	case "oci", "docker":
		return "container"
	default:
		return rest[:idx]
	}
}

// InsertParsedSBOM persists a parsed CycloneDX/SPDX SBOM record and upserts its dependencies.
func InsertParsedSBOM(tx *sql.Tx, tid, repoID int, parsed *ParsedSBOM) (int, error) {
	var sbomID int
	if err := tx.QueryRow(`INSERT INTO sc_sboms
		(tenant_id, repo_id, artifact_name, format, component_count, license_count, supplier_count, has_vulnerabilities, generated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,false,NOW()) RETURNING id`,
		tid, repoID, parsed.ArtifactName, parsed.Format, parsed.ComponentCount, parsed.LicenseCount, parsed.SupplierCount).Scan(&sbomID); err != nil {
		return 0, err
	}
	for _, d := range parsed.Dependencies {
		var existingID int
		err := tx.QueryRow(`SELECT id FROM sc_dependencies
			WHERE tenant_id=$1 AND repo_id=$2 AND package_name=$3 AND ecosystem=$4 LIMIT 1`,
			tid, repoID, d.PackageName, d.Ecosystem).Scan(&existingID)
		if err == nil && existingID > 0 {
			if _, uerr := tx.Exec(`UPDATE sc_dependencies SET version=$1, license=CASE WHEN $2<>'' THEN $2 ELSE license END WHERE id=$3 AND tenant_id=$4`,
				d.Version, d.License, existingID, tid); uerr != nil {
				return sbomID, uerr
			}
			continue
		}
		if _, err := tx.Exec(`INSERT INTO sc_dependencies
			(tenant_id, repo_id, package_name, version, latest_version, ecosystem, license, cve_count, is_direct, is_outdated, risk_score)
			VALUES ($1,$2,$3,$4,'',$5,$6,0,$7,false,0)`,
			tid, repoID, d.PackageName, d.Version, d.Ecosystem, d.License, d.IsDirect); err != nil {
			return sbomID, err
		}
	}
	return sbomID, nil
}

// RecalculateSCRepoMetrics refreshes dep_count and risk_score for a repository from real stored rows.
func RecalculateSCRepoMetrics(tx *sql.Tx, tid, repoID int) error {
	if repoID <= 0 {
		return nil
	}
	var depCount, openSecrets, critCVEs, highCVEs, failingPipes, untrustedPipes int
	var branchProtected, integrityChecked bool
	var signedCommits int
	_ = tx.QueryRow(`SELECT COUNT(*) FROM sc_dependencies WHERE tenant_id=$1 AND repo_id=$2`, tid, repoID).Scan(&depCount)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM sc_secrets WHERE tenant_id=$1 AND repo_id=$2 AND status='open'`, tid, repoID).Scan(&openSecrets)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities v JOIN sc_dependencies d ON d.id=v.dep_id AND d.tenant_id=v.tenant_id WHERE v.tenant_id=$1 AND d.repo_id=$2 AND v.severity='critical'`, tid, repoID).Scan(&critCVEs)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM sc_vulnerabilities v JOIN sc_dependencies d ON d.id=v.dep_id AND d.tenant_id=v.tenant_id WHERE v.tenant_id=$1 AND d.repo_id=$2 AND v.severity='high'`, tid, repoID).Scan(&highCVEs)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM sc_build_pipelines WHERE tenant_id=$1 AND repo_id=$2 AND status NOT IN ('passing','success')`, tid, repoID).Scan(&failingPipes)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM sc_build_pipelines WHERE tenant_id=$1 AND repo_id=$2 AND (has_untrusted_actions=TRUE OR has_pinned_versions=FALSE)`, tid, repoID).Scan(&untrustedPipes)
	_ = tx.QueryRow(`SELECT branch_protected, integrity_checked, signed_commits_rate FROM sc_repositories WHERE tenant_id=$1 AND id=$2`, tid, repoID).Scan(&branchProtected, &integrityChecked, &signedCommits)

	risk := openSecrets*25 + critCVEs*25 + highCVEs*10 + failingPipes*15 + untrustedPipes*10
	if integrityChecked && !branchProtected {
		risk += 15
	}
	if integrityChecked && signedCommits < 50 {
		risk += 10
	}
	if risk > 100 {
		risk = 100
	}
	_, err := tx.Exec(`UPDATE sc_repositories SET dep_count=$1, risk_score=GREATEST($2, 0) WHERE tenant_id=$3 AND id=$4`,
		depCount, risk, tid, repoID)
	return err
}
