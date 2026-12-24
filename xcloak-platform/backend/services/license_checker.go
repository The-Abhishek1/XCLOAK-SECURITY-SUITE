package services

// license_checker.go — unified offline-first license validation for self-hosted
// deployments.
//
// Design principles:
//  1. Zero surprise phone-home: offline Ed25519 signature verification runs
//     locally using DefaultLicensePublicKey / LICENSE_PUBLIC_KEY against the
//     active license token stored in PostgreSQL (system_config['active_license_token'])
//     or XCLOAK_LICENSE_KEY.
//  2. Optional online revocation check: only contacts LICENSE_SERVER_URL when
//     explicitly configured by the operator AND SKIP_LICENSE_CHECK != "true".
//  3. Persistent grace period: first-failure timestamp is stored in PostgreSQL
//     (system_config['license_first_failed_at']) so container restarts cannot
//     reset the 30-day grace window.

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xcloak-platform/repositories"
)

const (
	licenseCheckInterval = 24 * time.Hour
	licenseCheckTimeout  = 15 * time.Second
	defaultGraceDays     = 30

	sysCfgActiveLicenseToken = "active_license_token"
	sysCfgLicenseFirstFailed = "license_first_failed_at"
)

var (
	licenseCheckState struct {
		mu          sync.RWMutex
		enforcement bool
		hasToken    bool
		valid       bool
		claim       *LicenseClaim
		lastChecked time.Time
		firstFailed time.Time
	}
	checkerStarted atomic.Bool
)

// LicenseEnforcementActive returns true when self-hosted license limits should
// be enforced (either via XCLOAK_ENFORCE_LICENSE=true, DB license_mode, or an
// authority check response).
func LicenseEnforcementActive() bool {
	if os.Getenv("XCLOAK_ENFORCE_LICENSE") == "true" {
		return true
	}
	licenseCheckState.mu.RLock()
	enf := licenseCheckState.enforcement
	licenseCheckState.mu.RUnlock()
	return enf
}

// StartLicenseChecker loads and verifies the locally configured license token
// immediately (offline), and starts periodic online revocation checks ONLY if
// LICENSE_SERVER_URL is explicitly configured.
func StartLicenseChecker() {
	if !checkerStarted.CompareAndSwap(false, true) {
		return
	}

	// Restore any persisted grace-period timestamp from PostgreSQL.
	if raw := repositories.GetSystemConfig(sysCfgLicenseFirstFailed); raw != "" {
		if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
			licenseCheckState.mu.Lock()
			licenseCheckState.firstFailed = parsed
			licenseCheckState.mu.Unlock()
		}
	}

	// Always perform offline verification on startup.
	RefreshLocalLicense()

	// Optional online check — strictly opt-in via explicit LICENSE_SERVER_URL.
	serverURL := strings.TrimRight(strings.TrimSpace(os.Getenv("LICENSE_SERVER_URL")), "/")
	if os.Getenv("SKIP_LICENSE_CHECK") == "true" || serverURL == "" {
		slog.Info("LicenseChecker: offline-only mode (no external phone-home)")
		return
	}

	go func() {
		runOnlineCheck(serverURL)
		t := time.NewTicker(licenseCheckInterval)
		defer t.Stop()
		for range t.C {
			runOnlineCheck(serverURL)
		}
	}()
}

// currentLicenseToken returns the DB-persisted token first, falling back to
// XCLOAK_LICENSE_KEY env var so UI activations work without restarting containers.
func currentLicenseToken() string {
	if tok := strings.TrimSpace(repositories.GetSystemConfig(sysCfgActiveLicenseToken)); tok != "" {
		return tok
	}
	return strings.TrimSpace(os.Getenv("XCLOAK_LICENSE_KEY"))
}

// ActivateLocalLicense validates an Ed25519 signed xlk_v1.* token offline,
// persists it in PostgreSQL system_config, and updates the in-memory license
// state immediately.
func ActivateLocalLicense(token string) (*LicenseClaim, error) {
	token = strings.TrimSpace(token)
	claim, err := ValidateLicenseToken(token)
	if err != nil {
		return nil, err
	}
	if err := repositories.SetSystemConfig(sysCfgActiveLicenseToken, token); err != nil {
		return nil, err
	}
	_ = repositories.SetSystemConfig(sysCfgLicenseFirstFailed, "") // #nosec G104 -- error is intentionally ignored at this call site

	licenseCheckState.mu.Lock()
	licenseCheckState.hasToken = true
	licenseCheckState.valid = true
	licenseCheckState.claim = claim
	licenseCheckState.lastChecked = time.Now()
	licenseCheckState.firstFailed = time.Time{}
	if os.Getenv("XCLOAK_ENFORCE_LICENSE") == "true" {
		licenseCheckState.enforcement = true
	}
	licenseCheckState.mu.Unlock()
	return claim, nil
}

// RefreshLocalLicense validates the stored/env license token offline.
func RefreshLocalLicense() {
	enforce := os.Getenv("XCLOAK_ENFORCE_LICENSE") == "true"
	tok := currentLicenseToken()
	if tok == "" {
		licenseCheckState.mu.Lock()
		licenseCheckState.enforcement = enforce
		licenseCheckState.hasToken = false
		licenseCheckState.valid = false
		licenseCheckState.claim = nil
		licenseCheckState.lastChecked = time.Now()
		licenseCheckState.firstFailed = time.Time{}
		licenseCheckState.mu.Unlock()
		return
	}

	claim, err := ValidateLicenseToken(tok)
	licenseCheckState.mu.Lock()
	defer licenseCheckState.mu.Unlock()
	licenseCheckState.enforcement = enforce
	licenseCheckState.hasToken = true
	licenseCheckState.lastChecked = time.Now()
	if err != nil {
		slog.Warn("LicenseChecker: local license validation failed", "err", err)
		licenseCheckState.valid = false
		licenseCheckState.claim = nil
		if enforce && licenseCheckState.firstFailed.IsZero() {
			now := time.Now().UTC()
			licenseCheckState.firstFailed = now
			_ = repositories.SetSystemConfig(sysCfgLicenseFirstFailed, now.Format(time.RFC3339)) // #nosec G104 -- error is intentionally ignored at this call site
		}
		return
	}

	licenseCheckState.valid = true
	licenseCheckState.claim = claim
	licenseCheckState.firstFailed = time.Time{}
	_ = repositories.SetSystemConfig(sysCfgLicenseFirstFailed, "") // #nosec G104 -- error is intentionally ignored at this call site
	slog.Info("LicenseChecker: offline license verified", "tier", claim.Tier, "expires", claim.ExpiresAt.Format("2006-01-02"))
}

// LicenseStatus returns the current cached validation state.
func LicenseStatus() (enforcement bool, valid bool, claim *LicenseClaim) {
	licenseCheckState.mu.RLock()
	defer licenseCheckState.mu.RUnlock()
	return licenseCheckState.enforcement, licenseCheckState.valid, licenseCheckState.claim
}

// InGracePeriod returns true when enforcement is on but the instance has been
// failing validation for less than the 30-day grace period.
func InGracePeriod() bool {
	return GraceDaysRemaining() > 0
}

// GraceDaysRemaining returns remaining grace-period days for a previously
// supplied commercial license key that failed validation/expired. Fresh
// unlicensed installations run cleanly as Community Edition (0 grace days).
func GraceDaysRemaining() int {
	licenseCheckState.mu.RLock()
	defer licenseCheckState.mu.RUnlock()
	if !licenseCheckState.enforcement || licenseCheckState.valid || !licenseCheckState.hasToken {
		return 0
	}
	if licenseCheckState.firstFailed.IsZero() {
		return defaultGraceDays
	}
	elapsed := time.Since(licenseCheckState.firstFailed)
	remaining := time.Duration(defaultGraceDays)*24*time.Hour - elapsed
	if remaining <= 0 {
		return 0
	}
	return int(remaining.Hours()/24) + 1
}

// ActiveLicenseSnapshot summarizes self-hosted license state for APIs and UI.
type ActiveLicenseSnapshot struct {
	Enforcement   bool          `json:"enforcement"`
	Valid         bool          `json:"valid"`
	InGracePeriod bool          `json:"in_grace_period"`
	GraceDaysLeft int           `json:"grace_days_left"`
	Tier          string        `json:"tier"`
	Claim         *LicenseClaim `json:"claim,omitempty"`
}

func GetActiveLicenseSnapshot() ActiveLicenseSnapshot {
	enf, valid, claim := LicenseStatus()
	tier := "community"
	if valid && claim != nil && claim.Tier != "" {
		tier = claim.Tier
	}
	graceLeft := GraceDaysRemaining()
	return ActiveLicenseSnapshot{
		Enforcement:   enf,
		Valid:         valid,
		InGracePeriod: graceLeft > 0,
		GraceDaysLeft: graceLeft,
		Tier:          tier,
		Claim:         claim,
	}
}

func runOnlineCheck(serverURL string) {
	key := currentLicenseToken()
	payload, _ := json.Marshal(map[string]string{"key": key}) // #nosec G104 -- error is intentionally ignored at this call site

	client := &http.Client{Timeout: licenseCheckTimeout}
	resp, err := client.Post(serverURL+"/api/license/check", "application/json", bytes.NewReader(payload)) // #nosec G704 -- LICENSE_SERVER_URL is operator-configured and opt-in
	if err != nil {
		slog.Warn("LicenseChecker: online check failed; keeping offline state", "err", err)
		return
	}
	defer resp.Body.Close()

	var result LicenseCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		slog.Warn("LicenseChecker: bad response from license authority", "err", err)
		return
	}

	licenseCheckState.mu.Lock()
	defer licenseCheckState.mu.Unlock()
	licenseCheckState.enforcement = result.Enforcement || os.Getenv("XCLOAK_ENFORCE_LICENSE") == "true"
	licenseCheckState.hasToken = key != ""
	licenseCheckState.valid = result.Valid
	licenseCheckState.claim = result.Claim
	licenseCheckState.lastChecked = time.Now()
	if licenseCheckState.enforcement && licenseCheckState.hasToken && !result.Valid {
		if licenseCheckState.firstFailed.IsZero() {
			now := time.Now().UTC()
			licenseCheckState.firstFailed = now
			_ = repositories.SetSystemConfig(sysCfgLicenseFirstFailed, now.Format(time.RFC3339)) // #nosec G104 -- error is intentionally ignored at this call site
		}
	} else {
		licenseCheckState.firstFailed = time.Time{}
		_ = repositories.SetSystemConfig(sysCfgLicenseFirstFailed, "") // #nosec G104 -- error is intentionally ignored at this call site
	}
}
