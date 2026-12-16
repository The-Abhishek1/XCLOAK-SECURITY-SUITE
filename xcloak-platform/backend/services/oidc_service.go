package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"

	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/secrets"
)

// OIDCConfig is a tenant's SSO provider settings, stored as an `integrations`
// row (name='oidc') — same per-tenant storage every other integration
// (webhook/Slack/email) already uses, not a new table.
type OIDCConfig struct {
	IssuerURL       string `json:"issuer_url"`
	ClientID        string `json:"client_id"`
	ClientSecret    string `json:"client_secret"`
	ButtonLabel     string `json:"button_label"`
	JITProvisioning bool   `json:"jit_provisioning"`
	DefaultRole     string `json:"default_role"`
}

func backendPublicURL() string {
	if v := os.Getenv("BACKEND_PUBLIC_URL"); v != "" {
		return v
	}
	return "http://localhost:8080"
}

// FrontendURL is the base URL the OIDC callback redirects browsers back to.
func FrontendURL() string {
	if v := os.Getenv("FRONTEND_URL"); v != "" {
		return v
	}
	return "http://localhost:3000"
}

// FrontendLoginErrorURL builds a redirect target for the login page carrying
// an SSO error message — used because the OIDC start/callback handlers are
// top-level browser navigations, not XHR calls, so errors can't be JSON.
func FrontendLoginErrorURL(msg string) string {
	return FrontendURL() + "/login?sso_error=" + url.QueryEscape(msg)
}

// loadOIDCConfig reads tenantID's OIDC settings. Returns nil if not
// configured or disabled — same "nil means not set up" convention as
// loadSMTPConfig.
func loadOIDCConfig(tenantID int) (*OIDCConfig, error) {
	var enabled bool
	configJSON := []byte{}

	err := database.DB.QueryRow(`
		SELECT enabled, config FROM integrations WHERE name='oidc' AND tenant_id=$1
	`, tenantID).Scan(&enabled, &configJSON)

	if err != nil || !enabled {
		return nil, nil
	}

	var cfg OIDCConfig
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return nil, err
	}
	if secrets.Enabled() {
		if v, ok := secrets.GetKV(integrationVaultPath(tenantID, "oidc"), "client_secret"); ok {
			cfg.ClientSecret = v
		}
	}
	if cfg.IssuerURL == "" || cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, nil
	}
	return &cfg, nil
}

// oidcStateClaims is signed with the same secret as real session JWTs and
// passed as the OAuth2 `state` param — avoids needing any server-side session
// storage for the handful of minutes between redirect and callback (same
// lightweight-token approach auth/temp_token.go already uses for 2FA).
type oidcStateClaims struct {
	TenantID int    `json:"tenant_id"`
	Nonce    string `json:"nonce"`
	jwt.RegisteredClaims
}

func newOAuth2Config(cfg *OIDCConfig, provider *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  backendPublicURL() + "/api/auth/oidc/callback",
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}
}

// StartOIDCLogin resolves tenantSlug, loads its OIDC config, and returns the
// URL to redirect the browser to at the IdP.
func StartOIDCLogin(ctx context.Context, tenantSlug string) (string, error) {
	tenant, err := repositories.GetTenantBySlug(tenantSlug)
	if err != nil {
		return "", errors.New("unknown organization")
	}
	if !tenant.IsActive {
		return "", errors.New("this tenant has been suspended")
	}

	cfg, err := loadOIDCConfig(tenant.ID)
	if err != nil {
		return "", err
	}
	if cfg == nil {
		return "", errors.New("SSO is not configured for this organization")
	}

	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return "", fmt.Errorf("failed to reach identity provider: %w", err)
	}

	nonceBytes := make([]byte, 16)
	rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)

	state := jwt.NewWithClaims(jwt.SigningMethodHS256, oidcStateClaims{
		TenantID: tenant.ID,
		Nonce:    nonce,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
		},
	})
	signedState, err := state.SignedString(auth.JwtSecret())
	if err != nil {
		return "", err
	}

	oauth2Cfg := newOAuth2Config(cfg, provider)
	return oauth2Cfg.AuthCodeURL(signedState, oidc.Nonce(nonce)), nil
}

// CompleteOIDCLogin verifies the callback (state + authorization code),
// exchanges the code, verifies the ID token, matches the email against an
// existing or provisioned active user in that tenant and mints a scoped
// credential for the one-time session exchange.
func CompleteOIDCLogin(ctx context.Context, code, stateStr string) (string, error) {
	var claims oidcStateClaims
	_, err := jwt.ParseWithClaims(stateStr, &claims, func(t *jwt.Token) (interface{}, error) {
		return auth.JwtSecret(), nil
	})
	if err != nil {
		return "", errors.New("invalid or expired SSO session — please try again")
	}

	cfg, err := loadOIDCConfig(claims.TenantID)
	if err != nil {
		return "", err
	}
	if cfg == nil {
		return "", errors.New("SSO is not configured for this organization")
	}

	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return "", fmt.Errorf("failed to reach identity provider: %w", err)
	}

	oauth2Cfg := newOAuth2Config(cfg, provider)
	oauth2Token, err := oauth2Cfg.Exchange(ctx, code)
	if err != nil {
		return "", fmt.Errorf("failed to exchange authorization code: %w", err)
	}

	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		return "", errors.New("identity provider did not return an ID token")
	}

	verifier := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return "", fmt.Errorf("invalid ID token: %w", err)
	}
	if idToken.Nonce != claims.Nonce {
		return "", errors.New("invalid SSO session — nonce mismatch")
	}

	var idClaims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := idToken.Claims(&idClaims); err != nil {
		return "", err
	}
	if idClaims.Email == "" || !idClaims.EmailVerified {
		return "", errors.New("identity provider did not return a verified email")
	}

	var tenantActive bool
	if err := database.DB.QueryRow(
		`SELECT is_active FROM tenants WHERE id=$1`, claims.TenantID,
	).Scan(&tenantActive); err != nil || !tenantActive {
		return "", errors.New("this tenant has been suspended")
	}

	user, err := repositories.GetUserByEmailAndTenant(idClaims.Email, claims.TenantID)
	if err != nil {
		if !cfg.JITProvisioning {
			return "", errors.New("no account found for this email in this organization")
		}
		// JIT: auto-provision a new user with the configured default role.
		role := cfg.DefaultRole
		if role == "" {
			role = "analyst"
		}
		// Derive a username from the email local part; replace non-alphanum with _.
		local := idClaims.Email
		if at := len(idClaims.Email); at > 0 {
			for i, c := range idClaims.Email {
				if c == '@' {
					local = idClaims.Email[:i]
					break
				}
			}
		}
		username := ""
		for _, c := range local {
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				username += string(c)
			} else {
				username += "_"
			}
		}
		if username == "" {
			username = "sso_user"
		}
		if err := InviteUserDirectly(username, idClaims.Email, role, claims.TenantID); err != nil {
			return "", fmt.Errorf("JIT provisioning failed: %w", err)
		}
		user, err = repositories.GetUserByEmailAndTenant(idClaims.Email, claims.TenantID)
		if err != nil {
			return "", errors.New("JIT provisioning succeeded but could not load new account")
		}
	}
	if !user.IsActive {
		return "", errors.New("your account in this organization has been deactivated")
	}

	token, err := auth.GenerateOIDCExchangeToken(user.ID, user.Username, user.Role, user.TenantID, user.SessionVersion)
	if err != nil {
		return "", err
	}

	updated, err := database.DB.ExecContext(ctx, `
		UPDATE users SET invitation_pending=FALSE,
			password_reset_token=CASE WHEN invitation_pending THEN NULL ELSE password_reset_token END,
			password_reset_expiry=CASE WHEN invitation_pending THEN NULL ELSE password_reset_expiry END
		WHERE id=$1 AND tenant_id=$2 AND is_active AND session_version=$3
	`, user.ID, user.TenantID, user.SessionVersion)
	if err != nil {
		return "", fmt.Errorf("record SSO sign-in: %w", err)
	}
	count, err := updated.RowsAffected()
	if err != nil || count != 1 {
		return "", errors.New("unable to complete SSO sign-in for this account")
	}
	return token, nil
}

// GetOIDCPublicConfig returns the non-secret parts of a tenant's OIDC config
// (button_label, whether it's enabled) for use by the frontend discovery
// endpoint. Never returns the client_secret.
func GetOIDCPublicConfig(tenantID int) (buttonLabel string, enabled bool) {
	cfg, _ := loadOIDCConfig(tenantID)
	if cfg == nil {
		return "", false
	}
	return cfg.ButtonLabel, true
}
