package services

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"

	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/secrets"
)

const oidcStateRedisPrefix = "oidc_state:"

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

// OIDCStartResult carries the IdP redirect URL and the signed state-binding
// cookie value that must be stored in an HttpOnly SameSite=Lax cookie on the
// initiating browser so callbacks cannot be forged across sessions (login CSRF).
type OIDCStartResult struct {
	AuthURL       string
	BindingCookie string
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

// OIDCStateClaims is signed with HS256 and passed as the OAuth2 `state` param.
// Explicit Type="oidc_state" prevents token-confusion attacks with session JWTs.
type OIDCStateClaims struct {
	Type     string `json:"type"`
	TenantID int    `json:"tenant_id"`
	Nonce    string `json:"nonce"`
	jwt.RegisteredClaims
}

// oidcBindingCookieClaims is stored only in an HttpOnly SameSite=Lax cookie
// on the initiating browser (never exposed in the redirect URL) to bind the
// callback to the browser session and carry the PKCE code verifier.
type oidcBindingCookieClaims struct {
	Type         string `json:"type"`
	StateID      string `json:"state_id"`
	PKCEVerifier string `json:"pkce_verifier"`
	jwt.RegisteredClaims
}

// ParseOIDCState validates a signed OIDC state JWT, enforcing HS256,
// required expiration, explicit type="oidc_state", non-empty nonce, and ID.
func ParseOIDCState(stateStr string) (OIDCStateClaims, error) {
	var claims OIDCStateClaims
	token, err := jwt.ParseWithClaims(
		stateStr,
		&claims,
		func(t *jwt.Token) (interface{}, error) {
			return auth.JwtSecret(), nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !token.Valid {
		return OIDCStateClaims{}, errors.New("invalid or expired SSO session — please try again")
	}
	if claims.Type != "oidc_state" || claims.TenantID <= 0 || claims.Nonce == "" || claims.ID == "" {
		return OIDCStateClaims{}, errors.New("invalid SSO state token")
	}
	return claims, nil
}

func parseOIDCBindingCookie(cookieVal string) (oidcBindingCookieClaims, error) {
	var claims oidcBindingCookieClaims
	token, err := jwt.ParseWithClaims(
		cookieVal,
		&claims,
		func(t *jwt.Token) (interface{}, error) {
			return auth.JwtSecret(), nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !token.Valid {
		return oidcBindingCookieClaims{}, errors.New("missing or expired SSO browser state")
	}
	if claims.Type != "oidc_state_cookie" || claims.StateID == "" || claims.PKCEVerifier == "" {
		return oidcBindingCookieClaims{}, errors.New("invalid SSO browser state")
	}
	return claims, nil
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

func hasIdPMFAClaim(amr []string) bool {
	for _, method := range amr {
		switch strings.ToLower(strings.TrimSpace(method)) {
		case "mfa", "otp", "totp", "hwk", "swk", "fido", "webauthn", "sms", "u2f":
			return true
		}
	}
	return false
}

// StartOIDCLogin resolves tenantSlug, loads its OIDC config, and returns the
// URL to redirect the browser to at the IdP plus the signed browser binding cookie.
func StartOIDCLogin(ctx context.Context, tenantSlug string) (*OIDCStartResult, error) {
	tenant, err := repositories.GetTenantBySlug(tenantSlug)
	if err != nil {
		return nil, errors.New("unknown organization")
	}
	if !tenant.IsActive {
		return nil, errors.New("this tenant has been suspended")
	}

	cfg, err := loadOIDCConfig(tenant.ID)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errors.New("SSO is not configured for this organization")
	}
	if err := CheckURL(cfg.IssuerURL); err != nil {
		return nil, fmt.Errorf("identity provider issuer URL blocked: %w", err)
	}

	safeCtx := oidc.ClientContext(ctx, NewSafeHTTPClient(15*time.Second))
	provider, err := oidc.NewProvider(safeCtx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("failed to reach identity provider: %w", err)
	}

	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceBytes)

	stateIDBytes := make([]byte, 16)
	if _, err := rand.Read(stateIDBytes); err != nil {
		return nil, err
	}
	stateID := hex.EncodeToString(stateIDBytes)

	verifier := oauth2.GenerateVerifier()
	now := time.Now()
	exp := now.Add(10 * time.Minute)

	state := jwt.NewWithClaims(jwt.SigningMethodHS256, OIDCStateClaims{
		Type:     "oidc_state",
		TenantID: tenant.ID,
		Nonce:    nonce,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        stateID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	})
	signedState, err := state.SignedString(auth.JwtSecret())
	if err != nil {
		return nil, err
	}

	binding := jwt.NewWithClaims(jwt.SigningMethodHS256, oidcBindingCookieClaims{
		Type:         "oidc_state_cookie",
		StateID:      stateID,
		PKCEVerifier: verifier,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	})
	bindingCookie, err := binding.SignedString(auth.JwtSecret())
	if err != nil {
		return nil, err
	}

	// Best-effort single-use state tracking in Redis when available.
	if RDB != nil {
		_ = RDB.Set(ctx, oidcStateRedisPrefix+stateID, verifier, 10*time.Minute).Err() // #nosec G104 -- error is intentionally ignored at this call site
	}

	oauth2Cfg := newOAuth2Config(cfg, provider)
	authURL := oauth2Cfg.AuthCodeURL(signedState, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	return &OIDCStartResult{
		AuthURL:       authURL,
		BindingCookie: bindingCookie,
	}, nil
}

// CompleteOIDCLogin verifies the callback (state + browser binding cookie +
// single-use Redis state + PKCE authorization code), verifies the ID token,
// matches the email against an existing or provisioned active user in that
// tenant and mints a scoped credential for the one-time session exchange.
func CompleteOIDCLogin(ctx context.Context, code, stateStr, bindingCookie string) (string, error) {
	claims, err := ParseOIDCState(stateStr)
	if err != nil {
		return "", err
	}

	binding, err := parseOIDCBindingCookie(bindingCookie)
	if err != nil {
		return "", errors.New("invalid or missing SSO browser session — please try again")
	}
	if subtle.ConstantTimeCompare([]byte(binding.StateID), []byte(claims.ID)) != 1 {
		return "", errors.New("SSO state mismatch — please try again")
	}

	// Enforce single-use state consumption when Redis is reachable.
	pkceVerifier := binding.PKCEVerifier
	if RDB != nil {
		redisVerifier, rerr := RDB.GetDel(ctx, oidcStateRedisPrefix+claims.ID).Result()
		if rerr == nil {
			if subtle.ConstantTimeCompare([]byte(redisVerifier), []byte(binding.PKCEVerifier)) != 1 {
				return "", errors.New("invalid SSO session verifier")
			}
			pkceVerifier = redisVerifier
		} else if errors.Is(rerr, redis.Nil) {
			return "", errors.New("SSO session already used or expired — please try again")
		}
		// If Redis itself is unreachable (network error), rely on the signed
		// HttpOnly binding cookie + short expiry rather than breaking SSO.
	}

	cfg, err := loadOIDCConfig(claims.TenantID)
	if err != nil {
		return "", err
	}
	if cfg == nil {
		return "", errors.New("SSO is not configured for this organization")
	}
	if err := CheckURL(cfg.IssuerURL); err != nil {
		return "", fmt.Errorf("identity provider issuer URL blocked: %w", err)
	}

	safeCtx := oidc.ClientContext(ctx, NewSafeHTTPClient(15*time.Second))
	provider, err := oidc.NewProvider(safeCtx, cfg.IssuerURL)
	if err != nil {
		return "", fmt.Errorf("failed to reach identity provider: %w", err)
	}

	oauth2Cfg := newOAuth2Config(cfg, provider)
	oauth2Token, err := oauth2Cfg.Exchange(safeCtx, code, oauth2.VerifierOption(pkceVerifier))
	if err != nil {
		return "", fmt.Errorf("failed to exchange authorization code: %w", err)
	}

	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		return "", errors.New("identity provider did not return an ID token")
	}

	verifier := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
	idToken, err := verifier.Verify(safeCtx, rawIDToken)
	if err != nil {
		return "", fmt.Errorf("invalid ID token: %w", err)
	}
	if idToken.Nonce == "" || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(claims.Nonce)) != 1 {
		return "", errors.New("invalid SSO session — nonce mismatch")
	}

	var idClaims struct {
		Email         string   `json:"email"`
		EmailVerified bool     `json:"email_verified"`
		AMR           []string `json:"amr"`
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

	token, err := auth.GenerateOIDCExchangeTokenWithMFA(
		user.ID, user.Username, user.Role, user.TenantID, user.SessionVersion, hasIdPMFAClaim(idClaims.AMR),
	)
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
	cfg, _ := loadOIDCConfig(tenantID) // #nosec G104 -- error is intentionally ignored at this call site
	if cfg == nil {
		return "", false
	}
	return cfg.ButtonLabel, true
}
