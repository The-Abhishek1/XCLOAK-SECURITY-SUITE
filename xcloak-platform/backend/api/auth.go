package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// Login — POST /api/auth/login
// Accepts { username, password } or { email, password } interchangeably.
// Returns token directly, or needs_2fa+temp_token if TOTP is enabled.
func Login(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	// Allow login with either username or email field.
	if req.Username == "" {
		req.Username = req.Email
	}

	// Resolve the tenant early (before the password check) so the tenant's
	// own lockout threshold/duration and IP allowlist apply — previously
	// these were fixed platform-wide constants and Settings' Authentication
	// page's per-tenant fields for them silently did nothing. If the
	// username doesn't exist, policy is left at repositories' defaults
	// (effectively unrestricted) rather than erroring differently, so this
	// lookup can't be used to enumerate valid usernames.
	//
	// Reused below for the userID/role/tenantID/passwordChangedAt this
	// handler used to re-fetch with a second raw query — that query (like
	// this one) has to run before the user's tenant is known, which is
	// exactly what GetUserByUsernameOrEmail's auth_find_user() bypass
	// exists for; a plain SELECT against the RLS-protected users table
	// can't do this pre-auth lookup at all.
	preAuthUser, lookupErr := repositories.GetUserByUsernameOrEmail(req.Username)
	if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
		c.JSON(500, gin.H{"error": "login temporarily unavailable"})
		return
	}
	var policyTenantID int
	loginKey := strings.ToLower(strings.TrimSpace(req.Username))
	if preAuthUser != nil {
		policyTenantID = preAuthUser.TenantID
		loginKey = preAuthUser.Username
	}
	policy, policyErr := repositories.GetSecurityPolicy(policyTenantID)
	if policyErr != nil {
		c.JSON(500, gin.H{"error": "login temporarily unavailable"})
		return
	}

	if allowlist, err := services.ParseIPAllowlist(policy.IPAllowlist); err == nil && !services.IsIPAllowed(c.ClientIP(), allowlist) {
		go repositories.CreateAuditLog("login_denied_ip_allowlist", "ip:"+c.ClientIP(), req.Username)
		c.JSON(403, gin.H{"error": "login denied — your IP address is not on this organization's allowlist"})
		return
	}

	if services.IsUsernameLocked(loginKey) {
		go repositories.CreateAuditLog("login_denied_locked", "ip:"+c.ClientIP(), req.Username)
		c.JSON(429, gin.H{"error": fmt.Sprintf("account temporarily locked due to too many failed login attempts — try again in %d minutes", policy.LockoutDurationMins)})
		return
	}

	user, err := services.LoginUser(c.Request.Context(), preAuthUser, req.Password)
	if err != nil {
		services.RecordLoginFailure(loginKey, policy.MaxFailedLogins, policy.LockoutDurationMins)
		go repositories.CreateAuditLog("login_failed", "ip:"+c.ClientIP(), req.Username)
		c.JSON(401, gin.H{"error": "invalid credentials"})
		return
	}
	// Password expiry — a tenant that requires periodic password rotation
	// (password_expiry_days > 0) rejects login once that window has passed,
	// directing the user through the existing forgot-password email flow
	// rather than a new in-line "change password now" screen this build
	// doesn't have.
	if policy.PasswordExpiryDays > 0 && time.Since(preAuthUser.PasswordChangedAt) > time.Duration(policy.PasswordExpiryDays)*24*time.Hour {
		c.JSON(401, gin.H{"error": "your password has expired and must be reset — use \"Forgot password\" to set a new one"})
		return
	}

	if user.TotpEnabled {
		state, err := repositories.GetTOTPState(c.Request.Context(), user.ID, user.TenantID, user.SessionVersion)
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify MFA status"})
			return
		}
		if state.Locked {
			writeTOTPLockout(c)
			return
		}
		tempToken, err := auth.GenerateTempToken(user.ID, user.Username, user.Role, user.TenantID, user.SessionVersion)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to issue second-factor credential"})
			return
		}
		c.JSON(200, gin.H{
			"needs_2fa":  true,
			"temp_token": tempToken,
		})
		return
	}

	token, err := beginUserSession(c, user, true, false)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to start session"})
		return
	}
	services.ClearLoginFailures(loginKey)
	mfaSetupRequired := user.MFARequired
	event := "login_success"
	if mfaSetupRequired {
		event = "login_mfa_enrollment_required"
	}
	go repositories.CreateAuditLog(event, "ip:"+c.ClientIP()+" user_agent:"+c.GetHeader("User-Agent"), user.Username)

	// Native mobile clients (Dart / okhttp) cannot reliably read httpOnly
	// Set-Cookie headers — return the raw token in the body so they can use
	// it as a Bearer token. Browser clients ignore this extra field.
	if mobileAuthClient(c) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "token": token, "mfa_setup_required": mfaSetupRequired})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "mfa_setup_required": mfaSetupRequired})
}

// RefreshToken — POST /api/auth/refresh
// Validates the httpOnly refresh_token cookie and issues a fresh access token.
// The refresh token itself is rotated on success to bound the window in which
// a stolen cookie remains usable.
func RefreshToken(c *gin.Context) {
	var refreshStr string

	// Browser sends the refresh_token cookie; mobile clients send it as Bearer.
	if cookie, err := c.Request.Cookie("refresh_token"); err == nil {
		refreshStr = cookie.Value
	}
	if refreshStr == "" {
		refreshStr = strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
	}
	if refreshStr == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "refresh token required"})
		return
	}

	claims, err := auth.ParseUserToken(refreshStr)
	if err != nil || claims.Type != "refresh" || claims.Demo || claims.SessionKey == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired refresh token — please log in again"})
		return
	}
	user, err := repositories.GetActiveUserSession(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session invalid — please log in again"})
		return
	}
	if user.TotpEnabled && user.NeedsMFA(claims.MFAVerified) {
		clearAuthCookies(c)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "sign in again with your authenticator"})
		return
	}

	claims.Username, claims.Role, claims.IsPlatformAdmin = user.Username, user.Role, user.IsPlatformAdmin
	newToken, newRefresh, expiresAt, err := auth.IssueSessionTokens(claims, true)
	if err == nil {
		err = repositories.RotateSession(c.Request.Context(), user.ID, user.TenantID, user.SessionVersion,
			claims.SessionKey, refreshStr, newToken, newRefresh, expiresAt)
	}
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session invalid — please log in again"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to renew session"})
		return
	}
	setAuthCookie(c, newToken, true)
	setRefreshCookie(c, newRefresh)

	ua := c.GetHeader("User-Agent")
	if strings.Contains(ua, "Dart") || strings.Contains(ua, "okhttp") {
		c.JSON(http.StatusOK, gin.H{"ok": true, "token": newToken})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// Register — POST /api/auth/register
// First user gets admin. All subsequent users get analyst role.
func Register(c *gin.Context) {
	if SetupCodeRequired() || services.SaasModeEnabled() {
		c.Status(http.StatusNotFound)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var user struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&user); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// No tenant exists yet at self-registration time (this is the bootstrap
	// "first user becomes admin" path) — validate against the built-in
	// default policy rather than a real tenant's configured one.
	defaultPolicy, policyErr := repositories.GetSecurityPolicy(0)
	if policyErr != nil {
		c.JSON(500, gin.H{"error": "registration temporarily unavailable"})
		return
	}
	if err := services.ValidatePasswordComplexity(user.Password, defaultPolicy); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if err := services.RegisterUserFromAPI(c.Request.Context(), user.Username, user.Email, user.Password); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"message": "account created successfully"})
}

// ForgotPassword — POST /api/auth/forgot-password
func ForgotPassword(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var body struct {
		Email string `json:"email" binding:"required,email,max=254"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "a valid email address is required"})
		return
	}

	// Always return success — prevents email enumeration
	if err := services.RequestPasswordReset(body.Email); err != nil {
		slog.Warn("password reset request failed", "err", err)
	}
	c.JSON(200, gin.H{
		"message": "If password reset is available for that email address, a link will arrive shortly.",
	})
}

// ResetPassword — POST /api/auth/reset-password
func ResetPassword(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var body struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if err := services.ResetPassword(c.Request.Context(), body.Token, body.NewPassword); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"message": "password reset successfully — you can now log in"})
}

// ChangePassword — POST /api/auth/change-password
func ChangePassword(c *gin.Context) {
	userID := userIDFromContext(c)
	if userID <= 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "API keys cannot change user passwords"})
		return
	}

	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if err := services.ChangePassword(userID, body.CurrentPassword, body.NewPassword); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"message": "password changed successfully"})
}

// GetProfile — GET /api/auth/profile
func GetProfile(c *gin.Context) {
	userID := userIDFromContext(c)
	role, _ := c.Get("role")
	roleName, _ := role.(string)
	canManageIntegrations := services.HasPermission(roleName, tenantIDFromContext(c), "manage_integrations")
	canManageAgents := services.HasPermission(roleName, tenantIDFromContext(c), "manage_agents")
	canRunAIAnalysis := services.HasPermission(roleName, tenantIDFromContext(c), "run_ai_analysis")
	canReviewFIM := services.HasPermission(roleName, tenantIDFromContext(c), "manage_detection_rules")
	canRequestLiveResponse := userID > 0 && canManageAgents && services.HasPermission(roleName, tenantIDFromContext(c), "run_scripts")

	// API key auth: user_id is 0 and username is "api-key:<label>".
	// Return a synthetic profile from context rather than hitting the DB.
	if userID == 0 {
		username, _ := c.Get("username")
		tenantID := tenantIDFromContext(c)
		c.JSON(200, gin.H{
			"id":                        0,
			"username":                  username,
			"email":                     username, // label serves as display name
			"role":                      role,
			"is_active":                 true,
			"is_platform_admin":         false,
			"saas_mode":                 services.SaasModeEnabled(),
			"tenant_id":                 tenantID,
			"totp_enabled":              false,
			"can_manage_integrations":   canManageIntegrations,
			"can_manage_agents":         canManageAgents,
			"can_run_ai_analysis":       canRunAIAnalysis,
			"can_review_fim":            canReviewFIM,
			"can_request_live_response": canRequestLiveResponse,
		})
		return
	}

	profile, err := services.GetUserProfile(userID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	profile["can_manage_integrations"] = canManageIntegrations
	profile["can_manage_agents"] = canManageAgents
	profile["can_run_ai_analysis"] = canRunAIAnalysis
	profile["can_review_fim"] = canReviewFIM
	profile["can_request_live_response"] = canRequestLiveResponse
	profile["saas_mode"] = services.SaasModeEnabled()
	c.JSON(200, profile)
}

// SSODiscover — GET /api/auth/sso-discover?email=user@acme.com
// Unauthenticated — used by the login page to auto-detect SSO when the user
// types their email. Extracts the domain, looks it up in tenant_domains, and
// returns the slug and (optional) button label so the login page can skip the
// slug-entry step and go straight to the IdP redirect.
func SSODiscover(c *gin.Context) {
	email := c.Query("email")
	domain := ""
	for i := len(email) - 1; i >= 0; i-- {
		if email[i] == '@' {
			domain = email[i+1:]
			break
		}
	}
	if domain == "" {
		c.JSON(400, gin.H{"error": "invalid email"})
		return
	}

	tenant, err := repositories.GetTenantByDomain(domain)
	if err != nil || !tenant.IsActive {
		c.JSON(404, gin.H{"error": "no SSO mapping found for this email domain"})
		return
	}

	label, ssoEnabled := services.GetOIDCPublicConfig(tenant.ID)
	if !ssoEnabled {
		c.JSON(404, gin.H{"error": "SSO not configured for this organization"})
		return
	}

	if label == "" {
		label = "Sign in with " + tenant.Name
	}
	c.JSON(200, gin.H{
		"slug":         tenant.Slug,
		"tenant_name":  tenant.Name,
		"button_label": label,
	})
}

// UpdateProfile — PATCH /api/auth/profile
func UpdateProfile(c *gin.Context) {
	userID := userIDFromContext(c)
	if userID <= 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "API keys cannot update user profiles"})
		return
	}
	tid := tenantIDFromContext(c)

	var body struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE users SET email=$1 WHERE id=$2`, body.Email, userID)
		return err
	})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	username, _ := c.Get("username")
	services.LogEvent("PROFILE_UPDATE", "Email updated", fmt.Sprintf("%v", username))
	c.JSON(200, gin.H{"message": "profile updated"})
}
