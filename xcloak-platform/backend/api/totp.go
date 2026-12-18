package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func currentTOTPClaims(c *gin.Context) (auth.UserClaims, bool) {
	value, _ := c.Get("access_claims")
	claims, ok := value.(auth.UserClaims)
	if !ok || claims.Demo || claims.UserID <= 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "MFA settings require a signed-in user"})
		return auth.UserClaims{}, false
	}
	c.Header("Cache-Control", "no-store")
	return claims, true
}

// Setup2FA starts a short-lived enrollment without changing an existing factor.
func Setup2FA(c *gin.Context) {
	claims, ok := currentTOTPClaims(c)
	if !ok {
		return
	}
	secret, err := services.GenerateTOTPSecret()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate authenticator key"})
		return
	}
	stored, err := services.EncryptTOTPSecret(secret)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store authenticator key"})
		return
	}
	expiresAt, err := repositories.StartTOTPEnrollment(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion, stored)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusConflict, gin.H{"error": "MFA is already enabled or your session changed"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to start MFA setup"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"secret": secret, "qr_url": services.GenerateTOTPQRURL(claims.Username, secret), "expires_at": expiresAt,
	})
}

// Verify2FA enables the pending authenticator after consuming its first code.
func Verify2FA(c *gin.Context) {
	changeTOTP(c, true)
}

func Disable2FA(c *gin.Context) {
	changeTOTP(c, false)
}

func changeTOTP(c *gin.Context, enable bool) {
	claims, ok := currentTOTPClaims(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2048)
	var body struct {
		Code string `json:"code" binding:"required,len=6,numeric"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enter a six-digit authenticator code"})
		return
	}

	ctx := c.Request.Context()
	if !enable && c.GetBool("mfa_required") {
		c.JSON(http.StatusConflict, gin.H{"error": "your organization requires MFA"})
		return
	}
	state, err := repositories.GetTOTPState(ctx, claims.UserID, claims.TenantID, claims.SessionVersion)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to read your MFA settings"})
		return
	}
	if state.Enabled == enable {
		c.JSON(http.StatusConflict, gin.H{"error": "MFA is already in the requested state"})
		return
	}
	if state.Locked {
		writeTOTPLockout(c)
		return
	}
	if enable && (state.SetupExpiresAt == nil || !time.Now().Before(*state.SetupExpiresAt)) {
		c.JSON(http.StatusConflict, gin.H{"error": "MFA setup expired — start setup again"})
		return
	}
	step, valid, err := checkTOTPCode(state.StoredSecret, body.Code)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify authenticator code"})
		return
	}
	if !valid {
		if !enable {
			policy, err := repositories.GetSecurityPolicy(claims.TenantID)
			if err != nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify sign-in policy"})
				return
			}
			if !recordTOTPFailure(c, claims, policy.MaxFailedLogins, policy.LockoutDurationMins) {
				return
			}
		}
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid authenticator code"})
		return
	}

	var version int64
	var codes []string
	if enable {
		var digests []string
		codes, digests, err = services.GenerateTOTPRecoveryCodes()
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to generate recovery codes"})
			return
		}
		version, err = repositories.EnableTOTP(ctx, claims.UserID, claims.TenantID, claims.SessionVersion, state.StoredSecret, step, digests)
	} else {
		version, err = repositories.DisableTOTP(ctx, claims.UserID, claims.TenantID, claims.SessionVersion, state.StoredSecret, step)
	}
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusConflict, gin.H{"error": "MFA changed or the code was already used — use a new code"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to change MFA"})
		return
	}

	action, message := "2FA_DISABLED", "MFA disabled"
	if enable {
		action, message = "2FA_ENABLED", "MFA enabled"
	}
	services.LogTenantEvent(claims.TenantID, action, message, claims.Username)
	response := gin.H{"message": message, "enabled": enable}
	if enable {
		response["recovery_codes"] = codes
	}
	finishTOTPSettings(c, claims, version, response)
}

func finishTOTPSettings(c *gin.Context, claims auth.UserClaims, version int64, response gin.H) {
	ctx := c.Request.Context()
	user, err := repositories.GetActiveUserSession(ctx, claims.UserID, claims.TenantID, version)
	token := ""
	if err == nil {
		var refreshable bool
		refreshable, err = repositories.SessionCanRefresh(ctx, claims.SessionKey, claims.UserID, claims.TenantID)
		if err == nil {
			token, err = beginUserSession(c, user, refreshable, user.TotpEnabled)
		}
	}
	response["reauthentication_required"] = err != nil
	if err != nil {
		clearAuthCookies(c)
	} else if mobileAuthClient(c) {
		response["token"] = token
	}
	c.JSON(http.StatusOK, response)
}

func Get2FAStatus(c *gin.Context) {
	claims, ok := currentTOTPClaims(c)
	if !ok {
		return
	}
	state, err := repositories.GetTOTPState(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to read your MFA settings"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": state.Enabled, "recovery_codes_remaining": state.RecoveryRemaining, "mfa_required": c.GetBool("mfa_required")})
}

func checkTOTPCode(storedSecret, code string) (int64, bool, error) {
	secret, err := services.DecryptTOTPSecret(storedSecret)
	if err != nil {
		return 0, false, err
	}
	step, valid := services.MatchTOTPStep(secret, code)
	return step, valid, nil
}

// CompleteTOTPLogin exchanges the temporary credential and a fresh authenticator code for a session.
func CompleteTOTPLogin(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var body struct {
		TempToken string `json:"temp_token"`
		Code      string `json:"code" binding:"required,len=6,numeric"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enter a six-digit authenticator code"})
		return
	}
	claims, err := readMFAChallenge(c, body.TempToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired temp token"})
		return
	}

	ctx := c.Request.Context()
	user, policy, state, ok := validateMFAAccount(c, claims)
	if !ok {
		return
	}

	step, valid, err := checkTOTPCode(state.StoredSecret, body.Code)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify authenticator code"})
		return
	}
	if !valid {
		if recordTOTPFailure(c, claims, policy.MaxFailedLogins, policy.LockoutDurationMins) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid authenticator code"})
		}
		return
	}
	err = repositories.ConsumeTOTPStep(ctx, user.ID, user.TenantID, user.SessionVersion, state.StoredSecret, step)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusConflict, gin.H{"error": "this code was already used or the login attempt changed — use a new code"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify authenticator code"})
		return
	}

	token, err := beginUserSession(c, user, !claims.OIDC, true)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to start session"})
		return
	}
	services.ClearLoginFailures(user.Username)
	if claims.OIDC {
		clearMFAChallengeCookie(c)
	}
	services.LogEvent("LOGIN_2FA", "2FA login completed", user.Username)
	go repositories.CreateAuditLog("login_success", "ip:"+c.ClientIP()+" user_agent:"+c.GetHeader("User-Agent")+" via:2fa", user.Username)

	response := gin.H{"ok": true}
	if mobileAuthClient(c) {
		response["token"] = token
	}
	c.JSON(http.StatusOK, response)
}

func validateMFAAccount(c *gin.Context, claims auth.UserClaims) (user models.User, policy models.TenantSecurityPolicy, state repositories.TOTPState, ok bool) {
	ctx := c.Request.Context()
	user, err := repositories.GetActiveUserSession(ctx, claims.UserID, claims.TenantID, claims.SessionVersion)
	if err != nil || !user.TotpEnabled {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "login attempt invalid — please log in again"})
		return
	}
	policy, err = repositories.GetSecurityPolicy(user.TenantID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify sign-in policy"})
		return
	}
	if allowlist, err := services.ParseIPAllowlist(policy.IPAllowlist); err == nil && !services.IsIPAllowed(c.ClientIP(), allowlist) {
		c.JSON(http.StatusForbidden, gin.H{"error": "login denied — your IP address is not on this organization's allowlist"})
		return
	}
	if services.IsUsernameLocked(user.Username) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": fmt.Sprintf("account temporarily locked — try again in %d minutes", policy.LockoutDurationMins)})
		return
	}
	state, err = repositories.GetTOTPState(ctx, user.ID, user.TenantID, user.SessionVersion)
	if err != nil || !state.Enabled {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "login attempt invalid — please log in again"})
		return
	}
	if state.Locked {
		writeTOTPLockout(c)
		return
	}
	return user, policy, state, true
}
func writeTOTPLockout(c *gin.Context) {
	c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many authenticator attempts — try again later"})
}

func recordTOTPFailure(c *gin.Context, claims auth.UserClaims, limit, lockMinutes int) bool {
	services.LogTenantEvent(claims.TenantID, "TOTP_VERIFY_FAIL", "ip:"+c.ClientIP(), claims.Username)
	err := repositories.RecordTOTPFailure(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion, limit, lockMinutes)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeTOTPLockout(c)
	case err != nil:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify authenticator code"})
	}
	return err == nil
}

func mobileAuthClient(c *gin.Context) bool {
	agent := c.GetHeader("User-Agent")
	return strings.Contains(agent, "Dart") || strings.Contains(agent, "okhttp")
}
