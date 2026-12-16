package api

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// RotateMFARecoveryCodes replaces the whole set after a fresh authenticator code.
func RotateMFARecoveryCodes(c *gin.Context) {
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
	_, policy, state, ok := validateMFAAccount(c, claims)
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
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid authenticator code"})
		}
		return
	}
	codes, digests, err := services.GenerateTOTPRecoveryCodes()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to generate recovery codes"})
		return
	}
	version, err := repositories.ReplaceRecoveryCodes(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion, state.StoredSecret, step, digests)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusConflict, gin.H{"error": "MFA changed or the code was already used — use a new code"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to replace recovery codes"})
		return
	}
	services.LogEvent("MFA_RECOVERY_CODES_REPLACED", "MFA recovery codes replaced", claims.Username)
	finishTOTPSettings(c, claims, version, gin.H{"recovery_codes": codes})
}

// BeginMFARecovery accepts a recovery code after the first sign-in step.
func BeginMFARecovery(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var body struct {
		TempToken    string `json:"temp_token"`
		RecoveryCode string `json:"recovery_code" binding:"required,max=80"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enter a recovery code"})
		return
	}
	claims, err := readMFAChallenge(c, body.TempToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "login attempt invalid — please log in again"})
		return
	}
	_, policy, _, ok := validateMFAAccount(c, claims)
	if !ok {
		return
	}
	digest, valid := services.TOTPRecoveryDigest(body.RecoveryCode)
	if !valid {
		if recordTOTPFailure(c, claims, policy.MaxFailedLogins, policy.LockoutDurationMins) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or used recovery code"})
		}
		return
	}

	grant, err := auth.GenerateMFARecoveryToken(claims)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to start MFA recovery"})
		return
	}
	err = repositories.ConsumeRecoveryCode(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion, digest, repositories.HashToken(grant))
	if errors.Is(err, sql.ErrNoRows) {
		if recordTOTPFailure(c, claims, policy.MaxFailedLogins, policy.LockoutDurationMins) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or used recovery code"})
		}
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to start MFA recovery"})
		return
	}

	services.LogEvent("MFA_RECOVERY_STARTED", "MFA recovery code redeemed", claims.Username)
	if claims.OIDC {
		clearMFAChallengeCookie(c)
	}
	c.JSON(http.StatusOK, gin.H{"recovery_token": grant})
}

func SetupMFAReplacement(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var body struct {
		Token string `json:"recovery_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "recovery token is required"})
		return
	}
	claims, err := auth.ValidateMFARecoveryToken(body.Token)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "recovery expired — start sign-in again"})
		return
	}
	if _, _, _, ok := validateMFAAccount(c, claims); !ok {
		return
	}

	secret, err := services.GenerateTOTPSecret()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to set up a new authenticator"})
		return
	}
	stored, err := services.EncryptTOTPSecret(secret)
	if err == nil {
		err = repositories.StartTOTPReplacement(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion, repositories.HashToken(body.Token), stored)
	}
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "recovery expired or was replaced — start sign-in again"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to set up a new authenticator"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"secret": secret, "qr_url": services.GenerateTOTPQRURL(claims.Username, secret), "expires_at": claims.ExpiresAt.Time})
}

func VerifyMFAReplacement(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var body struct {
		Token string `json:"recovery_token" binding:"required"`
		Code  string `json:"code" binding:"required,len=6,numeric"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enter a six-digit authenticator code"})
		return
	}
	claims, err := auth.ValidateMFARecoveryToken(body.Token)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "recovery expired — start sign-in again"})
		return
	}
	_, policy, _, ok := validateMFAAccount(c, claims)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	grantHash := repositories.HashToken(body.Token)
	stored, err := repositories.GetTOTPReplacementSecret(ctx, claims.UserID, claims.TenantID, claims.SessionVersion, grantHash)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusConflict, gin.H{"error": "replacement setup was not started or has changed"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to read authenticator setup"})
		return
	}
	step, valid, err := checkTOTPCode(stored, body.Code)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify authenticator code"})
		return
	}
	if !valid {
		if recordTOTPFailure(c, claims, policy.MaxFailedLogins, policy.LockoutDurationMins) {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid authenticator code"})
		}
		return
	}

	codes, digests, err := services.GenerateTOTPRecoveryCodes()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to generate recovery codes"})
		return
	}
	_, err = repositories.ConfirmTOTPReplacement(ctx, claims.UserID, claims.TenantID, claims.SessionVersion, grantHash, stored, step, digests)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusConflict, gin.H{"error": "replacement setup changed or was locked — start sign-in again"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to replace authenticator"})
		return
	}

	clearAuthCookies(c)
	services.LogTenantEvent(claims.TenantID, "MFA_AUTHENTICATOR_REPLACED", "Authenticator replaced using MFA recovery", claims.Username)
	c.JSON(http.StatusOK, gin.H{"recovery_codes": codes, "reauthentication_required": true})
}
