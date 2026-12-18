package api

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"xcloak-platform/auth"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// GetMySessions — GET /api/auth/sessions
func GetMySessions(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	userID := userIDFromContext(c)
	sessions, err := repositories.GetActiveSessions(tenantID, userID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

// GetAllSessions — GET /api/sessions (admin: all tenant sessions)
func GetAllSessions(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	sessions, err := repositories.GetAllActiveSessions(tenantID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

// RevokeSession — DELETE /api/sessions/:id
// Marks the session revoked in the DB and blacklists its real token hash in
// Redis (the actual per-request enforcement point in middleware.RequireAuth)
// — a DB-only revoke leaves the session's live JWT working until it expires.
func RevokeSession(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid id"})
		return
	}
	hash, expiresAt, err := repositories.RevokeSessionByID(id, tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "session not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if hash != "" {
		services.RevokeTokenHash(hash, expiresAt)
	}
	c.JSON(http.StatusOK, gin.H{"message": "session revoked"})
}

// GetSecurityPolicy — GET /api/security-policy
func GetSecurityPolicy(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	p, err := repositories.GetSecurityPolicy(tenantID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, p)
}

// UpdateSecurityPolicy — PUT /api/security-policy (admin only)
func UpdateSecurityPolicy(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	var body models.TenantSecurityPolicy
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	body.TenantID = tenantID
	if body.SessionTimeoutMins < 5 {
		body.SessionTimeoutMins = 5
	}
	if body.MaxConcurrentSessions < 1 {
		body.MaxConcurrentSessions = 1
	}
	if body.MinPasswordLength < 8 {
		body.MinPasswordLength = 8
	}
	if body.MaxFailedLogins < 3 {
		body.MaxFailedLogins = 3
	}
	if body.LockoutDurationMins < 1 {
		body.LockoutDurationMins = 1
	}
	if body.PasswordExpiryDays < 0 {
		body.PasswordExpiryDays = 0
	}
	if _, err := services.ParseIPAllowlist(body.IPAllowlist); err != nil {
		c.JSON(400, gin.H{"error": "invalid IP allowlist: " + err.Error()})
		return
	}
	if err := repositories.UpsertSecurityPolicy(body); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	username, _ := c.Get("username")
	detail := fmt.Sprintf("session_timeout=%dm max_sessions=%d mfa_required=%v min_pwd_len=%d max_failed_logins=%d lockout=%dm",
		body.SessionTimeoutMins, body.MaxConcurrentSessions, body.MFARequired,
		body.MinPasswordLength, body.MaxFailedLogins, body.LockoutDurationMins)
	services.LogTenantEvent(tenantID, "SECURITY_POLICY_UPDATE", detail, fmt.Sprintf("%v", username))
	c.JSON(http.StatusOK, gin.H{"message": "security policy updated", "mfa_required": body.MFARequired})
}

// GetFeedSyncLog — GET /api/threat-feeds/:id/sync-log
func GetFeedSyncLog(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	feedID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid id"})
		return
	}
	logs, err := repositories.GetFeedSyncLog(feedID, tenantID, 20)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"logs": logs})
}

// beginUserSession persists the sign-in before exposing its credentials.
func beginUserSession(c *gin.Context, user models.User, canRefresh, mfaVerified bool) (string, error) {
	claims := auth.UserClaims{
		UserID: user.ID, Username: user.Username, Role: user.Role, TenantID: user.TenantID,
		IsPlatformAdmin: user.IsPlatformAdmin, SessionVersion: user.SessionVersion, SessionKey: uuid.NewString(), MFAVerified: mfaVerified,
	}
	access, refresh, expiresAt, err := auth.IssueSessionTokens(claims, canRefresh)
	if err != nil {
		return "", err
	}
	policy, err := repositories.GetSecurityPolicy(user.TenantID)
	if err != nil {
		return "", err
	}
	revoked, err := repositories.RegisterSession(c.Request.Context(), models.Session{
		TenantID: user.TenantID, UserID: &user.ID, Username: user.Username,
		IPAddress: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"),
		TokenHash: access, ExpiresAt: expiresAt, AccountVersion: user.SessionVersion, SessionKey: claims.SessionKey,
	}, refresh, policy.MaxConcurrentSessions)
	if err != nil {
		return "", err
	}
	for _, session := range revoked {
		services.RevokeTokenHash(session.Hash, session.ExpiresAt)
	}
	setAuthCookie(c, access, canRefresh)
	if refresh != "" {
		setRefreshCookie(c, refresh)
	} else {
		// An access-only sign-in must not inherit an old browser refresh cookie.
		expireAuthCookie(c, "refresh_token", "/api/auth/refresh", true)
	}
	return access, nil
}

// beginExchangedSession converts a server-side authentication result into a sign-in.
func beginExchangedSession(c *gin.Context, token string) error {
	return beginExchangedSessionWithRefresh(c, token, false)
}

func beginExchangedSessionWithRefresh(c *gin.Context, token string, canRefresh bool) error {
	claims, err := auth.ParseUserToken(token)
	if err != nil {
		return err
	}
	user, err := repositories.GetActiveUserSession(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion)
	if err != nil {
		return err
	}
	_, err = beginUserSession(c, user, canRefresh, false)
	return err
}

// StartSessionPurger removes expired sessions once per day.
func StartSessionPurger() {
	go func() {
		for {
			now := time.Now()
			next := time.Date(now.Year(), now.Month(), now.Day()+1, 1, 0, 0, 0, now.Location())
			time.Sleep(time.Until(next))
			repositories.PurgeExpiredSessions()
		}
	}()
	log.Println("[Sessions] daily purge scheduled (01:00)")
}
