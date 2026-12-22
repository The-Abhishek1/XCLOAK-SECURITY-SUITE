package middleware

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// DemoModeEnabled reports whether anonymous demo sessions are explicitly enabled.
func DemoModeEnabled() bool {
	return os.Getenv("DEMO_MODE") == "true" || os.Getenv("DEMO_ONLY") == "true"
}

func RequireAuth() gin.HandlerFunc {
	return requireAuth(repositories.GetActiveAccessSession)
}

// RequireEnrollmentAuth permits an unenrolled user to manage enrollment while
// the tenant policy keeps their session out of the rest of the console.
func RequireEnrollmentAuth() gin.HandlerFunc {
	return requireAuthWithEnrollment(repositories.GetActiveAccessSession, true)
}

type userSessionLookup func(context.Context, int, int, int64, string, string) (models.User, error)

func requireAuth(getSession userSessionLookup) gin.HandlerFunc {
	return requireAuthWithEnrollment(getSession, false)
}

func requireAuthWithEnrollment(getSession userSessionLookup, allowEnrollment bool) gin.HandlerFunc {
	return func(c *gin.Context) {

		// 1. Try Authorization header (API keys, programmatic clients).
		tokenString := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")

		// 2. Try the httpOnly session cookie (browser sessions).
		if tokenString == "" {
			if cookie, err := c.Request.Cookie("token"); err == nil {
				tokenString = cookie.Value
			}
		}

		if tokenString == "" {
			rejectAccessToken(c, "missing token")
			return
		}

		// API keys (xck_...) are a separate, non-JWT auth path — direct DB
		// lookup by hash, not a token to parse. JWTs never collide with this
		// prefix (they're always two dot-separated base64 segments), so
		// there's no ambiguity. Every existing RequireRole/tenant-scoped
		// route downstream works unchanged: same context keys get set.
		if strings.HasPrefix(tokenString, "xck_") {
			key, err := services.ValidateAPIKey(tokenString)
			if errors.Is(err, repositories.ErrAPIKeyNotFound) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or inactive API key"})
				return
			}
			if err != nil {
				c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify API key"})
				return
			}

			c.Set("user_id", 0)
			c.Set("username", "api-key:"+key.Label)
			c.Set("role", key.Role)
			c.Set("tenant_id", key.TenantID)
			c.Set("is_platform_admin", false)
			if !CheckSaasAccessInMiddleware(c, key.TenantID) {
				return
			}
			c.Next()
			return
		}

		claims, err := auth.ParseUserToken(tokenString)
		if err != nil || claims.Type != "" {
			rejectAccessToken(c, "invalid access token")
			return
		}

		var legacyHash string
		if claims.SessionKey == "" {
			legacyHash = repositories.HashToken(tokenString)
			if services.IsRevoked(tokenString) || services.IsHashRevoked(legacyHash) {
				rejectAccessToken(c, "session has been revoked — please log in again")
				return
			}
		}

		var user models.User
		if claims.Demo {
			if !DemoModeEnabled() || claims.UserID != auth.DemoUserID || claims.TenantID != auth.DemoTenantID {
				rejectAccessToken(c, "demo sessions are disabled")
				return
			}
			user = models.User{ID: auth.DemoUserID, Username: "demo-viewer", Role: "viewer", TenantID: auth.DemoTenantID}
		} else {
			user, err = getSession(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion, claims.SessionKey, legacyHash)
			if err != nil {
				rejectAccessToken(c, "session invalid or revoked — please log in again")
				return
			}
		}

		if user.NeedsMFA(claims.MFAVerified) {
			if user.TotpEnabled {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"code": "mfa_sign_in_required", "error": "sign in again with your authenticator",
				})
				return
			}
			if !allowEnrollment {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"code": "mfa_enrollment_required", "error": "set up your authenticator to continue",
				})
				return
			}
		}

		c.Set("user_id", float64(user.ID))
		c.Set("username", user.Username)
		c.Set("role", user.Role)
		c.Set("tenant_id", float64(user.TenantID))
		c.Set("is_platform_admin", user.IsPlatformAdmin)
		c.Set("is_demo", claims.Demo)
		c.Set("token_string", tokenString)
		c.Set("access_claims", claims)
		c.Set("mfa_required", user.MFARequired)

		if !CheckSaasAccessInMiddleware(c, user.TenantID) {
			return
		}

		c.Next()
	}
}

func rejectAccessToken(c *gin.Context, message string) {
	c.Header("WWW-Authenticate", "Bearer")
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": message})
}

// RequireAuthOrCIToken is RequireAuth with one additional bypass: when
// AGENT_RELEASE_CI_TOKEN is set in the backend environment and the request
// carries a matching X-Release-Token header, the request is granted platform
// admin context without needing a JWT. This allows the GitHub Actions release
// pipeline to publish signed agent releases (POST /api/platform/agent-releases)
// without storing a session credential in CI secrets.
//
// The env var is intentionally not checked when empty — if it's unset, the
// bypass is completely disabled and only normal JWT auth works.
func RequireAuthOrCIToken() gin.HandlerFunc {
	return func(c *gin.Context) {
		ciToken := os.Getenv("AGENT_RELEASE_CI_TOKEN")
		presented := c.GetHeader("X-Release-Token")
		if ciToken != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(ciToken)) == 1 {
			c.Set("user_id", 0)
			c.Set("username", "ci-release-pipeline")
			c.Set("role", "platform_admin")
			c.Set("tenant_id", float64(0))
			c.Set("is_platform_admin", true)
			c.Next()
			return
		}
		RequireAuth()(c)
	}
}
