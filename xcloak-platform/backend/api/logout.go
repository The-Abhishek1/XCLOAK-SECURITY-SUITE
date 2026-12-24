package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// Logout ends the current sign-in, including its refresh credential.
func Logout(c *gin.Context) {
	token := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
	if token == "" {
		token, _ = c.Cookie("token") // #nosec G104 -- error is intentionally ignored at this call site
	}
	claims, err := auth.ParseUserToken(token)
	if err != nil {
		// The browser's refresh cookie is only sent within /api/auth/refresh.
		token, _ = c.Cookie("refresh_token") // #nosec G104 -- error is intentionally ignored at this call site
		claims, err = auth.ParseUserToken(token)
	}
	if err == nil && (claims.Type == "" || claims.Type == "refresh") {
		if revokeErr := endSignIn(c, claims, token); revokeErr != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "could not end session"})
			return
		}
		services.LogEvent("LOGOUT", "user logged out", claims.Username)
	}
	clearAuthCookies(c)
	c.JSON(http.StatusOK, gin.H{"message": "logged out successfully"})
}

func endSignIn(c *gin.Context, claims auth.UserClaims, token string) error {
	if claims.SessionKey != "" {
		var refresh string
		if claims.Type == "refresh" {
			refresh = token
		}
		return repositories.RevokeSessionByKey(c.Request.Context(), claims.SessionKey, claims.UserID, claims.TenantID, refresh)
	}
	if claims.Type == "" {
		services.RevokeToken(token, claims.ExpiresAt.Time)
		services.RevokeTokenHash(repositories.HashToken(token), claims.ExpiresAt.Time)
		repositories.RevokeSessionByHash(token)
	}
	return nil
}
