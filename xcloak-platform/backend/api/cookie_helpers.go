package api

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
)

func authCookieSecure() bool {
	return os.Getenv("TLS_CERT_FILE") != "" || SelfHostedSetupEnabled() || os.Getenv("XCLOAK_SECURE_AUTH_COOKIES") == "true"
}

// setAuthCookie writes two cookies:
//   - token (httpOnly) — the JWT; never readable by JavaScript
//   - logged_in (not httpOnly) — a presence flag so JS can detect auth state
//     without ever touching the actual JWT
func setAuthCookie(c *gin.Context, token string, canRefresh bool) {
	secure := authCookieSecure()
	presenceMaxAge := 8 * 60 * 60
	if canRefresh {
		presenceMaxAge = 7 * 24 * 60 * 60
	}
	// #nosec G124: Secure is set conditionally on TLS_CERT_FILE; SameSite and HttpOnly are explicitly set
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "token",
		Value:    token,
		Path:     "/",
		MaxAge:   8 * 60 * 60,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	// #nosec G124: logged_in is a JS-readable presence flag by design; HttpOnly: false is intentional
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "logged_in",
		Value:    "1",
		Path:     "/",
		MaxAge:   presenceMaxAge,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// setRefreshCookie writes the long-lived refresh token as a separate httpOnly
// cookie. It is distinct from the access "token" cookie so clients can tell
// them apart and the refresh cookie's longer MaxAge doesn't leak into the
// access token cookie.
func setRefreshCookie(c *gin.Context, refreshToken string) {
	secure := authCookieSecure()
	// #nosec G124: httpOnly, SameSite, Secure are all set; longer MaxAge matches 7-day refresh window
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "refresh_token",
		Value:    refreshToken,
		Path:     "/api/auth/refresh",
		MaxAge:   7 * 24 * 60 * 60,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// clearAuthCookies expires the auth cookies so the browser discards them.
func clearAuthCookies(c *gin.Context) {
	cookieDefs := []struct {
		name     string
		path     string
		httpOnly bool
	}{
		{"token", "/", true},
		{"logged_in", "/", false},
		{"demo_mode", "/", false},
		{"refresh_token", "/api/auth/refresh", true},
		{"mfa_challenge", "/api/auth/login/2fa", true},
	}
	for _, cd := range cookieDefs {
		expireAuthCookie(c, cd.name, cd.path, cd.httpOnly)
	}
}

func setMFAChallengeCookie(c *gin.Context, token string) {
	http.SetCookie(c.Writer, &http.Cookie{ // #nosec G124 -- MFA challenge cookie is HttpOnly, SameSite Lax, Secure via authCookieSecure()
		Name: "mfa_challenge", Value: token, Path: "/api/auth/login/2fa",
		MaxAge: 5 * 60, Secure: authCookieSecure(), HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func clearMFAChallengeCookie(c *gin.Context) {
	expireAuthCookie(c, "mfa_challenge", "/api/auth/login/2fa", true)
}

func readMFAChallenge(c *gin.Context, token string) (auth.UserClaims, error) {
	if token == "" {
		token, _ = c.Cookie("mfa_challenge") // #nosec G104 -- error is intentionally ignored at this call site
	}
	return auth.ValidateTempToken(token)
}

func expireAuthCookie(c *gin.Context, name, path string, httpOnly bool) {
	// #nosec G124: expiry cookie — MaxAge: -1 is correct for deletion
	http.SetCookie(c.Writer, &http.Cookie{
		Name: name, Path: path, MaxAge: -1, HttpOnly: httpOnly,
		Secure: authCookieSecure(), SameSite: http.SameSiteLaxMode,
	})
}
