package api

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
)

// DemoModeEnabled reports whether anonymous demo access is explicitly enabled.
func DemoModeEnabled() bool {
	return os.Getenv("DEMO_MODE") == "true" || os.Getenv("DEMO_ONLY") == "true"
}

// DemoStart issues a short-lived read-only demo JWT and sets it as a cookie,
// then returns the token so the frontend can also store it as needed.
// No credentials required — only active when DEMO_MODE=true or DEMO_ONLY=true.
func DemoStart(c *gin.Context) {
	if !DemoModeEnabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": "demo mode is not enabled"})
		return
	}
	token, err := auth.GenerateDemoJWT()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate demo session"})
		return
	}

	secure := authCookieSecure()
	//nolint:gosec // G124: demo session — httpOnly, SameSite, Secure all set
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "token",
		Value:    token,
		Path:     "/",
		MaxAge:   2 * 60 * 60, // 2h
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	//nolint:gosec // G124: presence flag for JS — HttpOnly: false is intentional
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "logged_in",
		Value:    "1",
		Path:     "/",
		MaxAge:   2 * 60 * 60,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	//nolint:gosec // G124: demo flag — readable by JS to show demo banner
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "demo_mode",
		Value:    "1",
		Path:     "/",
		MaxAge:   2 * 60 * 60,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	c.JSON(http.StatusOK, gin.H{"ok": true, "token": token})
}
