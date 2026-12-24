package api

import (
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"xcloak-platform/auth"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

const oidcStateCookieName = "oidc_state"

// StartOIDCLoginHandler — GET /api/auth/oidc/start?tenant=<slug>
// Unauthenticated: this IS the login entry point. Redirects the browser to
// the tenant's configured IdP, or back to the frontend login page with an
// error — this is a top-level navigation, not an XHR call, so errors can't
// be JSON.
func StartOIDCLoginHandler(c *gin.Context) {
	slug := c.Query("tenant")
	if slug == "" {
		c.Redirect(302, services.FrontendLoginErrorURL("organization is required"))
		return
	}

	res, err := services.StartOIDCLogin(c.Request.Context(), slug)
	if err != nil {
		c.Redirect(302, services.FrontendLoginErrorURL(err.Error()))
		return
	}

	http.SetCookie(c.Writer, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows authCookieSecure()
		Name:     oidcStateCookieName,
		Value:    res.BindingCookie,
		Path:     "/api/auth/oidc",
		MaxAge:   10 * 60,
		HttpOnly: true,
		Secure:   authCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
	c.Redirect(302, res.AuthURL)
}

// OIDCCallbackHandler — GET /api/auth/oidc/callback?code&state
// Unauthenticated: the IdP redirects the browser here after the user signs in.
//
// We can't set an httpOnly cookie directly here because this handler runs on
// the backend port, not the Next.js frontend port — in dev the cookie would be
// scoped to the wrong origin. Instead we store the JWT in Redis under a
// short-lived one-time code and redirect to the frontend with just the code.
// The frontend exchanges the code via the Next.js proxy (same origin), and the
// backend sets the cookie on that proxied response.
func OIDCCallbackHandler(c *gin.Context) {
	code := c.Query("code")
	state := c.Query("state")
	bindingCookie := ""
	if ck, err := c.Request.Cookie(oidcStateCookieName); err == nil {
		bindingCookie = ck.Value
	}
	// Always clear the transient state-binding cookie on callback.
	http.SetCookie(c.Writer, &http.Cookie{ // #nosec G124 -- clearing the OIDC state cookie; HttpOnly is set
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/auth/oidc",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   authCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})

	token, err := services.CompleteOIDCLogin(c.Request.Context(), code, state, bindingCookie)
	if err != nil {
		c.Redirect(302, services.FrontendLoginErrorURL(err.Error()))
		return
	}

	otp := uuid.New().String()
	if err := services.StoreOIDCToken(otp, token); err != nil {
		c.Redirect(302, services.FrontendLoginErrorURL("session setup failed — try again"))
		return
	}

	c.Redirect(302, services.FrontendURL()+"/auth/oidc/complete?code="+url.QueryEscape(otp))
}

// OIDCTokenExchange — POST /api/auth/oidc/exchange
// Exchanges a short-lived one-time code (from the OIDC callback) for a
// session cookie. Runs through the Next.js proxy so Set-Cookie is on the
// frontend's origin.
func OIDCTokenExchange(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var body struct {
		Code string `json:"code"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Code == "" {
		c.JSON(400, gin.H{"error": "code is required"})
		return
	}

	token, err := services.ConsumeOIDCToken(body.Code)
	if err != nil {
		c.JSON(401, gin.H{"error": "invalid or expired code"})
		return
	}

	claims, err := auth.ParseUserToken(token)
	if err != nil || claims.Type != "oidc_exchange" || !claims.OIDC {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired SSO result"})
		return
	}
	user, err := repositories.GetActiveUserSession(c.Request.Context(), claims.UserID, claims.TenantID, claims.SessionVersion)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "account unavailable — sign in again"})
		return
	}
	// Enforce local TOTP challenge whenever the user has TOTP enabled, unless
	// the IdP explicitly attested MFA via its amr claim.
	if user.TotpEnabled && !claims.MFAVerified {
		challenge, err := auth.GenerateOIDCChallenge(claims)
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to start authenticator challenge"})
			return
		}
		clearAuthCookies(c)
		setMFAChallengeCookie(c, challenge)
		c.JSON(http.StatusOK, gin.H{"needs_2fa": true})
		return
	}
	if _, err := beginUserSession(c, user, claims.MFAVerified, false); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to start session"})
		return
	}
	needsEnroll := user.MFARequired && !user.TotpEnabled && !claims.MFAVerified
	if needsEnroll {
		services.LogEvent("LOGIN_MFA_ENROLLMENT_REQUIRED", "SSO sign-in requires authenticator enrollment", user.Username)
	} else {
		services.LogEvent("LOGIN_SSO", "SSO session started", user.Username)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "mfa_setup_required": needsEnroll})
}
