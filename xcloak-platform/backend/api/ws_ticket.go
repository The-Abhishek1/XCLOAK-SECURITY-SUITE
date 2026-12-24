package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"

	"xcloak-platform/auth"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

const (
	socketAuthInterval = 2 * time.Second
	socketWriteTimeout = 5 * time.Second
	socketPingInterval = 20 * time.Second
	socketReadTimeout  = 50 * time.Second
)

// IssueWSTicket issues a 30-second, single-use ticket for a browser session.
func IssueWSTicket(c *gin.Context) {
	value, present := c.Get("access_claims")
	claims, ok := value.(auth.UserClaims)
	if !present || !ok {
		c.JSON(http.StatusForbidden, gin.H{"error": "live streams require a user session"})
		return
	}
	ticket := uuid.NewString()
	grant := services.WSTicketClaims{
		UserID: claims.UserID, TenantID: claims.TenantID, SessionVersion: claims.SessionVersion,
		SessionKey: claims.SessionKey, ExpiresAt: claims.ExpiresAt.Time, Demo: claims.Demo, MFAVerified: claims.MFAVerified,
	}
	if claims.SessionKey == "" && !claims.Demo {
		grant.LegacyHash = repositories.HashToken(c.GetString("token_string"))
	}
	if err := services.StoreWSTicket(ticket, grant); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to start a live stream"})
		return
	}

	sameOrigin := SelfHostedSetupEnabled() || os.Getenv("XCLOAK_SAME_ORIGIN_WS") == "true"
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"ticket": ticket, "same_origin": sameOrigin})
}

func acceptSocketTicket(c *gin.Context) (*services.WSTicketClaims, bool) {
	ticket := c.Query("ticket")
	if ticket == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing ws ticket"})
		return nil, false
	}
	claims, err := services.ConsumeWSTicket(ticket)
	switch {
	case errors.Is(err, redis.Nil):
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired ws ticket"})
		return nil, false
	case err != nil:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to verify ws ticket"})
		return nil, false
	}
	if _, err := verifySocketSession(c.Request.Context(), claims); err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, sql.ErrNoRows) {
			status = http.StatusUnauthorized
		}
		c.JSON(status, gin.H{"error": "live stream session could not be verified"})
		return nil, false
	}
	return claims, true
}

func verifySocketSession(ctx context.Context, claims *services.WSTicketClaims) (models.User, error) {
	if !time.Now().Before(claims.ExpiresAt) {
		return models.User{}, sql.ErrNoRows
	}
	if claims.Demo && claims.UserID == auth.DemoUserID && claims.TenantID == auth.DemoTenantID {
		return models.User{TenantID: auth.DemoTenantID, Role: "viewer"}, nil
	}
	if claims.UserID <= 0 || claims.TenantID <= 0 || (claims.SessionKey == "" && claims.LegacyHash == "") {
		return models.User{}, sql.ErrNoRows
	}
	ctx, cancel := context.WithTimeout(ctx, socketAuthInterval)
	defer cancel()
	if claims.LegacyHash != "" {
		revoked, err := services.CheckHashRevoked(ctx, claims.LegacyHash)
		if err != nil {
			return models.User{}, err
		}
		if revoked {
			return models.User{}, sql.ErrNoRows
		}
	}
	user, err := repositories.GetActiveAccessSession(ctx, claims.UserID, claims.TenantID, claims.SessionVersion, claims.SessionKey, claims.LegacyHash)
	if err == nil && user.NeedsMFA(claims.MFAVerified) {
		return models.User{}, sql.ErrNoRows
	}
	return user, err
}

func closeUnauthorizedSocket(conn *websocket.Conn, err error) {
	code, reason := websocket.CloseInternalServerErr, "Unable to verify session"
	if errors.Is(err, sql.ErrNoRows) {
		code, reason = websocket.ClosePolicyViolation, "Session expired or revoked"
	}
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second)) // #nosec G104 -- error is intentionally ignored at this call site
}

func watchSocket(parent context.Context, conn *websocket.Conn) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	conn.SetReadLimit(1024)
	_ = conn.SetReadDeadline(time.Now().Add(socketReadTimeout)) // #nosec G104 -- error is intentionally ignored at this call site
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(socketReadTimeout))
	})
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
	return ctx, func() {
		cancel()
		_ = conn.Close() // #nosec G104 -- error is intentionally ignored at this call site
	}
}
