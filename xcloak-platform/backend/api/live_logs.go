package api

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

// checkWebSocketOrigin validates the browser Origin header against
// CORS_ALLOWED_ORIGINS (plus FRONTEND_URL/APP_URL) and same-host requests.
// Empty Origin headers are permitted for non-browser/mobile WebSocket clients.
func checkWebSocketOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	if r.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	normalized := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	rawAllowed := os.Getenv("CORS_ALLOWED_ORIGINS")
	if rawAllowed == "" {
		rawAllowed = "http://localhost:3000"
	}
	for _, item := range strings.Split(rawAllowed, ",") {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(item), "/"), normalized) {
			return true
		}
	}
	for _, envKey := range []string{"FRONTEND_URL", "APP_URL"} {
		if v := strings.TrimRight(strings.TrimSpace(os.Getenv(envKey)), "/"); v != "" {
			if strings.EqualFold(v, normalized) {
				return true
			}
		}
	}
	return false
}

var wsUpgrader = websocket.Upgrader{
	CheckOrigin:     checkWebSocketOrigin,
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
}

type wsLogEntry struct {
	ID           int    `json:"id"`
	Source       string `json:"source"`
	Message      string `json:"message"`
	TS           string `json:"ts"`
	ParsedFields string `json:"parsed_fields,omitempty"`
}

// LiveLogsWS reads recent and newly ingested logs for the selected endpoint.
// The authenticated browser uses one ticket per connection, including reconnects.
func LiveLogsWS(c *gin.Context) {
	agentID := c.Param("id")
	id, err := strconv.Atoi(agentID)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
		return
	}

	var cursor int
	if after, present := c.GetQuery("after_id"); present {
		cursor, err = strconv.Atoi(after)
		if err != nil || cursor < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid log cursor"})
			return
		}
	}

	claims, ok := acceptSocketTicket(c)
	if !ok {
		return
	}
	c.Set("tenant_id", claims.TenantID)
	if !agentOwnedBy404(c, agentID) {
		return
	}

	conn, err := wsUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	ctx, closeSocket := watchSocket(c.Request.Context(), conn)
	defer closeSocket()

	write := func(frame any) error {
		if err := conn.SetWriteDeadline(time.Now().Add(socketWriteTimeout)); err != nil {
			return err
		}
		return conn.WriteJSON(frame)
	}
	if err := write(gin.H{"type": "connected", "agent_id": agentID}); err != nil {
		return
	}

	sendLogs := func(recent bool) (int, error) {
		queryCtx, cancelQuery := context.WithTimeout(ctx, socketAuthInterval)
		entries, err := readLiveLogs(queryCtx, claims.TenantID, id, cursor, recent)
		cancelQuery()
		if err != nil {
			if ctx.Err() == nil {
				slog.Error("live logs query failed", "agent_id", id, "err", err)
				_ = write(gin.H{"type": "error", "message": "Log history is temporarily unavailable."}) // #nosec G104 -- error is intentionally ignored at this call site
			}
			return 0, err
		}
		user, err := verifySocketSession(ctx, claims)
		if err != nil {
			closeUnauthorizedSocket(conn, err)
			return 0, err
		}
		for _, entry := range entries {
			if user.Role == "viewer" {
				entry.Message = services.RestrictedLogMessage
				entry.ParsedFields = services.ViewerLogFields(entry.ParsedFields)
			}
			if err := write(entry); err != nil {
				return 0, err
			}
			cursor = entry.ID
		}
		return len(entries), nil
	}

	initial, err := sendLogs(cursor == 0)
	if err != nil {
		return
	}
	if initial == 0 && cursor == 0 {
		if err := write(gin.H{"type": "info", "message": "Waiting for the endpoint to send logs."}); err != nil {
			return
		}
	}

	poll := time.NewTicker(time.Second)
	ping := time.NewTicker(socketPingInterval)
	defer poll.Stop()
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ping.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(socketWriteTimeout)); err != nil {
				return
			}
		case <-poll.C:
			if _, err := sendLogs(false); err != nil {
				return
			}
		}
	}
}

func readLiveLogs(ctx context.Context, tenantID, agentID, afterID int, recent bool) ([]wsLogEntry, error) {
	const columns = `
		SELECT id, COALESCE(log_source, 'unknown'), COALESCE(log_message, ''),
		       COALESCE(parsed_fields::text, '{}'), collected_at AT TIME ZONE 'UTC'
		FROM endpoint_logs WHERE tenant_id = $1 AND agent_id = $2
	`
	query := columns + "AND id > $3 ORDER BY id ASC LIMIT 250"
	params := []any{tenantID, agentID, afterID}
	if recent {
		query = columns + "ORDER BY id DESC LIMIT 50"
		params = params[:2]
	}
	var entries []wsLogEntry
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, params...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var entry wsLogEntry
			var collectedAt time.Time
			if err := rows.Scan(&entry.ID, &entry.Source, &entry.Message, &entry.ParsedFields, &collectedAt); err != nil {
				return err
			}
			entry.TS = collectedAt.UTC().Format(time.RFC3339Nano)
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	if recent {
		slices.Reverse(entries)
	}
	return entries, err
}
