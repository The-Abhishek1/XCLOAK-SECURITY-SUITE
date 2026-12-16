package api

import (
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"xcloak-platform/services"
)

var notifHub = &NotificationHub{
	clients: make(map[int]map[chan []byte]struct{}),
}

type NotificationHub struct {
	mu      sync.RWMutex
	clients map[int]map[chan []byte]struct{}
}

// BroadcastRaw routes a Redis or local notification only to its owning tenant.
func BroadcastRaw(data []byte) {
	var event services.NotificationEvent
	if err := json.Unmarshal(data, &event); err != nil || event.TenantID <= 0 || event.Type == "" {
		return
	}
	notifHub.broadcast(event.TenantID, data)
}

func (h *NotificationHub) broadcast(tenantID int, data []byte) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for queue := range h.clients[tenantID] {
		select {
		case queue <- data:
		default:
		}
	}
}

func (h *NotificationHub) register(tenantID int, queue chan []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[tenantID] == nil {
		h.clients[tenantID] = make(map[chan []byte]struct{})
	}
	h.clients[tenantID][queue] = struct{}{}
}

func (h *NotificationHub) unregister(tenantID int, queue chan []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.clients[tenantID], queue)
	if len(h.clients[tenantID]) == 0 {
		delete(h.clients, tenantID)
	}
}

var notifUpgrader = websocket.Upgrader{
	CheckOrigin:     wsUpgrader.CheckOrigin,
	ReadBufferSize:  256,
	WriteBufferSize: 1024,
}

// NotificationsWS streams live notifications for the authenticated tenant.
func NotificationsWS(c *gin.Context) {
	claims, ok := acceptSocketTicket(c)
	if !ok {
		return
	}
	conn, err := notifUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		slog.Error("notifications WebSocket upgrade failed", "err", err)
		return
	}
	ctx, closeSocket := watchSocket(c.Request.Context(), conn)
	defer closeSocket()

	queue := make(chan []byte, 32)
	notifHub.register(claims.TenantID, queue)
	defer notifHub.unregister(claims.TenantID, queue)

	write := func(msg []byte) error {
		if err := conn.SetWriteDeadline(time.Now().Add(socketWriteTimeout)); err != nil {
			return err
		}
		return conn.WriteMessage(websocket.TextMessage, msg)
	}
	if err := write([]byte(`{"type":"ping"}`)); err != nil {
		return
	}
	ping := time.NewTicker(socketPingInterval)
	authCheck := time.NewTicker(socketAuthInterval)
	defer ping.Stop()
	defer authCheck.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ping.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(socketWriteTimeout)); err != nil {
				return
			}
		case <-authCheck.C:
			if _, err := verifySocketSession(ctx, claims); err != nil {
				closeUnauthorizedSocket(conn, err)
				return
			}
		case msg := <-queue:
			if _, err := verifySocketSession(ctx, claims); err != nil {
				closeUnauthorizedSocket(conn, err)
				return
			}
			if err := write(msg); err != nil {
				return
			}
		}
	}
}
