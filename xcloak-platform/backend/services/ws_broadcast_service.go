package services

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"xcloak-platform/models"
)

// NotificationEvent is carried unchanged by Redis and the local hub.
type NotificationEvent struct {
	TenantID  int       `json:"tenant_id"`
	Type      string    `json:"type"`
	ID        int       `json:"id"`
	Severity  string    `json:"severity"`
	RuleName  string    `json:"rule_name"`
	AgentID   int       `json:"agent_id"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

const wsBroadcastChannel = "xcloak:ws:alerts"

var broadcastLocalFn func([]byte)

func RegisterLocalBroadcastFn(fn func([]byte)) {
	broadcastLocalFn = fn
}

func PublishEventBroadcast(event NotificationEvent) {
	if event.TenantID <= 0 || event.Type == "" {
		return
	}
	event.Timestamp = time.Now().UTC()
	data, err := json.Marshal(event)
	if err != nil {
		return
	}
	if RDB != nil {
		err := RDB.Publish(context.Background(), wsBroadcastChannel, data).Err()
		if err == nil {
			return
		}
		slog.Warn("notification publish failed, delivering locally", "type", event.Type, "err", err)
	}
	if broadcastLocalFn != nil {
		broadcastLocalFn(data)
	}
}

func PublishAlertBroadcast(alert models.Alert) {
	PublishEventBroadcast(NotificationEvent{
		TenantID: alert.TenantID, Type: "alert", ID: alert.ID, Severity: alert.Severity,
		RuleName: alert.RuleName, AgentID: alert.AgentID, Message: alert.LogMessage,
	})
}

// StartWSBroadcastSubscriber subscribes to the Redis alert channel and calls
// broadcastLocalFn for every message received. Runs in a goroutine for the
// lifetime of the process. Call once from main.go after InitRedis().
func StartWSBroadcastSubscriber() {
	if RDB == nil {
		slog.Warn("ws broadcast: Redis unavailable, multi-replica broadcast disabled")
		return
	}

	go func() {
		ctx := context.Background()
		sub := RDB.Subscribe(ctx, wsBroadcastChannel)
		defer sub.Close()

		ch := sub.Channel()
		for msg := range ch {
			if broadcastLocalFn == nil {
				continue
			}
			broadcastLocalFn([]byte(msg.Payload))
		}
	}()
}
