package services

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"

	"github.com/segmentio/kafka-go"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// criticalFIMPaths defines path prefixes for files that should trigger an
// automatic quarantine task when modified or deleted. These are high-value
// attacker targets: modifying /bin/* usually means a trojanised binary;
// modifying /etc/passwd or /etc/sudoers usually means privilege escalation.
var criticalFIMPaths = []string{
	"/bin/",
	"/sbin/",
	"/usr/bin/",
	"/usr/sbin/",
	"/usr/local/bin/",
	"/etc/passwd",
	"/etc/shadow",
	"/etc/sudoers",
	"/etc/sudoers.d/",
	"/etc/ssh/",
	"/etc/crontab",
	"/etc/cron.d/",
	"/etc/cron.daily/",
	"/etc/cron.weekly/",
	"/etc/ld.so.preload",
}

// StartFIMConsumer reads from xcloak.fim_alerts and auto-dispatches a
// quarantine_file task (pending_approval) for changes on critical system paths.
// The task goes through the approval queue (quarantine_file is a destructive
// action) so an analyst must review before the agent acts.
func StartFIMConsumer() {
	defer logRecover("StartFIMConsumer")
	if !kafkaEnabled {
		return
	}

	reader := kafka.NewReader(kafka.ReaderConfig{
		Brokers: kafkaBrokers,
		Topic:   TopicFIM,
		GroupID: "xcloak-fim-consumer",
	})
	defer reader.Close()

	slog.Info("kafka: FIM consumer started", "topic", TopicFIM)

	for {
		msg, err := reader.ReadMessage(context.Background())
		KafkaFIMConsumerLag.Set(float64(reader.Stats().Lag))
		if err != nil {
			slog.Error("kafka: FIM consumer read error", "err", err)
			continue
		}
		processFIMEvent(msg.Value)
	}
}

func processFIMEvent(raw []byte) {
	defer logRecover("processFIMEvent")

	var envelope KafkaEvent
	if err := json.Unmarshal(raw, &envelope); err != nil {
		slog.Error("kafka: FIM consumer bad envelope", "err", err)
		return
	}
	if envelope.EventType != "fim.violation" {
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(envelope.Payload, &payload); err != nil {
		slog.Error("kafka: FIM consumer bad payload", "err", err)
		return
	}

	agentID := int(jsonFloat(payload, "agent_id"))
	path, _ := payload["path"].(string)
	changeType, _ := payload["change_type"].(string)

	queueFIMQuarantineIfCritical(agentID, path, changeType)
}

// queueFIMQuarantineIfCritical dispatches a pending-approval quarantine task
// for a critical-path FIM change. Called from the Kafka consumer above when
// Kafka is enabled, and directly (synchronously, in a goroutine) from
// fim_service.go when it's not — Kafka is disabled by default in every
// shipped deployment mode (quickstart/demo/HA-default), and this response
// action must not silently depend on an optional message bus.
func queueFIMQuarantineIfCritical(agentID int, path, changeType string) {
	if (changeType != "modified" && changeType != "permission_change") || !isCriticalFIMPath(path) {
		return
	}

	slog.Info("FIM critical path violation — queuing quarantine task",
		"agent_id", agentID, "path", path, "change_type", changeType)

	// The caller (Kafka envelope or direct call) carries no tenant context,
	// only agent_id — resolve the owning tenant from the agents table
	// (agents is the source of truth for which tenant a task's target agent
	// belongs to).
	var tenantID int
	if err := database.DB.QueryRow(`SELECT resolve_agent_tenant($1)`, agentID).Scan(&tenantID); err != nil {
		slog.Error("FIM: could not resolve tenant for agent",
			"agent_id", agentID, "err", err)
		return
	}

	taskPayload, _ := json.Marshal(map[string]any{"path": path}) // #nosec G104 -- error is intentionally ignored at this call site
	if err := repositories.CreateTaskPendingApproval(models.AgentTask{
		AgentID:  agentID,
		TaskType: "quarantine_file",
		Payload:  taskPayload,
	}, tenantID); err != nil {
		slog.Error("FIM: failed to create quarantine task",
			"agent_id", agentID, "path", path, "err", err)
	}
}

func isCriticalFIMPath(path string) bool {
	for _, prefix := range criticalFIMPaths {
		if path == prefix || (strings.HasSuffix(prefix, "/") && strings.HasPrefix(path, prefix)) {
			return true
		}
	}
	return false
}
