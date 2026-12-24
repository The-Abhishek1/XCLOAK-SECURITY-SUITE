package services

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/segmentio/kafka-go"
)

// Include historical aliases for scoped events still queued during upgrades.
var highRiskAuditActions = map[string]bool{
	"ROLE_CHANGE": true, "UPDATE_USER_ROLE": true, "SET_USER_ACTIVE": true,
	"INVITE_USER": true, "DELETE_USER": true,
	"DISABLE_2FA": true, "2FA_DISABLED": true, "RESET_2FA": true,
	"MFA_AUTHENTICATOR_REPLACED": true, "PASSWORD_RESET": true,
	"API_KEY_REVOKE": true, "REVOKE_API_KEY": true, "AGENT_TOKEN_ROTATED": true,
	"SIGMA_RULE_DELETE": true, "IOC_DELETE": true, "THREAT_FEED_DELETE": true,
	"INTEGRATION_SAVE": true, "PERMISSION_CHANGE": true, "CREATE_CUSTOM_ROLE": true,
	"UPDATE_CUSTOM_ROLE": true, "DELETE_CUSTOM_ROLE": true,
	"LOG_RETENTION_CHANGE": true, "SECURITY_POLICY_UPDATE": true,
}

// StartAuditConsumer reads from xcloak.audit and, for each event:
//   - Streams high-risk actions to Splunk HEC (if configured) so the SIEM
//     receives privileged-action events in real time rather than via scheduled
//     export.
//   - Logs all events at debug level for pipeline visibility.
func StartAuditConsumer() {
	defer logRecover("StartAuditConsumer")
	if !kafkaEnabled {
		return
	}

	reader := kafka.NewReader(kafka.ReaderConfig{
		Brokers: kafkaBrokers,
		Topic:   TopicAudit,
		GroupID: "xcloak-audit-consumer",
	})
	defer reader.Close()

	slog.Info("kafka: audit consumer started", "topic", TopicAudit)

	for {
		msg, err := reader.ReadMessage(context.Background())
		KafkaAuditConsumerLag.Set(float64(reader.Stats().Lag))
		if err != nil {
			slog.Error("kafka: audit consumer read error", "err", err)
			continue
		}
		processAuditEvent(msg.Value, msg.Time.Unix())
	}
}

func processAuditEvent(raw []byte, ts int64) {
	defer logRecover("processAuditEvent")

	var envelope KafkaEvent
	if err := json.Unmarshal(raw, &envelope); err != nil {
		slog.Error("kafka: audit consumer bad envelope", "err", err)
		return
	}
	if envelope.EventType != "audit.logged" {
		return
	}
	var payload auditEventPayload
	if err := json.Unmarshal(envelope.Payload, &payload); err != nil {
		slog.Error("kafka: audit consumer bad payload", "err", err)
		return
	}

	slog.Debug("kafka: audit event", "action", payload.Action, "username", payload.Username)

	if !highRiskAuditActions[payload.Action] {
		return
	}
	if payload.TenantID <= 0 {
		slog.Debug("skipping external delivery of unscoped audit event", "action", payload.Action)
		return
	}

	deliverSplunkEvent(context.Background(), payload.TenantID, "splunk_audit", "audit."+payload.Action, "xcloak:audit", ts, map[string]any{ // #nosec G104 -- error is intentionally ignored at this call site
		"tenant_id": payload.TenantID,
		"action":    payload.Action,
		"details":   payload.Details,
		"username":  payload.Username,
		"platform":  "XCloak Security Suite",
	}, true)
}
