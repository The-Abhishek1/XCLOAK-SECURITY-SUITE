//go:build integration

package services

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/testenv"
)

func TestSplunkAuditRoutesToAnActiveTenantOnly(t *testing.T) {
	owner := testenv.SetupDB(t)
	t.Cleanup(func() { owner.Close() })
	testenv.LoadFixtures(t, owner)
	dsn := testenv.DSN()
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		var err error
		dsn, err = pq.ParseURL(dsn)
		if err != nil {
			t.Fatal(err)
		}
	}
	app, err := sql.Open("postgres", dsn+" role=xcloak_app")
	if err != nil {
		t.Fatal(err)
	}
	app.SetMaxOpenConns(1)
	database.DB = app
	t.Cleanup(func() { database.DB = nil; app.Close() })

	// The real sender blocks this fixture destination. Its attempt still records
	// the tenant and index that the consumer selected, without an external call.
	const base = "https://127.0.0.1:8088"
	for tenant, index := range map[int]string{1: "first", 2: "second", 3: "inactive"} {
		if err := SaveIntegration("splunk", true, map[string]any{
			"url": base, "token": "fixture-" + index, "index": index,
		}, "fixture-admin", tenant); err != nil {
			t.Fatal(err)
		}
	}
	send := func(event auditEventPayload) {
		t.Helper()
		payload, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		message, err := json.Marshal(KafkaEvent{EventType: "audit.logged", Payload: payload})
		if err != nil {
			t.Fatal(err)
		}
		processAuditEvent(message, 123)
	}
	event := auditEventPayload{TenantID: 2, Action: "UPDATE_USER_ROLE", Details: "fixture audit event", Username: "integration-fixture"}
	LogTenantEvent(2, "SECURITY_POLICY_UPDATE", "test policy audit", "api-key:tenant-two-fixture")
	var auditTenant int
	if err := owner.QueryRow(`SELECT tenant_id FROM audit_logs
		WHERE action='SECURITY_POLICY_UPDATE' AND username='api-key:tenant-two-fixture'`).Scan(&auditTenant); err != nil || auditTenant != 2 {
		t.Fatalf("audit scope = %d for a producer with no user row: %v", auditTenant, err)
	}
	send(event)
	var tenant, status int
	var index, actor, message string
	var success bool
	if err := owner.QueryRow(`SELECT tenant_id, payload->>'index', payload->'event'->>'username', success, status_code, error_msg
		FROM webhook_deliveries WHERE integration='splunk_audit'`).Scan(&tenant, &index, &actor, &success, &status, &message); err != nil {
		t.Fatal(err)
	}
	if tenant != 2 || index != "second" || actor != event.Username || success || status != 0 || message != "HEC destination is not permitted" {
		t.Fatal("the audit consumer selected an incorrect delivery target or result")
	}

	send(auditEventPayload{Action: "UPDATE_USER_ROLE"})
	send(auditEventPayload{TenantID: 3, Action: "UPDATE_USER_ROLE"})
	send(auditEventPayload{TenantID: 1, Action: "LOGIN_SSO"})
	if err := SaveIntegration("splunk", false, map[string]any{"url": base, "index": "second"}, "fixture-admin", 2); err != nil {
		t.Fatal(err)
	}
	send(event)
	var count int
	if err := owner.QueryRow(`SELECT count(*) FROM webhook_deliveries WHERE integration='splunk_audit'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected one tenant-owned delivery, got %d (%v)", count, err)
	}
}
