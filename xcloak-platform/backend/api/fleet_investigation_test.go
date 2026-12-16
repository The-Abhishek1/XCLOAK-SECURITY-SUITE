//go:build integration

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
	"xcloak-platform/testenv"
)

func TestFleetHealthUsesTenantHeartbeats(t *testing.T) {
	setupIntegration(t)
	testenv.LoadFixtures(t, database.DB)
	router := gin.New()
	router.POST("/heartbeat", injectAgent(1), Heartbeat)
	router.GET("/fleet", injectClaims(1, 1, "analyst"), GetFleetHealth)

	assertStatus := func(method, path, payload string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		result := httptest.NewRecorder()
		router.ServeHTTP(result, req)
		if result.Code != status {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, result.Code, status, result.Body.String())
		}
		return result
	}
	assertStatus(http.MethodPost, "/heartbeat", `{"agent_id":2,"version":"wrong"}`, http.StatusForbidden)
	assertStatus(http.MethodPost, "/heartbeat", `{"version":"1.2.3","battery_level":0,"storage_free_gb":0,"storage_total_gb":20}`, http.StatusOK)
	if _, err := database.DB.Exec(`
		UPDATE agents SET last_seen = NOW() AT TIME ZONE 'UTC' - INTERVAL '3 minutes' WHERE id = 2;
		INSERT INTO agents (tenant_id, hostname, machine_id, token_digest, last_seen) VALUES
		  (1, 'Stale fixture', 'fleet-stale', sha256(convert_to('fleet-stale-token', 'UTF8')), NOW() AT TIME ZONE 'UTC' - INTERVAL '10 minutes'),
		  (1, 'Android fixture', 'fleet-android', sha256(convert_to('fleet-android-token', 'UTF8')), NOW() AT TIME ZONE 'UTC' - INTERVAL '4 minutes'),
		  (1, 'Virtual fixture', 'fleet-virtual', sha256(convert_to('fleet-virtual-token', 'UTF8')), NOW() AT TIME ZONE 'UTC');
		UPDATE agents SET platform_category = 'android' WHERE machine_id = 'fleet-android';
		INSERT INTO log_sources (tenant_id, name, source_type, agent_id)
		SELECT 1, 'Fleet virtual source', 'syslog', id FROM agents WHERE machine_id = 'fleet-virtual';
	`); err != nil {
		t.Fatal(err)
	}
	response := assertStatus(http.MethodGet, "/fleet", "", http.StatusOK)
	var fleet services.FleetHealth
	if err := json.Unmarshal(response.Body.Bytes(), &fleet); err != nil {
		t.Fatal(err)
	}
	if fleet.Total != 4 || fleet.Current != 2 || fleet.Delayed != 1 || fleet.Offline != 1 ||
		fleet.LowStorage != 1 || fleet.LowBattery != 1 || fleet.AttentionCount != 3 {
		t.Fatalf("unexpected fleet summary: %+v", fleet)
	}
	for _, version := range fleet.Versions {
		if version.Version == "wrong" {
			t.Fatal("heartbeat updated another agent's version")
		}
	}
}

func TestAlertEvidenceKeepsBothSidesInTenantScope(t *testing.T) {
	setupIntegration(t)
	testenv.LoadFixtures(t, database.DB)
	if _, err := database.DB.Exec(`
		UPDATE alerts SET log_message='Scheduled backup on 192.0.2.47', created_at='2026-01-01 10:00:00' WHERE id = 1;
		INSERT INTO iocs (tenant_id, type, indicator, severity) VALUES (2, 'ip', '192.0.2.47', 'high');
		INSERT INTO endpoint_logs (tenant_id, agent_id, collected_at, log_source, log_message)
		SELECT 1, 1, TIMESTAMP '2026-01-01 10:00:00' - (n * INTERVAL '1 second'), 'syslog', 'before ' || n
		FROM generate_series(1, 27) AS n;
		INSERT INTO endpoint_logs (tenant_id, agent_id, collected_at, log_source, log_message) VALUES
		  (1, 1, '2026-01-01 10:01:00', 'syslog', 'after fixture'),
		  (1, 1, '2026-01-01 10:16:00', 'syslog', 'outside fixture'),
		  (1, 2, '2026-01-01 10:01:00', 'syslog', 'other endpoint fixture'),
		  (2, 3, '2026-01-01 10:01:00', 'syslog', 'other tenant fixture');
	`); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.GET("/evidence/:id", injectClaims(1, 1, "analyst"), GetAlertEvidence)
	router.GET("/other/:id", injectClaims(2, 1, "analyst"), GetAlertEvidence)
	router.GET("/investigate/:id", injectClaims(1, 1, "analyst"), GetAlertInvestigation)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/evidence/1", nil))
	var result repositories.AlertEvidence
	if err := json.Unmarshal(response.Body.Bytes(), &result); response.Code != http.StatusOK || err != nil {
		t.Fatalf("evidence returned %d: %s (%v)", response.Code, response.Body.String(), err)
	}
	if !result.Truncated || len(result.Events) != 26 || result.Events[0].Message != "before 25" || result.Events[25].Message != "after fixture" {
		t.Fatalf("unexpected evidence: %+v", result)
	}
	for i, event := range result.Events[1:] {
		if event.CollectedAt.Before(result.Events[i].CollectedAt) {
			t.Fatal("evidence must be chronological")
		}
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/other/1", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant evidence returned %d", response.Code)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/investigate/1", nil))
	var context services.InvestigationContext
	if err := json.Unmarshal(response.Body.Bytes(), &context); response.Code != http.StatusOK || err != nil || len(context.IOCHits) != 0 {
		t.Fatalf("investigation should hide another tenant's IOC, got %d: %s (%v)", response.Code, response.Body.String(), err)
	}
}
