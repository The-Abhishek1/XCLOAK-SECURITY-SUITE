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
	"xcloak-platform/middleware"
	"xcloak-platform/models"
	"xcloak-platform/testenv"
)

func TestLinuxMonitoringAlertPipeline(t *testing.T) {
	setupIntegration(t)
	testenv.LoadFixtures(t, database.DB)
	if _, err := database.DB.Exec(`INSERT INTO agent_install_tokens (token, tenant_id) VALUES ('monitoring-ci-test', 1)`); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.POST("/api/agents/register", RegisterAgent)
	router.POST("/api/agents/logs", middleware.RequireAgentAuth(), ReceiveLogs)
	router.GET("/api/alerts", injectClaims(1, 1, "admin"), GetAlerts)

	post := func(path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		result := httptest.NewRecorder()
		router.ServeHTTP(result, req)
		if result.Code != http.StatusOK {
			t.Fatalf("%s returned %d: %s", path, result.Code, result.Body.String())
		}
		return result
	}

	registered := post("/api/agents/register", "", `{"install_token":"monitoring-ci-test","machine_id":"monitoring-ci-linux","hostname":"monitoring-ci","os":"Linux"}`)
	var enrollment struct {
		AgentID int    `json:"agent_id"`
		Token   string `json:"token"`
	}
	if err := json.Unmarshal(registered.Body.Bytes(), &enrollment); err != nil || enrollment.AgentID == 0 || enrollment.Token == "" {
		t.Fatalf("unexpected enrollment response: %v", err)
	}

	post("/api/agents/logs", enrollment.Token, `[{"log_source":"syslog","log_message":"sudo: monitoring fixture recorded a successful maintenance event"}]`)
	result := httptest.NewRecorder()
	router.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "/api/alerts", nil))
	var alerts []models.Alert
	if err := json.Unmarshal(result.Body.Bytes(), &alerts); err != nil || result.Code != http.StatusOK {
		t.Fatalf("alerts returned %d: %v", result.Code, err)
	}
	for _, alert := range alerts {
		if alert.AgentID == enrollment.AgentID && alert.TenantID == 1 && alert.RuleName == "Sudo Usage" {
			return
		}
	}
	t.Fatal("the authenticated event did not appear in the tenant's alerts")
}

func TestEndpointLogTenantIsolation(t *testing.T) {
	setupIntegration(t)
	testenv.LoadFixtures(t, database.DB)
	if _, err := database.DB.Exec(`
		INSERT INTO endpoint_logs (agent_id, tenant_id, log_message)
		VALUES (1, 1, 'tenant one fixture'), (3, 2, 'tenant two fixture')
	`); err != nil {
		t.Fatal(err)
	}

	tx, err := database.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET LOCAL ROLE xcloak_app; SET LOCAL app.tenant_id = '1'`); err != nil {
		t.Fatal(err)
	}

	var visible int
	if err := tx.QueryRow(`SELECT count(*) FROM endpoint_logs`).Scan(&visible); err != nil || visible != 1 {
		t.Fatalf("tenant one sees %d log rows, want 1: %v", visible, err)
	}
	var tenant int
	if err := tx.QueryRow(`SELECT tenant_id FROM auth_find_agent_by_digest(sha256(convert_to('tok-ccc', 'UTF8')))`).Scan(&tenant); err != nil || tenant != 2 {
		t.Fatalf("agent token authentication resolved tenant %d, want 2: %v", tenant, err)
	}
	if _, err := tx.Exec(`INSERT INTO endpoint_logs (agent_id, tenant_id, log_message) VALUES (3, 2, 'must be denied')`); err == nil {
		t.Fatal("the database allowed a cross-tenant write")
	}
}
