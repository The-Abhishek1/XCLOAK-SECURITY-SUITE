//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
	"xcloak-platform/testenv"
)

func TestSigmaReplayIsTenantScopedAndReadOnly(t *testing.T) {
	setupIntegration(t)
	testenv.LoadFixtures(t, database.DB)
	createRule := func(tenant int, enabled bool, title string) int {
		t.Helper()
		var id int
		err := database.DB.QueryRow(`
			INSERT INTO sigma_rules (tenant_id, title, keywords, enabled, logsource_prod, logsource_svc)
			VALUES ($1, $2, '["scheduled backup"]', $3, 'linux', 'backup') RETURNING id
		`, tenant, title, enabled).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	active := createRule(1, true, "Enabled replay fixture")
	disabled := createRule(1, false, "Disabled replay fixture")
	foreign := createRule(2, true, "Other tenant replay fixture")
	if _, err := database.DB.Exec(`
		INSERT INTO endpoint_logs (tenant_id, agent_id, log_source, log_message, parsed_fields, collected_at) VALUES
		  (1, 1, 'syslog', 'scheduled backup started', '{"format":"syslog3164","process":"backup"}', now() AT TIME ZONE 'UTC'),
		  (1, 1, 'syslog', 'maintenance finished', '{"format":"syslog3164","process":"backup"}', now() AT TIME ZONE 'UTC'),
		  (1, 1, 'syslog', 'scheduled backup started', '{"format":"winevent","process":"backup"}', now() AT TIME ZONE 'UTC'),
		  (1, 1, 'syslog', repeat('x', 16385), '{}', now() AT TIME ZONE 'UTC'),
		  (2, 3, 'syslog', 'scheduled backup started', '{"format":"syslog3164","process":"backup"}', now() AT TIME ZONE 'UTC')
	`); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.POST("/replay", injectClaims(1, 1, "analyst"), PostSigmaReplay)
	replay := func(body string, status int) services.SigmaReplayResult {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/replay", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		result := httptest.NewRecorder()
		router.ServeHTTP(result, req)
		if result.Code != status {
			t.Fatalf("replay returned %d, want %d: %s", result.Code, status, result.Body.String())
		}
		var response services.SigmaReplayResult
		if err := json.Unmarshal(result.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}

	history := replay(`{"hours": 1}`, http.StatusOK)
	if history.EventsReplayed != 3 || history.EventsSkipped != 1 || len(history.Rules) != 1 {
		t.Fatalf("unexpected history result: %+v", history)
	}
	if rule := history.Rules[0]; rule.ID != active || rule.EligibleEvents != 2 || rule.MatchedEvents != 1 {
		t.Fatalf("unexpected match counts: %+v", rule)
	}

	labeled := replay(fmt.Sprintf(`{"rule_id":%d,"samples":[
		{"source":"syslog","message":"Nov 25 10:00:00 host backup: scheduled backup started","expected_match":true},
		{"source":"syslog","message":"Nov 25 10:00:00 host backup: service ready","expected_match":true},
		{"source":"syslog","message":"Nov 25 10:00:00 host backup: scheduled backup started","expected_match":false},
		{"source":"syslog","message":"Nov 25 10:00:00 host other: scheduled backup started","expected_match":false}
	]}`, disabled), http.StatusOK)
	if len(labeled.Rules) != 1 || len(labeled.Fixtures) != 4 || labeled.Rules[0].Outcomes == nil {
		t.Fatalf("unexpected labeled result: %+v", labeled)
	}
	if rule := labeled.Rules[0]; rule.Enabled || rule.EligibleEvents != 3 || rule.MatchedEvents != 2 ||
		rule.Outcomes.ExpectedMatches != 2 || rule.Outcomes.MissedMatches != 1 || rule.Outcomes.UnexpectedMatches != 1 || labeled.Fixtures[3].Eligible {
		t.Fatalf("unexpected fixture counts: %+v, fixtures: %+v", rule, labeled.Fixtures)
	}
	replay(fmt.Sprintf(`{"rule_id":%d}`, foreign), http.StatusNotFound)

	var written int
	if err := database.DB.QueryRow(`SELECT (SELECT count(*) FROM alerts WHERE rule_name = 'Enabled replay fixture' OR rule_name = 'Disabled replay fixture') + (SELECT count(*) FROM sigma_rule_hits WHERE rule_id IN ($1, $2))`, active, disabled).Scan(&written); err != nil || written != 0 {
		t.Fatalf("replay wrote %d alerts or hits: %v", written, err)
	}
}
