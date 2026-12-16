//go:build integration

package routes

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
	"xcloak-platform/testenv"
)

func TestDashboardSnapshot(t *testing.T) {
	t.Setenv("JWT_SECRET", "isolated-dashboard-regression-secret")
	if os.Getenv("REDIS_ADDR") == "" {
		t.Setenv("REDIS_ADDR", "127.0.0.1:6380")
	}
	services.InitRedis()
	gin.SetMode(gin.TestMode)
	owner := testenv.SetupDB(t)
	defer owner.Close()
	testenv.LoadFixtures(t, owner)
	_, err := owner.Exec(`
		DELETE FROM alerts;
		DELETE FROM incidents;
		INSERT INTO users (id, username, email, password_hash, role, tenant_id)
		VALUES (51000, 'dashboard-viewer', 'dashboard-viewer@example.test', 'fixture', 'viewer', 1);
		INSERT INTO alerts (tenant_id, agent_id, severity, status, rule_name, log_message, created_at)
		SELECT 1, 1, 'low', 'open', 'Routine dashboard check', 'ordinary record',
		       (NOW() AT TIME ZONE 'UTC') - INTERVAL '6 minutes' FROM generate_series(1, 32);
		INSERT INTO alerts (tenant_id, agent_id, severity, status, rule_name, log_message, created_at, suppressed_until, mitre_tactic) VALUES
		   (1, 1, 'critical', 'open', 'Muted issue', 'temporary mute', NOW() AT TIME ZONE 'UTC' - INTERVAL '30 minutes', NOW() + INTERVAL '2 hours', 'Execution'),
		   (1, 1, 'high', 'acknowledged', 'Reviewed issue', 'review finished', NOW() AT TIME ZONE 'UTC' - INTERVAL '20 minutes', NULL, 'Execution'),
		   (1, 1, 'informational', 'open', 'Inventory update', 'regular update', NOW() AT TIME ZONE 'UTC' - INTERVAL '15 minutes', NULL, 'Unknown'),
		   (1, 2, 'high', 'resolved', 'Archived checkpoint', 'test string has a literal % marker', NOW() AT TIME ZONE 'UTC' - INTERVAL '2 hours', NULL, 'Discovery'),
		   (1, 2, 'medium', 'open', 'Weekly fixture', 'older entry', NOW() AT TIME ZONE 'UTC' - INTERVAL '2 days', NULL, NULL),
		   (1, 1, 'low', 'open', 'Monthly fixture', 'older entry', NOW() AT TIME ZONE 'UTC' - INTERVAL '8 days', NULL, NULL),
		   (1, 1, 'critical', 'open', 'Historical open alert', 'outside every range', NOW() AT TIME ZONE 'UTC' - INTERVAL '40 days', NULL, NULL),
		   (1, 1, 'high', 'resolved', 'Future timestamp', 'future drift', NOW() AT TIME ZONE 'UTC' + INTERVAL '2 hours', NULL, NULL),
		   (2, 3, 'critical', 'open', 'Private archive checkpoint', 'literal % marker', NOW() AT TIME ZONE 'UTC' - INTERVAL '5 minutes', NULL, 'Execution');
		INSERT INTO incidents (tenant_id, agent_id, title, severity, status, created_at, fingerprint)
		VALUES (1, 1, 'Opened issue', 'medium', 'investigating', NOW() AT TIME ZONE 'UTC' - INTERVAL '5 minutes', 'dash-incident1'),
		       (1, 1, 'Old issue', 'low', 'resolved', NOW() AT TIME ZONE 'UTC' - INTERVAL '3 days', 'dash-incident2'),
		       (2, 3, 'Private incident', 'critical', 'open', NOW() AT TIME ZONE 'UTC' - INTERVAL '5 minutes', 'dash-incident3');
		INSERT INTO cases (tenant_id, title, status) VALUES (1, 'Working case', 'open'), (1, 'Done case', 'resolved'), (2, 'Private case', 'open');
		INSERT INTO vulnerabilities (agent_id, cve_id, severity) VALUES (1, 'fixture-1', 'critical'), (3, 'fixture-2', 'critical');
		INSERT INTO threat_feeds (tenant_id, name, enabled, last_sync, config)
		VALUES (1, 'Configured fixture', true, NOW() AT TIME ZONE 'UTC', '{"api_key":"fixture-must-stay-server-side"}'),
		       (1, 'Disabled fixture', false, NULL, '{}'),
		       (2, 'Private feed', true, NOW() AT TIME ZONE 'UTC', '{}');
	`)
	if err != nil {
		t.Fatal(err)
	}

	app, err := sql.Open("postgres", testenv.DSN())
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.SetMaxOpenConns(1)
	if _, err := app.Exec("SET ROLE xcloak_app"); err != nil {
		t.Fatal(err)
	}
	previousDB := database.DB
	database.DB = app
	defer func() { database.DB = previousDB }()

	mux := gin.New()
	SetupRoutes(mux)
	viewer, err := auth.GenerateJWT(51000, "dashboard-viewer", "viewer", 1, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	get := func(query, bearer string, want int) repositories.DashboardSnapshot {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/dashboard/snapshot"+query, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s returned %d, want %d: %s", query, w.Code, want, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "Private") || strings.Contains(w.Body.String(), "fixture-must-stay-server-side") {
			t.Fatal("Dashboard included protected tenant data or feed credentials")
		}
		var result repositories.DashboardSnapshot
		if want == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}

	get("", "", 401)
	get("?range=6h", viewer, 400)
	get("?severity=unchecked", viewer, 400)
	get("?status=unchecked", viewer, 400)
	get("?q="+strings.Repeat("x", 161), viewer, 400)
	for _, fixture := range []struct {
		name     string
		duration time.Duration
		count    int
		buckets  int
	}{
		{"1h", time.Hour, 35, 12}, {"24h", 24 * time.Hour, 36, 24},
		{"7d", 7 * 24 * time.Hour, 37, 28}, {"30d", 30 * 24 * time.Hour, 38, 30},
	} {
		data := get("?range="+fixture.name, viewer, 200)
		if data.Range != fixture.name || data.AlertCount != fixture.count || data.MatchingAlerts != fixture.count ||
			len(data.AlertTrend) != fixture.buckets || data.AsOf.Sub(data.WindowStart) != fixture.duration {
			t.Fatalf("%s returned incorrect period: %+v", fixture.name, data)
		}
		sum, zeros := 0, 0
		for index, point := range data.AlertTrend {
			if point.StartsAt.Sub(data.WindowStart) != time.Duration(index)*fixture.duration/time.Duration(fixture.buckets) {
				t.Fatal("incorrect bucket timestamp")
			}
			n := point.Critical + point.High + point.Medium + point.Low + point.Other
			sum += n
			if n == 0 {
				zeros++
			}
		}
		if sum != fixture.count || zeros == 0 {
			t.Fatalf("%s has incorrect bucket counts", fixture.name)
		}
		if data.Queue != (repositories.DashboardQueue{OpenAlerts: 36, OpenCritical: 1, SnoozedAlerts: 1, ActiveIncidents: 1, ActiveCases: 1, CriticalFindings: 1}) {
			t.Fatalf("queue should report current unfiltered counts: %+v", data.Queue)
		}
		if len(data.AlertPreview) != repositories.DashboardPreviewLimit || len(data.Feeds) != 2 || data.Feeds[0].LastSync == nil || data.Feeds[1].Enabled {
			t.Fatal("incorrect preview limit or feed configuration")
		}
	}
	data := get("?range=24h&q=literal%20%25&severity=high&status=resolved", viewer, 200)
	if data.MatchingAlerts != 1 || len(data.AlertPreview) != 1 || data.AlertPreview[0].RuleName != "Archived checkpoint" ||
		data.AlertPreview[0].Hostname != "db-01" || data.IncidentsCreated != 1 || len(data.TopTactics) != 2 || data.AlertCount != 36 {
		t.Fatalf("literal search must filter only its preview: %+v", data)
	}
	snoozed := get("?status=snoozed", viewer, 200)
	if snoozed.MatchingAlerts != 1 || !snoozed.AlertPreview[0].Snoozed {
		t.Fatal("snoozed filter is inconsistent with the queue")
	}
	other := get("?severity=other", viewer, 200)
	if other.MatchingAlerts != 1 || other.AlertPreview[0].Severity != "informational" {
		t.Fatal("other severities did not match")
	}
	empty := get("?q=no%20such%20alert", viewer, 200)
	if empty.MatchingAlerts != 0 || len(empty.AlertPreview) != 0 || empty.AlertCount != 36 {
		t.Fatal("empty search results altered period totals")
	}
	if _, err := owner.Exec("REVOKE SELECT ON threat_feeds FROM xcloak_app"); err != nil {
		t.Fatal(err)
	}
	defer owner.Exec("GRANT SELECT ON threat_feeds TO xcloak_app")
	get("", viewer, 500)
}
