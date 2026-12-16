package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCollectorHealthTracksDeliveryFailuresAndRecovery(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := SaveToken("collector-health-fixture"); err != nil {
		t.Fatal(err)
	}
	ack := make(chan string, 1)
	heartbeats := make(chan map[string]collectorReport, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer collector-health-fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/agents/processes":
			fmt.Fprint(w, <-ack)
		case "/api/agents/heartbeat":
			var body struct {
				Reports map[string]collectorReport `json:"collector_health"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			heartbeats <- body.Reports
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	t.Setenv("SERVER_URL", server.URL)

	scheduledCollectorHealth.mu.Lock()
	previous := scheduledCollectorHealth.runs
	scheduledCollectorHealth.runs = make(map[string]collectorRun)
	scheduledCollectorHealth.mu.Unlock()
	t.Cleanup(func() {
		scheduledCollectorHealth.mu.Lock()
		scheduledCollectorHealth.runs = previous
		scheduledCollectorHealth.mu.Unlock()
	})
	checkState := func(status, failure string, success bool) {
		t.Helper()
		SendHeartbeat(12)
		select {
		case reports := <-heartbeats:
			got := reports["processes"]
			if got.State != status || got.Failure != failure || got.IntervalSeconds != 300 ||
				(got.LastSuccessAgeSeconds != nil) != success {
				t.Fatalf("heartbeat collector report = %+v", got)
			}
		default:
			t.Fatal("fixture heartbeat was not received")
		}
	}

	run := scheduledCollectorHealth.track("processes", 5*time.Minute, func(id int) error {
		report := scheduledCollectorHealth.snapshot(time.Now())["processes"]
		if id != 12 || report.State != "running" {
			t.Fatalf("wrong collector invocation %d with state %q", id, report.State)
		}
		return uploadInventory("/api/agents/processes", []struct{}{})
	}, 12)
	checkState("pending", "", false)
	ack <- `{"message":"Processes Received"}`
	run()
	checkState("succeeded", "", true)
	ack <- "<html>proxy response</html>"
	run()
	checkState("failed", "upload_error", true)
	ack <- `{"message":"Processes Received"}`
	run()
	checkState("succeeded", "", true)
}

func TestCollectorHealthTracksUnavailableAndPanickedCollectors(t *testing.T) {
	tracker := collectorTracker{runs: make(map[string]collectorRun)}
	run := tracker.track("connections", time.Minute, func(int) error {
		return fmt.Errorf("fixture: %w", errInventoryUnavailable)
	}, 1)
	run()
	if report := tracker.snapshot(time.Now())["connections"]; report.State != "failed" || report.Failure != "no_usable_records" {
		t.Fatalf("unavailable status was %+v", report)
	}
	panicked := tracker.track("users", time.Minute, func(int) error { panic(errors.New("fixture panic")) }, 1)
	runSafe("users", panicked)
	if report := tracker.snapshot(time.Now())["users"]; report.State != "failed" || report.Failure != "panic" {
		t.Fatalf("panicked status was %+v", report)
	}
}
