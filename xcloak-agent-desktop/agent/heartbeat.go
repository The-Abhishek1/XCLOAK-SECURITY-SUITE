package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"runtime"
	"time"
)

// CurrentVersion is set once at startup from main.Version (see main.go).
var CurrentVersion = "dev"

// startTime anchors the uptime_seconds reported on every heartbeat.
var startTime = time.Now()

// SendHeartbeat reports agent health to the backend. Payload now includes
// CPU load average, logged-in user count, and disk I/O in addition to the
// original version/uptime/memory fields.
func SendHeartbeat(agentID int) {
	observed := time.Now()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	data := map[string]any{
		"agent_id":       agentID,
		"version":        CurrentVersion,
		"uptime_seconds": int64(observed.Sub(startTime).Seconds()),
		"mem_alloc_mb":   int(mem.Alloc / 1024 / 1024),
		"goroutines":     runtime.NumGoroutine(),
	}
	if collectors := scheduledCollectorHealth.snapshot(observed); len(collectors) > 0 {
		data["collector_health"] = collectors
	}

	if posture := desktopPostureHeartbeat(observed); posture != nil {
		data["security_posture"] = posture
	}

	// Platform-specific enrichment (load avg, logged-in users, disk I/O).
	enrichHeartbeat(data)

	body, _ := json.Marshal(data)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := authPostContext(ctx, "/api/agents/heartbeat", body)
	if err != nil {
		slog.Warn("heartbeat failed", "err", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		slog.Warn("heartbeat rejected", "status", resp.StatusCode)
	}
}
