package services

import (
	"time"

	"xcloak-platform/models"
)

// AgentCollectorHealth grades validated observations against server receipt time.
func AgentCollectorHealth(now time.Time, agent models.Agent) map[string]models.CollectorStatus {
	if len(agent.CollectorReports) == 0 {
		return nil
	}
	result := make(map[string]models.CollectorStatus, len(agent.CollectorReports))
	heartbeatAge := max(0, int64(now.Sub(agent.LastSeen).Seconds()))
	for name, report := range agent.CollectorReports {
		status := models.CollectorStatus{
			Status: report.State, IntervalSeconds: report.IntervalSeconds, Failure: report.Failure,
		}
		if report.LastSuccessAgeSeconds != nil {
			at := agent.LastSeen.UTC().Add(-time.Duration(*report.LastSuccessAgeSeconds) * time.Second)
			status.LastSuccessAt = &at
		}
		allowedAge := report.IntervalSeconds + 60
		switch report.State {
		case "pending":
			allowedAge = 90
		case "running":
			allowedAge = 120
		}
		if agent.HeartbeatState != "current" {
			status.Status = "stale"
		} else if heartbeatAge+report.StateAgeSeconds > allowedAge {
			status.Status = "overdue"
		}
		result[name] = status
	}
	return result
}
