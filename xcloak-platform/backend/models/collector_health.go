package models

import (
	"encoding/json"
	"time"
)

type CollectorReport struct {
	State                 string `json:"state"`
	IntervalSeconds       int64  `json:"interval_seconds"`
	StateAgeSeconds       int64  `json:"state_age_seconds"`
	LastSuccessAgeSeconds *int64 `json:"last_success_age_seconds,omitempty"`
	Failure               string `json:"failure,omitempty"`
}

type CollectorStatus struct {
	Status          string     `json:"status"`
	IntervalSeconds int64      `json:"interval_seconds"`
	LastSuccessAt   *time.Time `json:"last_success_at,omitempty"`
	Failure         string     `json:"failure,omitempty"`
}

// ParseCollectorReports bounds the optional diagnostic data independently of
// heartbeat liveness. Only fixed collector names and enum values are persisted.
func ParseCollectorReports(data json.RawMessage, uptimeSeconds int64) map[string]CollectorReport {
	if len(data) == 0 || len(data) > 4096 || uptimeSeconds < 0 {
		return nil
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return nil
	}
	ageLimit := min(uptimeSeconds, int64((1<<63-1)/time.Second))
	reports := make(map[string]CollectorReport)
	for _, name := range []string{"auth_logs", "processes", "connections", "services", "users", "packages", "startup", "drivers", "scheduled_tasks"} {
		value, exists := raw[name]
		if !exists {
			continue
		}
		var report CollectorReport
		if json.Unmarshal(value, &report) != nil || report.IntervalSeconds < 30 || report.IntervalSeconds > 86400 ||
			report.StateAgeSeconds < 0 || report.StateAgeSeconds > ageLimit {
			continue
		}
		success := report.LastSuccessAgeSeconds
		if success != nil && (*success < report.StateAgeSeconds || *success > ageLimit) {
			continue
		}
		switch report.State {
		case "pending":
			if success != nil {
				continue
			}
			report.Failure = ""
		case "running":
			report.Failure = ""
		case "succeeded":
			if success == nil || *success != report.StateAgeSeconds {
				continue
			}
			report.Failure = ""
		case "failed":
			switch report.Failure {
			case "collection_error", "upload_error", "no_usable_records", "panic":
			default:
				report.Failure = "collection_error"
			}
		default:
			continue
		}
		reports[name] = report
	}
	if len(reports) == 0 {
		return nil
	}
	return reports
}
