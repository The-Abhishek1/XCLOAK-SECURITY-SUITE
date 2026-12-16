package agent

import (
	"errors"
	"log/slog"
	"sync"
	"time"
)

type collectorReport struct {
	IntervalSeconds       int64  `json:"interval_seconds"`
	State                 string `json:"state"`
	StateAgeSeconds       int64  `json:"state_age_seconds"`
	LastSuccessAgeSeconds *int64 `json:"last_success_age_seconds,omitempty"`
	Failure               string `json:"failure,omitempty"`
}

type collectorRun struct {
	interval time.Duration
	state    string
	changed  time.Time
	success  time.Time
	failure  string
}

type collectorTracker struct {
	mu   sync.Mutex
	runs map[string]collectorRun
}

var scheduledCollectorHealth = collectorTracker{runs: make(map[string]collectorRun)}

func (tracker *collectorTracker) track(name string, interval time.Duration, collect func(int) error, agentID int) func() {
	tracker.mu.Lock()
	tracker.runs[name] = collectorRun{interval: interval, state: "pending", changed: time.Now()}
	tracker.mu.Unlock()

	return func() {
		tracker.update(name, "running", "")
		finished := false
		defer func() {
			if !finished {
				// The scheduler logs the panic and keeps the next tick scheduled.
				tracker.update(name, "failed", "panic")
			}
		}()

		err := collect(agentID)
		if err == nil {
			tracker.update(name, "succeeded", "")
		} else {
			failure := "collection_error"
			switch {
			case errors.Is(err, errInventoryUnavailable):
				failure = "no_usable_records"
			case errors.Is(err, errCollectorUpload):
				failure = "upload_error"
			}
			tracker.update(name, "failed", failure)
			slog.Warn("scheduled collection failed", "collector", name, "agent_id", agentID, "error", err)
		}
		finished = true
	}
}

func (tracker *collectorTracker) update(name, state, failure string) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	run := tracker.runs[name]
	run.state, run.failure, run.changed = state, failure, time.Now()
	if state == "succeeded" {
		run.success = run.changed
	}
	tracker.runs[name] = run
}

func (tracker *collectorTracker) snapshot(at time.Time) map[string]collectorReport {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	result := make(map[string]collectorReport, len(tracker.runs))
	for name, run := range tracker.runs {
		report := collectorReport{
			IntervalSeconds: int64(run.interval / time.Second),
			State:           run.state, StateAgeSeconds: max(0, int64(at.Sub(run.changed).Seconds())), Failure: run.failure,
		}
		if !run.success.IsZero() {
			age := max(0, int64(at.Sub(run.success).Seconds()))
			report.LastSuccessAgeSeconds = &age
		}
		result[name] = report
	}
	return result
}
