package agent

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
)

const scheduledTaskSurveyUpload = "/api/agents/scheduled-tasks"

var scheduledTaskInventoryMu sync.Mutex

type scheduledTaskRecord struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Owner    string `json:"owner"`
	Schedule string `json:"schedule"`
	State    string `json:"state"`
	Line     int    `json:"line"`
}

type scheduledTaskSource struct {
	Source string                `json:"source"`
	State  string                `json:"state"`
	Items  []scheduledTaskRecord `json:"items"`
}

func CollectScheduledTasks(_ int) error {
	scheduledTaskInventoryMu.Lock()
	defer scheduledTaskInventoryMu.Unlock()
	sources := readScheduledTaskInventory()
	var incomplete []string
	for _, source := range sources {
		if source.State != "collected" {
			incomplete = append(incomplete, source.Source)
		}
	}
	if err := uploadInventory(scheduledTaskSurveyUpload, struct {
		Sources []scheduledTaskSource `json:"sources"`
	}{sources}); err != nil {
		return err
	}
	if len(incomplete) != 0 {
		return fmt.Errorf("scheduled-task survey saved with incomplete sources: %s", strings.Join(incomplete, ", "))
	}
	return nil
}

func scheduledTaskOutcome(source string, rows []scheduledTaskRecord, err error) scheduledTaskSource {
	if err != nil {
		slog.Debug("Scheduled task inventory source failed", "source", source, "error", err)
		return scheduledTaskSource{Source: source, State: "failed"}
	}
	if rows == nil {
		rows = []scheduledTaskRecord{}
	}
	return scheduledTaskSource{Source: source, State: "collected", Items: rows}
}
