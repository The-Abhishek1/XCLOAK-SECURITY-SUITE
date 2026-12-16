package agent

import (
	"log/slog"
	"strings"
	"sync"

	"xcloak-agent-desktop/models"
)

const maxProcessCommandBytes = 32 << 10

var processCollectionMu sync.Mutex

func processCommandPreview(value string) string {
	if len(value) <= maxProcessCommandBytes {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(strings.ToValidUTF8(value[:maxProcessCommandBytes], "\uFFFD")) + " [XCloak truncated command line]"
}

func sendProcessSnapshot(processes []models.Process) error {
	if len(processes) == 0 {
		return errInventoryUnavailable
	}
	if err := uploadInventory("/api/agents/processes", processes); err != nil {
		return err
	}
	slog.Info("processes sent", "count", len(processes))
	return nil
}
