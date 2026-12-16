package agent

import (
	"log/slog"
	"sync"

	"xcloak-agent-desktop/models"
)

const completeConnectionSnapshotPath = "/api/agents/connections?snapshot=complete"

var connectionCollectionMu sync.Mutex

func uploadConnectionSnapshot(connections []models.Connection) error {
	path := "/api/agents/connections"
	if len(connections) == 0 {
		path = completeConnectionSnapshotPath
		connections = []models.Connection{}
	}
	if err := uploadInventory(path, connections); err != nil {
		return err
	}
	slog.Info("connections sent", "count", len(connections))
	return nil
}
