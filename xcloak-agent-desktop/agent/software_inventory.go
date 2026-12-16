package agent

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"xcloak-agent-desktop/models"
)

const (
	serviceSnapshotUpload = "/api/agents/services?snapshot=complete"
	driverSnapshotUpload  = "/api/agents/kernel_modules?snapshot=complete"
	startupSurveyUpload   = "/api/agents/startup"
)

var serviceInventoryMu, driverInventoryMu, startupInventoryMu sync.Mutex

type driverInventoryRecord struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	State       string `json:"state,omitempty"`
	StartMode   string `json:"start_mode,omitempty"`
	SizeBytes   *int64 `json:"size_bytes,omitempty"`
	UsedBy      string `json:"used_by,omitempty"`
}

type startupInventoryRecord struct {
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
	State    string `json:"state"`
}

type startupInventorySource struct {
	Source string                   `json:"source"`
	State  string                   `json:"state"`
	Items  []startupInventoryRecord `json:"items"`
}

func CollectServices(agentID int) error {
	serviceInventoryMu.Lock()
	defer serviceInventoryMu.Unlock()
	rows, err := readServiceInventory(agentID)
	if err != nil {
		return err
	}
	if rows == nil {
		rows = []models.Service{}
	}
	return uploadInventory(serviceSnapshotUpload, rows)
}

func CollectKernelModules(_ int) error {
	driverInventoryMu.Lock()
	defer driverInventoryMu.Unlock()
	rows, err := readDriverInventory()
	if err != nil {
		return err
	}
	if rows == nil {
		rows = []driverInventoryRecord{}
	}
	return uploadInventory(driverSnapshotUpload, rows)
}

func CollectStartup(_ int) error {
	startupInventoryMu.Lock()
	defer startupInventoryMu.Unlock()
	sources := readStartupInventory()
	var incomplete []string
	for i := range sources {
		if sources[i].State == "collected" {
			if sources[i].Items == nil {
				sources[i].Items = []startupInventoryRecord{}
			}
		} else {
			incomplete = append(incomplete, sources[i].Source)
		}
	}
	if err := uploadInventory(startupSurveyUpload, struct {
		Sources []startupInventorySource `json:"sources"`
	}{sources}); err != nil {
		return err
	}
	if len(incomplete) > 0 {
		return fmt.Errorf("startup survey saved with unavailable sources: %s", strings.Join(incomplete, ", "))
	}
	return nil
}

func startupInventoryOutcome(source string, rows []startupInventoryRecord, err error) startupInventorySource {
	if err != nil {
		return startupInventorySource{Source: source, State: "failed"}
	}
	return startupInventorySource{Source: source, State: "collected", Items: rows}
}

// The order of source records does not affect the identities of the rows.
func orderStartupInventory(rows []startupInventoryRecord) {
	slices.SortFunc(rows, func(a, b startupInventoryRecord) int {
		if cmp := strings.Compare(a.Name, b.Name); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Location, b.Location)
	})
}
