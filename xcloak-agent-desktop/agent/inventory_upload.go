package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

var errInventoryUnavailable = errors.New("no inventory records collected")
var errCollectorUpload = errors.New("collector delivery failed")

func uploadInventory(path string, inventory any) error {
	body, err := json.Marshal(inventory)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	response, err := authPostContext(ctx, path, body)
	if err != nil {
		return fmt.Errorf("%w: %w", errCollectorUpload, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("%w: inventory upload returned HTTP %d", errCollectorUpload, response.StatusCode)
	}
	var expected string
	switch path {
	case "/api/agents/processes":
		expected = "Processes Received"
	case "/api/agents/connections", completeConnectionSnapshotPath:
		expected = "Connections Received"
	case serviceSnapshotUpload, "/api/agents/services":
		expected = "Services Received"
	case scheduledTaskSurveyUpload:
		expected = "Scheduled Tasks Received"
	case startupSurveyUpload:
		expected = "Startup Items Received"
	case driverSnapshotUpload:
		expected = "Drivers Received"
	case "/api/agents/users":
		expected = "Users Received"
	case "/api/filehashes":
		expected = "Hashes saved"
	case fimScanUploadPath:
		expected = "FIM scan processed"
	case "/api/agents/packages", packageSurveyPath:
		expected = "Packages Received"
	}
	if expected == "" {
		return nil
	}
	const limit = 4096
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	var receipt struct {
		Message       string `json:"message"`
		SnapshotSaved bool   `json:"snapshot_saved"`
		SurveySaved   bool   `json:"survey_saved"`
	}
	if err != nil || response.StatusCode != http.StatusOK || len(data) > limit ||
		json.Unmarshal(data, &receipt) != nil || receipt.Message != expected ||
		((path == completeConnectionSnapshotPath || path == serviceSnapshotUpload || path == driverSnapshotUpload) && !receipt.SnapshotSaved) ||
		((path == packageSurveyPath || path == startupSurveyUpload || path == scheduledTaskSurveyUpload) && !receipt.SurveySaved) {
		return fmt.Errorf("%w: invalid inventory acknowledgment", errCollectorUpload)
	}
	return nil
}
