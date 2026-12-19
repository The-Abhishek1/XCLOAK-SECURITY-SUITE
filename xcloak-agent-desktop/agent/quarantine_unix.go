//go:build !windows

package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"xcloak-agent-desktop/models"
)

func QuarantineFile(
	task models.AgentTask,
) error {

	var payload QuarantineFilePayload

	err := json.Unmarshal(
		task.Payload,
		&payload,
	)

	if err != nil {
		return err
	}

	err = os.MkdirAll(
		"/tmp/xcloak-quarantine",
		0755,
	)

	if err != nil {
		return err
	}

	fileName := filepath.Base(
		payload.Path,
	)

	newPath := filepath.Join(
		"/tmp/xcloak-quarantine",
		fileName,
	)

	err = os.Rename(
		payload.Path,
		newPath,
	)

	if err != nil {
		// Rename fails across filesystems/mounts (e.g. /tmp on tmpfs vs. the
		// source on the root fs) with EXDEV — fall back to copy then delete,
		// same as the Windows implementation and the restore-file path.
		if copyErr := copyFile(payload.Path, newPath); copyErr != nil {
			return fmt.Errorf("move (%v) and copy (%v) both failed", err, copyErr)
		}
		if rmErr := os.Remove(payload.Path); rmErr != nil {
			return fmt.Errorf("quarantine: copied to %s but failed to remove original: %w", newPath, rmErr)
		}
	}

	// Strip execute bits and restrict access so the quarantined artifact cannot run.
	_ = os.Chmod(newPath, 0600)

	reportQuarantinedFile(task.AgentID, payload.Path, newPath, fileName, payload.Reason)

	fmt.Println(
		"Quarantined:",
		payload.Path,
	)

	return nil
}
