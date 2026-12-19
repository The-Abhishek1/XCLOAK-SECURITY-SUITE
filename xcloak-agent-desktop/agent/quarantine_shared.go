package agent

import (
	"encoding/json"
	"fmt"
)

// QuarantineFilePayload is the wire format for a quarantine_file task,
// shared by both the Linux (quarantine_unix.go) and Windows
// (quarantine_windows.go) implementations.
type QuarantineFilePayload struct {
	Path   string `json:"path"`
	Reason string `json:"reason,omitempty"`
}

type quarantineReport struct {
	AgentID        int    `json:"agent_id"`
	OriginalPath   string `json:"original_path"`
	QuarantinePath string `json:"quarantine_path"`
	FileName       string `json:"file_name"`
	Reason         string `json:"reason"`
}

// reportQuarantinedFile registers a newly quarantined file with the backend so
// it appears immediately in the Web Console Quarantine view and can be restored.
func reportQuarantinedFile(agentID int, originalPath, quarantinePath, fileName, reason string) {
	if reason == "" {
		reason = "Quarantined via XCloak response task"
	}
	body, err := json.Marshal(quarantineReport{
		AgentID:        agentID,
		OriginalPath:   originalPath,
		QuarantinePath: quarantinePath,
		FileName:       fileName,
		Reason:         reason,
	})
	if err != nil {
		return
	}
	resp, err := authPost("/api/agents/quarantine", body)
	if err != nil {
		fmt.Printf("[quarantine] failed to report quarantined file: %v\n", err)
		return
	}
	defer resp.Body.Close()
}
