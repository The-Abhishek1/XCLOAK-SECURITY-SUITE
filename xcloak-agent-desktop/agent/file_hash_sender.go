package agent

import "xcloak-agent-desktop/models"

// SendFileHashes waits for the server to acknowledge the recorded hashes.
func SendFileHashes(hashes []models.FileHash) error {
	if len(hashes) == 0 {
		return errInventoryUnavailable
	}
	return uploadInventory("/api/filehashes", hashes)
}
