package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/models"
)

// SaveFileHashes upserts a batch of file hashes.
// Uses ON CONFLICT to update if the same agent+path was already recorded,
// so re-scans reflect changes (file replaced by malware).
func SaveFileHashes(hashes []models.FileHash) error {
	if len(hashes) == 0 {
		return nil
	}
	return withAgentInventoryTx(context.Background(), hashes[0].AgentID, func(tx *sql.Tx, tenantID int) error {
		for _, hash := range hashes {

			_, err := tx.Exec(`
			INSERT INTO endpoint_file_hashes
			(
				agent_id,
				file_path,
				file_name,
				md5_hash,
				sha256_hash,
				file_size, tenant_id
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (agent_id, file_path)
			DO UPDATE SET
				file_name   = EXCLUDED.file_name,
				md5_hash    = EXCLUDED.md5_hash,
				sha256_hash = EXCLUDED.sha256_hash,
				file_size   = EXCLUDED.file_size,
				collected_at = NOW()
		`,
				hash.AgentID,
				hash.FilePath,
				hash.FileName,
				hash.MD5Hash,
				hash.SHA256Hash,
				hash.FileSize, tenantID,
			)

			if err != nil {
				return err
			}
		}

		return nil
	})
}

// GetFileHashesByAgent returns all hashes collected for a given agent,
// newest scan first.
func GetFileHashesByAgent(agentID string) ([]models.FileHash, error) {
	return queryAgentSnapshot(agentID, `
        SELECT id, agent_id, file_path, file_name, md5_hash, sha256_hash, file_size, collected_at
        FROM endpoint_file_hashes WHERE agent_id=$1 AND tenant_id=$2
        ORDER BY collected_at DESC, id DESC`, func(rows *sql.Rows) (models.FileHash, error) {
		var h models.FileHash
		err := rows.Scan(&h.ID, &h.AgentID, &h.FilePath, &h.FileName, &h.MD5Hash, &h.SHA256Hash, &h.FileSize, &h.CollectedAt)
		return h, err
	})
}

// GetFileHashCount returns the total number of hashes stored for an agent.
func GetFileHashCount(agentID string) (int, error) {
	var count int
	err := withAgentInventoryTx(context.Background(), agentID, func(tx *sql.Tx, tenantID int) error {
		return tx.QueryRow(
			"SELECT COUNT(*) FROM endpoint_file_hashes WHERE agent_id=$1 AND tenant_id=$2",
			agentID, tenantID,
		).Scan(&count)
	})
	return count, err
}
