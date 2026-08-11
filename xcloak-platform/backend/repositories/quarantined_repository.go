package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// SaveQuarantinedFile inserts a quarantine record with tenant_id resolved
// from the owning agent — same pattern as CreateAlert.
func SaveQuarantinedFile(
	file models.QuarantinedFile,
) error {

	var tid int
	if err := database.DB.QueryRow(`SELECT resolve_agent_tenant($1)`, file.AgentID).Scan(&tid); err != nil {
		return err
	}

	return database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO quarantined_files
			(
				agent_id,
				original_path,
				quarantine_path,
				file_name,
				reason,
				tenant_id
			)
			VALUES ($1,$2,$3,$4,$5,$6)
		`,
			file.AgentID,
			file.OriginalPath,
			file.QuarantinePath,
			file.FileName,
			file.Reason,
			tid,
		)
		return err
	})
}

// GetQuarantinedFiles returns quarantine records belonging to tenantID only.
func GetQuarantinedFiles(tenantID int) ([]models.QuarantinedFile, error) {

	files := []models.QuarantinedFile{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT
				id,
				agent_id,
				original_path,
				quarantine_path,
				file_name,
				reason,
				quarantined_at
			FROM quarantined_files
			WHERE tenant_id = $1
			ORDER BY quarantined_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var file models.QuarantinedFile
			err := rows.Scan(
				&file.ID,
				&file.AgentID,
				&file.OriginalPath,
				&file.QuarantinePath,
				&file.FileName,
				&file.Reason,
				&file.QuarantinedAt,
			)
			if err != nil {
				continue
			}
			files = append(files, file)
		}
		return nil
	})
	return files, err
}
