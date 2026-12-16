package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/models"
)

func SaveUsers(ctx context.Context, agentID, tenantID int, users []models.Users) error {
	if len(users) == 0 {
		return nil
	}
	return replaceAgentSnapshot(ctx, "endpoint_users", agentID, tenantID, func(tx *sql.Tx) error {
		for _, user := range users {

			_, err := tx.ExecContext(ctx, `
			INSERT INTO endpoint_users
			(agent_id, username, uid, shell, tenant_id)
			VALUES ($1,$2,$3,$4,$5)
		`,
				user.AgentID,
				user.Username,
				user.UID,
				user.Shell,
				tenantID,
			)

			if err != nil {
				return err
			}
		}

		return nil
	})
}
