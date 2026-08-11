package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

func CreatePlaybook(
	playbook models.Playbook,
	tenantID int,
) error {

	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO playbooks
			(
				name,
				trigger_type,
				action_type,
				enabled,
				tenant_id
			)
			VALUES ($1,$2,$3,$4,$5)
		`,
			playbook.Name,
			playbook.TriggerType,
			playbook.ActionType,
			playbook.Enabled,
			tenantID,
		)
		return err
	})
}

// GetPlaybooks returns playbooks belonging to tenantID only. Use this from
// user-facing API paths that have a real tenant context from the request.
func GetPlaybooks(tenantID int) (
	[]models.Playbook,
	error,
) {

	playbooks := []models.Playbook{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT
				id,
				name,
				trigger_type,
				action_type,
				enabled,
				tenant_id,
				created_at
			FROM playbooks
			WHERE tenant_id = $1
			ORDER BY id DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p models.Playbook
			err := rows.Scan(
				&p.ID,
				&p.Name,
				&p.TriggerType,
				&p.ActionType,
				&p.Enabled,
				&p.TenantID,
				&p.CreatedAt,
			)
			if err != nil {
				continue
			}
			playbooks = append(playbooks, p)
		}
		return nil
	})
	return playbooks, err
}

// GetPlaybookByID fetches a single playbook, scoped to tenantID — a request
// for another tenant's playbook gets the same error as a nonexistent one.
func GetPlaybookByID(id int, tenantID int) (*models.Playbook, error) {

	var p models.Playbook

	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT id, name, trigger_type, action_type, enabled, tenant_id, created_at
			FROM playbooks
			WHERE id = $1 AND tenant_id = $2
		`, id, tenantID).Scan(
			&p.ID, &p.Name, &p.TriggerType, &p.ActionType, &p.Enabled, &p.TenantID, &p.CreatedAt,
		)
	})

	if err != nil {
		return nil, err
	}

	return &p, nil
}

// GetEnabledPlaybooksForAgent returns enabled playbooks for the tenant that
// owns agentID — used by the SOAR engine, which only has an agent_id to
// work from (no per-request tenant context). Resolves the tenant via
// resolve_agent_tenant() (agents is RLS-protected) then runs the actual
// playbook read inside that tenant's scoped transaction.
func GetEnabledPlaybooksForAgent(agentID int) (
	[]models.Playbook,
	error,
) {

	var tenantID int
	if err := database.DB.QueryRow(`SELECT resolve_agent_tenant($1)`, agentID).Scan(&tenantID); err != nil {
		return nil, err
	}

	playbooks := []models.Playbook{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT
				id,
				name,
				trigger_type,
				action_type,
				enabled,
				tenant_id,
				created_at
			FROM playbooks
			WHERE enabled=true AND tenant_id = $1
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p models.Playbook
			if err := rows.Scan(
				&p.ID,
				&p.Name,
				&p.TriggerType,
				&p.ActionType,
				&p.Enabled,
				&p.TenantID,
				&p.CreatedAt,
			); err != nil {
				return err
			}
			playbooks = append(playbooks, p)
		}
		return rows.Err()
	})
	return playbooks, err
}
